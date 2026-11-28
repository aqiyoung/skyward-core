//! Minimal DNS layer. The Go kernel has a full fake-ip / DoH / DoT resolver;
//! this slice provides a cached async forward resolver, which is enough for
//! IP-CIDR rule matching and for establishing direct connections.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use crate::config::DnsConfig;

static SHARED: OnceLock<Resolver> = OnceLock::new();

/// Clear the fallback resolver's cache (used before any config exists).
pub fn clear_shared_cache() {
    if let Some(shared) = SHARED.get() {
        shared.clear_cache();
    }
}

/// Point the fallback resolver at these nameservers and flush its cache.
pub fn set_shared_nameservers(servers: Vec<String>) {
    SHARED
        .get_or_init(|| Resolver::new(DnsConfig::default()))
        .set_nameservers(servers);
}

/// Accept `host`, `host:port` or a bare IP; reject URLs and other schemes.
fn parse_upstream(server: &str) -> Option<std::net::SocketAddr> {
    if let Ok(addr) = server.parse::<std::net::SocketAddr>() {
        return Some(addr);
    }
    if let Ok(ip) = server.parse::<IpAddr>() {
        return Some(std::net::SocketAddr::new(ip, 53));
    }
    None
}

/// Resolve through the core's protected DNS path. The system resolver must not
/// be used here: once the VPN is up it forwards queries to the TUN address and
/// the lookup loops back into the tunnel we are hosting.
/// Resolve through the engine's DNS resolver when a config is loaded, so the
/// user's custom nameserver is honored on the DIRECT path. Fall back to the
/// default protected resolver before any config exists.
pub async fn resolve_host(host: &str) -> std::io::Result<Vec<IpAddr>> {
    if let Some(engine) = crate::runtime_state::engine().await {
        return engine.resolver.resolve(host).await;
    }
    SHARED
        .get_or_init(|| Resolver::new(DnsConfig::default()))
        .resolve(host)
        .await
}

#[derive(Debug)]
struct Entry {
    expires: Instant,
    addrs: Vec<IpAddr>,
}

#[derive(Debug, Clone)]
pub struct Resolver {
    cache: Arc<Mutex<HashMap<String, Entry>>>,
    ttl: Duration,
    // Behind a lock so updateDns can replace the nameservers on the live
    // engine's resolver (which is shared behind an Arc, no &mut available).
    config: Arc<RwLock<DnsConfig>>,
}

impl Resolver {
    pub fn new(config: DnsConfig) -> Self {
        Self {
            cache: Arc::new(Mutex::new(HashMap::new())),
            ttl: Duration::from_secs(60),
            config: Arc::new(RwLock::new(config)),
        }
    }

    /// Drop every cached answer (clearDnsCache). The next lookup re-queries.
    pub fn clear_cache(&self) {
        self.cache.lock().unwrap().clear();
    }

    /// Replace the nameserver list and flush the cache (updateDns). An
    /// empty list restores the defaults in `upstreams()`.
    pub fn set_nameservers(&self, servers: Vec<String>) {
        {
            let mut config = self.config.write().unwrap();
            config.nameserver = servers;
        }
        self.clear_cache();
    }

    pub async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        if let Some(addrs) = self.cached(host) {
            return Ok(addrs);
        }

        let mut addrs = Vec::new();
        for server in self.upstreams() {
            let Some(addr) = parse_upstream(&server) else {
                continue;
            };
            for qtype in [1u16, 28u16] {
                if let Ok(mut found) = crate::net::dns_query(addr, host, qtype).await {
                    addrs.append(&mut found);
                }
            }
            if !addrs.is_empty() {
                break;
            }
        }
        if addrs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no DNS answer for {}", host),
            ));
        }

        let mut cache = self.cache.lock().unwrap();
        cache.insert(
            host.to_string(),
            Entry {
                expires: Instant::now() + self.ttl,
                addrs: addrs.clone(),
            },
        );
        Ok(addrs)
    }

    pub async fn resolve_first(&self, host: &str) -> std::io::Result<IpAddr> {
        self.resolve(host)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "empty DNS answer"))
    }

    /// DNS servers to query. Configured nameservers that are not plain
    /// `host[:port]` (for example DoH URLs) are ignored, and if none remain we
    /// fall back to public resolvers so a lookup can still succeed.
    fn upstreams(&self) -> Vec<String> {
        let valid: Vec<String> = self
            .config
            .read()
            .unwrap()
            .nameserver
            .iter()
            .filter(|s| parse_upstream(s).is_some())
            .cloned()
            .collect();
        if valid.is_empty() {
            vec!["223.5.5.5".to_string(), "8.8.8.8".to_string()]
        } else {
            valid
        }
    }

    fn cached(&self, host: &str) -> Option<Vec<IpAddr>> {
        let cache = self.cache.lock().unwrap();
        match cache.get(host) {
            Some(entry) if entry.expires > Instant::now() => Some(entry.addrs.clone()),
            _ => None,
        }
    }
}
