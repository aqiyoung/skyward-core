//! The RCX prober (Go's `core/rcx_check.go` + `rcx_runtime.go:178-185`):
//! latency, reachability, exit-country, and direct diagnostics, all
//! under the 5 s probe timeout. Probes go through the named node;
//! diagnostics go DIRECT, the way direct traffic does.
//!
//! The sandbox cannot verify probes end to end (no live egress in the
//! test process for the real targets), so the unit tests below run the
//! same code paths against local TCP/HTTP listeners.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use super::rcx_evidence::ExitVote;
use super::rcx_machine::{ProbeJob, ProbeResult};
use super::rcx_policy::{Check, Egress, Target};
use super::service_check::ProbeEnv;
use crate::common::TargetAddr;
use crate::tunnel::Engine;

/// Probe timeout (probeTimeout, plan.go:10).
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// The latency probe target (defaultTestURL, delay.go:15).
pub const PROBE_URL: &str = "https://www.gstatic.com/generate_204";
/// Echo response body cap (rcxEchoBodyLimit, rcx_check.go:29).
const ECHO_BODY_LIMIT: i64 = 4 * 1024;

/// User-bucket probes run at most 8 at a time (userCheckConcurrency,
/// engine.go:13-22).
static USER_SLOTS: Semaphore = Semaphore::const_new(8);

/// Run one planned job to completion (Go's `Engine.run`, engine.go:288-311).
pub async fn run_job(engine: &Arc<Engine>, job: &ProbeJob) -> ProbeResult {
    if !job.targets.is_empty() {
        return diagnose(engine, &job.targets).await;
    }
    // User-bucket jobs take a slot (engine.go:246-253).
    let _permit = if job.bucket == "user" {
        Some(USER_SLOTS.acquire().await.expect("user slots never close"))
    } else {
        None
    };
    let mut res = ProbeResult::default();
    match probe(engine, &job.node).await {
        Ok(ms) => res.ms = ms,
        Err(()) => {
            res.failed = true;
            return res;
        }
    }
    if res.ms <= 0 {
        res.failed = true;
        return res;
    }
    for (id, check) in &job.checks {
        let ok = check_node(engine, &job.node, check).await.is_ok();
        res.checks.insert(id.clone(), ok);
    }
    if let Some(egress) = &job.exit {
        let (votes, requests) = exit(engine, &job.node, egress).await;
        res.votes = votes;
        res.requests = requests;
    }
    res
}

/// Latency through a node: any status counts, the delay is the fact
/// (Go's `rcxProber.Probe` → `proxy.URLTest`, rcx_runtime.go:178-185).
async fn probe(engine: &Arc<Engine>, node: &str) -> Result<i64, ()> {
    let env = ProbeEnv::new(engine.clone(), node.to_string(), PROBE_TIMEOUT);
    let (_, ms) = env.get_body(PROBE_URL, 0).await?;
    Ok(ms)
}

/// One reachability check through a node (rcxReach, rcx_check.go:74-105):
/// HTTP is a HEAD with an expected status, TLS is a handshake, anything
/// else is a TCP connect. Checks dial through the adapter itself, not
/// the hooked proxy: a site the node cannot reach is a fact about the
/// site, never a failed dial of the node.
async fn check_node(engine: &Arc<Engine>, node: &str, check: &Check) -> Result<(), ()> {
    if !check.http.is_empty() {
        let env = ProbeEnv::new(engine.clone(), node.to_string(), PROBE_TIMEOUT);
        let (status, _) = env.head_status(&check.http).await?;
        if !check.expect.is_empty() && !check.expect.contains(&(status as i64)) {
            return Err(());
        }
        return Ok(());
    }
    if !check.tls.is_empty() {
        let target = parse_target(&check.tls).ok_or(())?;
        let stream = tokio::time::timeout(
            PROBE_TIMEOUT,
            engine.dial_named(node, &target),
        )
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
        let (host, _) = split_host_port(&check.tls);
        let sni = if check.sni.is_empty() {
            host
        } else {
            check.sni.clone()
        };
        // Reachability only: an IP endpoint has no name to verify
        // against (verify=false).
        tokio::time::timeout(
            PROBE_TIMEOUT,
            crate::adapter::tls::connect_tls_http1(&sni, stream, false),
        )
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
        return Ok(());
    }
    let target = parse_target(&check.tcp).ok_or(())?;
    let stream = tokio::time::timeout(PROBE_TIMEOUT, engine.dial_named(node, &target))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    drop(stream);
    Ok(())
}

/// Direct diagnostics, every target at once; one slow endpoint never
/// delays the verdict on the others past the probe timeout (engine.go:314-331).
async fn diagnose(engine: &Arc<Engine>, targets: &[Target]) -> ProbeResult {
    let mut res = ProbeResult::default();
    let mut tasks = Vec::new();
    for t in targets {
        let engine = engine.clone();
        let t = t.clone();
        tasks.push(tokio::spawn(async move {
            let ok = diagnose_one(&engine, &t).await.is_ok();
            (t.key(), ok)
        }));
    }
    for task in tasks {
        if let Ok((key, ok)) = task.await {
            res.diag.insert(key, ok);
        }
    }
    res
}

/// One diagnostic target through DIRECT (rcxProber.Diagnose,
/// rcx_check.go:57-73).
async fn diagnose_one(engine: &Arc<Engine>, target: &Target) -> Result<(), ()> {
    match target.kind.as_str() {
        "http" => {
            let env = ProbeEnv::new(engine.clone(), String::new(), PROBE_TIMEOUT);
            let _ = env.head_status(&target.addr).await?;
            Ok(())
        }
        "tls" => {
            let addr = if target.addr.contains(':') {
                target.addr.clone()
            } else {
                format!("{}:443", target.addr)
            };
            let target_addr = parse_target(&addr).ok_or(())?;
            let stream = tokio::time::timeout(PROBE_TIMEOUT, engine.dial(&target_addr))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            let (host, _) = split_host_port(&addr);
            tokio::time::timeout(
                PROBE_TIMEOUT,
                crate::adapter::tls::connect_tls_http1(&host, stream, false),
            )
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
            Ok(())
        }
        _ => {
            let target_addr = parse_target(&target.addr).ok_or(())?;
            let stream = tokio::time::timeout(PROBE_TIMEOUT, engine.dial(&target_addr))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            drop(stream);
            Ok(())
        }
    }
}

/// Exit country through a node (rcxProber.Exit, rcx_check.go:139-173):
/// echo services one at a time until the votes settle; each answer is
/// one vote, and the GeoIP database is another for the address it
/// reports. The whole round shares one 10 s deadline.
async fn exit(engine: &Arc<Engine>, node: &str, egress: &Egress) -> (Vec<ExitVote>, u64) {
    let env = ProbeEnv::new(engine.clone(), node.to_string(), 2 * PROBE_TIMEOUT);
    let deadline = Instant::now() + 2 * PROBE_TIMEOUT;
    let mut votes = Vec::new();
    let mut requests = 0u64;
    for echo in &egress.echo {
        if Instant::now() >= deadline {
            break;
        }
        requests += 1;
        let Ok((body, _)) = env.get_body(echo, ECHO_BODY_LIMIT).await else {
            continue;
        };
        let (ip, country) = parse_echo(&body);
        if !country.is_empty() {
            votes.push(ExitVote {
                source: url_host(echo),
                country,
            });
        }
        if let Some(ip) = ip {
            if let Some(code) = engine.geo.geoip.lookup(ip) {
                if !votes.iter().any(|v| v.source == "mmdb") {
                    votes.push(ExitVote {
                        source: "mmdb".to_string(),
                        country: code,
                    });
                }
            }
        }
        if votes_settled(&votes, egress.agree) {
            break;
        }
    }
    // The first echo request is free (engine.go:308).
    (votes, requests.saturating_sub(1))
}

/// Votes are settled once enough agree, or once two disagree: no further
/// echo can make a split verdict trustworthy (rcxVotesSettled,
/// rcx_check.go:176-188).
fn votes_settled(votes: &[ExitVote], agree: i64) -> bool {
    let mut seen: HashMap<String, i64> = HashMap::new();
    for v in votes {
        *seen.entry(v.country.to_uppercase()).or_insert(0) += 1;
    }
    if seen.len() > 1 {
        return true;
    }
    seen.values().any(|&n| n >= agree.max(1))
}

/// Read the common echo formats: Cloudflare's key=value trace, a JSON
/// object, or a bare address (rcxParseEcho, rcx_check.go:191-220).
fn parse_echo(body: &str) -> (Option<IpAddr>, String) {
    if let Ok(object) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(obj) = object.as_object() {
            let mut ip = None;
            for key in ["ip", "query", "ip_addr"] {
                if let Some(text) = obj.get(key).and_then(|v| v.as_str()) {
                    if let Ok(addr) = text.parse::<IpAddr>() {
                        ip = Some(addr);
                        break;
                    }
                }
            }
            for key in ["country_code", "countryCode", "country"] {
                if let Some(text) = obj.get(key).and_then(|v| v.as_str()) {
                    if text.len() == 2 {
                        return (ip, text.to_string());
                    }
                }
            }
            return (ip, String::new());
        }
    }
    let trimmed = body.trim();
    if let Ok(addr) = trimmed.parse::<IpAddr>() {
        return (Some(addr), String::new());
    }
    let mut ip = None;
    let mut country = String::new();
    for line in body.lines() {
        let (key, value) = match line.split_once('=') {
            Some((k, v)) => (k, v),
            None => continue,
        };
        match key {
            "ip" => ip = value.parse::<IpAddr>().ok(),
            "loc" => country = value.to_string(),
            _ => {}
        }
    }
    (ip, country)
}

fn url_host(url: &str) -> String {
    let after_scheme = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    after_scheme
        .split_once('/')
        .map(|(a, _)| a)
        .unwrap_or(after_scheme)
        .to_string()
}

fn split_host_port(addr: &str) -> (String, u16) {
    match addr.rsplit_once(':') {
        Some((host, port)) => (
            host.trim_matches(|c| c == '[' || c == ']').to_string(),
            port.parse().unwrap_or(0),
        ),
        None => (addr.to_string(), 0),
    }
}

fn parse_target(addr: &str) -> Option<TargetAddr> {
    let (host, port) = split_host_port(addr);
    if port == 0 {
        return None;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => Some(TargetAddr::Ip(ip, port)),
        Err(_) => Some(TargetAddr::Domain(host, port)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_echo_reads_trace_json_and_bare_ip() {
        let (ip, country) = parse_echo("ip=203.0.113.7\nloc=JP\n");
        assert_eq!(ip.unwrap().to_string(), "203.0.113.7");
        assert_eq!(country, "JP");
        let (ip, country) = parse_echo(r#"{"ip":"198.51.100.9","country_code":"US"}"#);
        assert_eq!(ip.unwrap().to_string(), "198.51.100.9");
        assert_eq!(country, "US");
        let (ip, country) = parse_echo("192.0.2.44\n");
        assert_eq!(ip.unwrap().to_string(), "192.0.2.44");
        assert!(country.is_empty());
        let (ip, country) = parse_echo(r#"{"query":"203.0.113.1"}"#);
        assert_eq!(ip.unwrap().to_string(), "203.0.113.1");
        assert!(country.is_empty());
    }

    #[test]
    fn votes_settle_on_agreement_or_split() {
        let one = vec![ExitVote {
            source: "a".to_string(),
            country: "JP".to_string(),
        }];
        assert!(!votes_settled(&one, 2));
        let two = vec![
            ExitVote {
                source: "a".to_string(),
                country: "JP".to_string(),
            },
            ExitVote {
                source: "b".to_string(),
                country: "JP".to_string(),
            },
        ];
        assert!(votes_settled(&two, 2));
        let split = vec![
            ExitVote {
                source: "a".to_string(),
                country: "JP".to_string(),
            },
            ExitVote {
                source: "b".to_string(),
                country: "US".to_string(),
            },
        ];
        assert!(votes_settled(&split, 2));
        assert!(!votes_settled(&[], 2));
    }

    #[test]
    fn parse_target_splits_ip_and_domain() {
        assert!(matches!(
            parse_target("example.com:443"),
            Some(TargetAddr::Domain(_, 443))
        ));
        assert!(matches!(
            parse_target("203.0.113.7:80"),
            Some(TargetAddr::Ip(_, 80))
        ));
        assert!(parse_target("example.com").is_none());
    }

    /// A local TCP listener proves the TCP check path end to end
    /// without live egress.
    #[tokio::test]
    async fn tcp_check_succeeds_against_a_local_listener() {
        // The engine is process-global: hold the install lock for the
        // whole test, as the other engine tests do.
        let _engine_guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let engine = test_engine().await;
        let check = Check {
            tcp: format!("127.0.0.1:{}", port),
            ..Default::default()
        };
        assert!(check_node(&engine, "DIRECT", &check).await.is_ok());
        let refused = Check {
            tcp: "127.0.0.1:1".to_string(),
            ..Default::default()
        };
        assert!(check_node(&engine, "DIRECT", &refused).await.is_err());
    }

    /// A local HTTP server proves the HEAD check path (status + expect).
    #[tokio::test]
    async fn http_check_reads_status_and_expect() {
        let _engine_guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        let engine = test_engine().await;
        let ok = Check {
            http: format!("http://127.0.0.1:{}/", port),
            expect: vec![204],
            ..Default::default()
        };
        assert!(check_node(&engine, "DIRECT", &ok).await.is_ok());
        let wrong = Check {
            http: format!("http://127.0.0.1:{}/", port),
            expect: vec![200],
            ..Default::default()
        };
        assert!(check_node(&engine, "DIRECT", &wrong).await.is_err());
    }

    /// A minimal engine with the DIRECT outbound, as the rcx tests
    /// install one.
    async fn test_engine() -> Arc<Engine> {
        let _ = crate::mobile::block_on(crate::runtime_state::apply_config(
            crate::config::Config::from_str(
                "proxies:\n  - {name: n1, type: direct}\nproxy-groups:\n  - {name: g1, type: select, proxies: [n1, DIRECT]}\n",
            )
            .unwrap(),
            std::path::PathBuf::from("c.yaml"),
            std::path::PathBuf::from("."),
        ));
        crate::runtime_state::engine().await.unwrap()
    }
}
