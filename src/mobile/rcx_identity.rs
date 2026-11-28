//! Member identity (D2 step d, foundation): a port of Go
//! `core/rcx/identity.go`. `Resolve` assigns every node a stable key:
//! by its full configuration, else by a unique endpoint, else by a
//! unique provider and name on the same server. A key is never handed
//! to two nodes of one refresh. A subscription refresh that rotates
//! credentials or renames keeps the node's history — cooldowns and
//! evidence attach to the key, not the name.
//!
//! Fingerprints are stored only as salted HMACs (first 12 bytes of
//! HMAC-SHA256, base64url without padding). The salt is 32 random
//! bytes, generated once and persisted in the snapshot.

use std::collections::HashSet;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use super::rcx_decide::Node;

pub const MAX_IDENTITIES: usize = 4096;

pub fn digest(salt: &[u8], parts: &[&str]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(salt).expect("HMAC takes any key size");
    for part in parts {
        mac.update(part.as_bytes());
        mac.update(&[0]);
    }
    let sum = mac.finalize().into_bytes();
    URL_SAFE_NO_PAD.encode(&sum[..12])
}

/// The network-env digest: `digest(salt, "net", id)` (identity.go:39,
/// machine.go:938). The raw network ID is never stored.
pub fn digest_net(salt: &[u8], id: &str) -> String {
    digest(salt, &["net", id])
}

fn digest_or_empty(salt: &[u8], value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        digest(salt, &[value])
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum IdentityMatch {
    #[serde(rename = "strong")]
    Strong,
    #[serde(rename = "endpoint")]
    Endpoint,
    #[serde(rename = "name")]
    Name,
    #[serde(rename = "new")]
    New,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Identity {
    pub key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub strong: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
    #[serde(rename = "seenAt")]
    pub seen_at: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IdentityIndex {
    #[serde(default)]
    pub entries: Vec<Identity>,
}

impl IdentityIndex {
    pub fn resolve(
        &mut self,
        salt: &[u8],
        nodes: &[Node],
        now: i64,
    ) -> (Vec<String>, Vec<IdentityMatch>) {
        let mut by_strong: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        let mut by_endpoint: std::collections::HashMap<String, Vec<usize>> =
            std::collections::HashMap::new();
        let mut by_name: std::collections::HashMap<String, Vec<usize>> =
            std::collections::HashMap::new();
        for (i, entry) in self.entries.iter().enumerate() {
            if !entry.strong.is_empty() {
                by_strong.insert(entry.strong.clone(), i);
            }
            if !entry.endpoint.is_empty() {
                by_endpoint
                    .entry(entry.endpoint.clone())
                    .or_default()
                    .push(i);
            }
            by_name
                .entry(format!("{}\x00{}", entry.provider, entry.name))
                .or_default()
                .push(i);
        }
        let mut claimed: HashSet<String> = HashSet::new();
        // A candidate is unique when exactly one unclaimed entry matches
        // (and, for name matches, on the same server digest).
        let unique = |candidates: &[usize],
                      entries: &[Identity],
                      claimed: &HashSet<String>,
                      server: &str|
         -> Option<usize> {
            let mut found: Option<usize> = None;
            for &c in candidates {
                let e = &entries[c];
                if claimed.contains(&e.key) || (!server.is_empty() && e.server != server) {
                    continue;
                }
                if found.is_some() {
                    return None;
                }
                found = Some(c);
            }
            found
        };
        let mut keys = Vec::with_capacity(nodes.len());
        let mut matches = Vec::with_capacity(nodes.len());
        for node in nodes {
            let strong = digest_or_empty(salt, &node.strong);
            let endpoint = digest_or_empty(salt, &node.endpoint);
            let server = digest_or_empty(salt, &node.server);
            let mut entry_idx: Option<usize> = None;
            let mut m = IdentityMatch::New;
            if !strong.is_empty() {
                if let Some(&i) = by_strong.get(&strong) {
                    if !claimed.contains(&self.entries[i].key) {
                        entry_idx = Some(i);
                        m = IdentityMatch::Strong;
                    }
                }
            }
            if entry_idx.is_none() && !endpoint.is_empty() {
                if let Some(candidates) = by_endpoint.get(&endpoint) {
                    if let Some(i) = unique(candidates, &self.entries, &claimed, "") {
                        entry_idx = Some(i);
                        m = IdentityMatch::Endpoint;
                    }
                }
            }
            if entry_idx.is_none() {
                let name_key = format!("{}\x00{}", node.provider, node.name);
                if let Some(candidates) = by_name.get(&name_key) {
                    if let Some(i) = unique(candidates, &self.entries, &claimed, &server) {
                        entry_idx = Some(i);
                        m = IdentityMatch::Name;
                    }
                }
            }
            let idx = match entry_idx {
                Some(i) => i,
                None => {
                    let mut key = digest(
                        salt,
                        &["key", &node.strong, &node.provider, &node.name, &node.server],
                    );
                    while claimed.contains(&key) {
                        key = digest(salt, &["key", &key]);
                    }
                    self.entries.push(Identity {
                        key: key.clone(),
                        strong: String::new(),
                        endpoint: String::new(),
                        name: node.name.clone(),
                        provider: node.provider.clone(),
                        server: String::new(),
                        seen_at: now,
                    });
                    self.entries.len() - 1
                }
            };
            claimed.insert(self.entries[idx].key.clone());
            let entry = &mut self.entries[idx];
            entry.strong = strong;
            entry.endpoint = endpoint;
            entry.server = server;
            entry.name = node.name.clone();
            entry.provider = node.provider.clone();
            entry.seen_at = now;
            keys.push(entry.key.clone());
            matches.push(m);
        }
        self.trim();
        (keys, matches)
    }

    fn trim(&mut self) {
        if self.entries.len() <= MAX_IDENTITIES {
            return;
        }
        self.entries.sort_by(|a, b| b.seen_at.cmp(&a.seen_at));
        self.entries.truncate(MAX_IDENTITIES);
    }

    pub fn known(&self) -> HashSet<String> {
        self.entries.iter().map(|e| e.key.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, strong: &str, endpoint: &str, server: &str) -> Node {
        Node {
            name: name.to_string(),
            provider: "p".to_string(),
            strong: strong.to_string(),
            endpoint: endpoint.to_string(),
            server: server.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn digest_is_stable_and_short() {
        let salt = [7u8; 32];
        assert_eq!(digest(&salt, &["a", "b"]), digest(&salt, &["a", "b"]));
        assert_ne!(digest(&salt, &["a", "b"]), digest(&salt, &["a", "c"]));
        // 12 bytes -> 16 base64url chars, no padding.
        assert_eq!(digest(&salt, &["a"]).len(), 16);
        assert!(!digest(&salt, &["a"]).contains('='));
    }

    #[test]
    fn identity_survives_credential_rotation_and_renames() {
        // Mirrors Go's TestIdentitySurvivesCredentialRotationAndRenames.
        let salt = [3u8; 32];
        let mut ix = IdentityIndex::default();
        let nodes = vec![
            node("a", "strong-a", "ep-a", "s1"),
            node("b", "strong-b", "ep-b", "s1"),
        ];
        let (keys1, m1) = ix.resolve(&salt, &nodes, 1000);
        assert_eq!(m1, vec![IdentityMatch::New, IdentityMatch::New]);
        // Same nodes again: same keys, matched by strong config.
        let (keys2, m2) = ix.resolve(&salt, &nodes, 2000);
        assert_eq!(keys1, keys2);
        assert_eq!(m2, vec![IdentityMatch::Strong, IdentityMatch::Strong]);
        // Rotated credential, same endpoint: key survives via endpoint.
        let rotated = vec![
            node("a", "strong-a2", "ep-a", "s1"),
            node("b", "strong-b", "ep-b", "s1"),
        ];
        let (keys3, m3) = ix.resolve(&salt, &rotated, 3000);
        assert_eq!(keys3[0], keys1[0]);
        assert_eq!(m3[0], IdentityMatch::Endpoint);
        assert_eq!(keys3[1], keys1[1]);
        // Renamed, same endpoint: key survives, name updated.
        let renamed = vec![node("a-renamed", "strong-a3", "ep-a", "s1")];
        let (keys4, m4) = ix.resolve(&salt, &renamed, 4000);
        assert_eq!(keys4[0], keys1[0]);
        assert_eq!(m4[0], IdentityMatch::Endpoint);
        assert_eq!(ix.entries.iter().find(|e| e.key == keys1[0]).unwrap().name, "a-renamed");
        // A genuinely new node gets a new key and never collides.
        let new_node = vec![node("c", "strong-c", "ep-c", "s2")];
        let (keys5, m5) = ix.resolve(&salt, &new_node, 5000);
        assert_eq!(m5, vec![IdentityMatch::New]);
        assert!(!keys1.contains(&keys5[0]));
        // Stored entries hold no credential in the clear.
        let dump = serde_json::to_string(&ix).unwrap();
        assert!(!dump.contains("strong-a"));
        assert!(!dump.contains("ep-a"));
    }

    #[test]
    fn duplicate_identical_nodes_get_different_keys() {
        let salt = [9u8; 32];
        let mut ix = IdentityIndex::default();
        let nodes = vec![
            node("dup", "s", "e", "srv"),
            node("dup", "s", "e", "srv"),
        ];
        let (keys, _) = ix.resolve(&salt, &nodes, 1000);
        assert_ne!(keys[0], keys[1]);
    }
}
