//! Chain inspection for the App's chain editor, mirroring Go's
//! `handleInspectChain` / `chainIndex.analyze` (core/chains.go):
//! given a candidate chain (hops, an optional slot being edited, a
//! target group and a main-group hint), report the issues, the exit
//! hop's leaves, per-hop UDP carriage, and — for the slot — which
//! candidate hops would be blocked and why.
//!
//! The index is built from the live engine's outbound manager when one
//! exists (fully resolved groups, provider leaves already materialized);
//! without an engine it falls back to parsing the running config file.
//! Two Go features have no Rust counterpart and are skipped, not faked:
//! fingerprint-based heal/suggest (the Rust `ChainSpec` carries no
//! fingerprints) and provider-pending states (providers are resolved at
//! engine load, so a named provider hop is simply unknown here).

use std::collections::{HashMap, HashSet};

use serde::Serialize;
use serde_json::{json, Value};

use super::{block_on, err, ok, MethodCall};
use crate::config::Config;

/// Issue codes, identical to Go's `chain*` constants so the App's
/// editor (and its localized strings) keep working.
const MISSING_HOP: &str = "missingHop";
const UNCHAINABLE_HOP: &str = "unchainableHop";
const LOOP: &str = "loop";
const EMPTY_EXIT: &str = "emptyExit";
const UDP_TRANSPORT_MISSING: &str = "udpTransportMissing";
const DIALER_REPLACED: &str = "dialerReplaced";
const MAIN_GROUP_AUTOMATIC: &str = "mainGroupAutomatic";
const MISSING_TARGET: &str = "missingTarget";

/// Codes that block a candidate in the slot picker.
fn is_blocking(code: &str) -> bool {
    matches!(
        code,
        LOOP | UDP_TRANSPORT_MISSING | EMPTY_EXIT | UNCHAINABLE_HOP
    )
}

const BUILTINS: [&str; 7] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "PASS-RULE",
    "COMPATIBLE",
    "GLOBAL",
];

/// Proxy kinds that cannot be chained behind another hop (Go's
/// `chainUnchainableTypes`).
fn is_unchainable_kind(kind: &str) -> bool {
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "direct" | "reject" | "rejectdrop" | "dns" | "rematch" | "pass" | "passrule"
            | "compatible"
    )
}

/// Group kinds a chain can pass through (Go's `groupAdapterTypes`).
/// Any other group type (e.g. `relay`) can only be an entry hop.
fn is_chainable_group_kind(kind: &str) -> bool {
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "select" | "url-test" | "fallback" | "load-balance"
    )
}

/// Proxy kinds whose transport itself needs UDP from the previous hop
/// (Go's `needsUDPTransport`, Rust-supported subset).
fn needs_udp_kind(kind: &str) -> bool {
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "hysteria" | "hysteria2" | "tuic" | "wireguard" | "shadowquic" | "zerotier"
    )
}

/// Whether a leaf of this kind can carry UDP at all (Go's `leaf.udp`:
/// http/ssh cannot; everything else chainable can).
fn carries_udp_kind(kind: &str) -> bool {
    !matches!(kind.to_ascii_lowercase().as_str(), "http" | "ssh")
}

#[derive(Debug, Clone, Serialize)]
struct ChainIssue {
    hop: i64,
    code: String,
    #[serde(rename = "suggest", skip_serializing_if = "Vec::is_empty")]
    suggest: Vec<String>,
    /// The hop whose candidate makes the issue (UDP mismatches); not
    /// serialized, like Go's unexported `cause`.
    #[serde(skip)]
    cause: i64,
}

impl ChainIssue {
    fn new(hop: i64, code: &str) -> Self {
        Self {
            hop,
            code: code.to_string(),
            suggest: Vec::new(),
            cause: -1,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct HopInfo {
    name: String,
    /// Issue code the hop itself carries (`missingHop`,
    /// `unchainableHop`), or empty.
    code: String,
    /// Resolved leaf proxy names (empty for builtins and missing hops).
    leaves: Vec<String>,
    /// Leaf kinds, parallel to `leaves`.
    kinds: Vec<String>,
    /// Whether the hop is a group (its leaves were resolved through it).
    is_group: bool,
    /// A non-chainable group type can only be an entry hop.
    entry_only: bool,
    /// Group names nested inside this hop (Go's `hop.contains`): the
    /// loop check is "earlier hop IS the target or CONTAINS it".
    contains: HashSet<String>,
}

impl HopInfo {
    /// Go's `carriesUDP`: every leaf carries UDP (vacuously true with
    /// no leaves, e.g. builtins).
    fn carries_udp(&self) -> bool {
        self.kinds.iter().all(|k| carries_udp_kind(k))
    }

    fn needs_udp(&self) -> bool {
        self.kinds.iter().any(|k| needs_udp_kind(k))
    }

    fn has_dialer(&self, dialer_proxies: &HashMap<String, String>) -> bool {
        self.leaves.iter().any(|l| dialer_proxies.contains_key(l))
    }
}

struct ChainIndex {
    /// Concrete proxy name -> kind.
    proxies: HashMap<String, String>,
    /// Group name -> (kind, members).
    groups: HashMap<String, (String, Vec<String>)>,
    /// Proxy name -> its configured dialer-proxy.
    dialer_proxies: HashMap<String, String>,
    /// Provider names (contents not loaded here).
    providers: HashSet<String>,
}

impl ChainIndex {
    fn from_config(cfg: &Config) -> Self {
        let mut proxies: HashMap<String, String> = HashMap::new();
        for p in &cfg.proxies {
            proxies.insert(p.name.clone(), p.kind.clone());
        }
        let mut groups: HashMap<String, (String, Vec<String>)> = HashMap::new();
        for g in &cfg.proxy_groups {
            groups.insert(g.name.clone(), (g.kind.clone(), g.proxies.clone()));
        }
        let providers: HashSet<String> = cfg.proxy_providers.keys().cloned().collect();
        Self {
            proxies,
            groups,
            dialer_proxies: HashMap::new(),
            providers,
        }
    }

    fn from_engine(engine: &crate::tunnel::Engine) -> Self {
        let mut proxies: HashMap<String, String> = HashMap::new();
        for (name, outbound) in &engine.outbounds.outbounds {
            proxies.insert(name.clone(), outbound.kind().to_string());
        }
        let mut groups: HashMap<String, (String, Vec<String>)> = HashMap::new();
        for (name, state) in &engine.outbounds.groups {
            groups.insert(
                name.clone(),
                (state.kind.clone(), state.members.clone()),
            );
        }
        let providers: HashSet<String> =
            engine.config.proxy_providers.keys().cloned().collect();
        Self {
            proxies,
            groups,
            dialer_proxies: engine.outbounds.dialer_proxies.clone(),
            providers,
        }
    }

    /// Expand a group hop (Go's `chainIndex.expand`): collect its leaf
    /// proxies and the nested group names it contains. Unchainable
    /// leaves are skipped; a non-chainable member group is recorded in
    /// `contains` but not recursed into. Cycle-safe.
    fn expand_group(
        &self,
        name: &str,
        leaves: &mut Vec<(String, String)>,
        contains: &mut HashSet<String>,
        visiting: &mut HashSet<String>,
    ) {
        if !visiting.insert(name.to_string()) {
            return;
        }
        let Some((_, members)) = self.groups.get(name) else {
            return;
        };
        for member in members.clone() {
            if let Some(kind) = self.proxies.get(&member) {
                if !is_unchainable_kind(kind) {
                    leaves.push((member.clone(), kind.clone()));
                }
            } else if let Some((kind, _)) = self.groups.get(&member) {
                contains.insert(member.clone());
                if is_chainable_group_kind(kind) {
                    self.expand_group(&member, leaves, contains, visiting);
                }
            }
        }
        visiting.remove(name);
    }

    fn hop(&self, name: &str) -> HopInfo {
        if BUILTINS.contains(&name) {
            // Every builtin is unchainable as a hop, DIRECT included.
            return HopInfo {
                name: name.to_string(),
                code: UNCHAINABLE_HOP.to_string(),
                ..Default::default()
            };
        }
        if let Some(kind) = self.proxies.get(name) {
            if is_unchainable_kind(kind) {
                return HopInfo {
                    name: name.to_string(),
                    code: UNCHAINABLE_HOP.to_string(),
                    leaves: vec![name.to_string()],
                    kinds: vec![kind.clone()],
                    is_group: false,
                    ..Default::default()
                };
            }
            return HopInfo {
                name: name.to_string(),
                leaves: vec![name.to_string()],
                kinds: vec![kind.clone()],
                is_group: false,
                ..Default::default()
            };
        }
        if let Some((kind, _)) = self.groups.get(name) {
            let mut leaves: Vec<(String, String)> = Vec::new();
            let mut contains: HashSet<String> = HashSet::new();
            let mut visiting: HashSet<String> = HashSet::new();
            self.expand_group(name, &mut leaves, &mut contains, &mut visiting);
            let (leaves, kinds): (Vec<String>, Vec<String>) =
                leaves.into_iter().unzip();
            return HopInfo {
                name: name.to_string(),
                code: String::new(),
                leaves,
                kinds,
                is_group: true,
                entry_only: !is_chainable_group_kind(kind),
                contains,
            };
        }
        if self.providers.contains(name) {
            // A provider's leaves are not in this index; treat it as an
            // empty group so the analysis flags an empty exit rather than
            // inventing members.
            return HopInfo {
                name: name.to_string(),
                ..Default::default()
            };
        }
        HopInfo {
            name: name.to_string(),
            code: MISSING_HOP.to_string(),
            ..Default::default()
        }
    }

    /// Candidates for the slot picker: builtins, then proxies, then
    /// groups, each sorted for a stable order.
    fn candidates(&self) -> Vec<String> {
        let mut names: Vec<String> = BUILTINS.iter().map(|s| s.to_string()).collect();
        let mut rest: Vec<String> = self
            .proxies
            .keys()
            .chain(self.groups.keys())
            .cloned()
            .collect();
        rest.sort();
        rest.dedup();
        names.extend(rest);
        names
    }

    /// The main group: the explicit target when it names a group, else
    /// the first non-GLOBAL group with members (the same default the
    /// chain materializer uses).
    fn main_group(&self, hint: &str) -> String {
        if !hint.is_empty() {
            if let Some((_, members)) = self.groups.get(hint) {
                if !members.is_empty() {
                    return hint.to_string();
                }
            }
        }
        let mut names: Vec<&String> = self.groups.keys().collect();
        names.sort();
        for name in names {
            if name.eq_ignore_ascii_case("GLOBAL") {
                continue;
            }
            if let Some((_, members)) = self.groups.get(name) {
                if !members.is_empty() {
                    return name.clone();
                }
            }
        }
        String::new()
    }
}

struct Analysis {
    issues: Vec<ChainIssue>,
    hops: Vec<HopInfo>,
    /// Per-hop UDP carriage, parallel to `hops`.
    carry: Vec<bool>,
    target: String,
}

fn analyze(ix: &ChainIndex, hops: &[String], target_group: Option<&str>, hint: &str, offered: bool) -> Analysis {
    let mut issues: Vec<ChainIssue> = Vec::new();
    let mut hop_infos: Vec<HopInfo> = Vec::new();
    if hops.len() < 2 {
        issues.push(ChainIssue::new(-1, EMPTY_EXIT));
    }
    for (i, name) in hops.iter().enumerate() {
        let hop = ix.hop(name);
        if hop.code == MISSING_HOP {
            issues.push(ChainIssue::new(i as i64, MISSING_HOP));
        } else if !hop.code.is_empty() {
            issues.push(ChainIssue::new(i as i64, &hop.code));
        } else if i > 0 && hop.entry_only {
            issues.push(ChainIssue::new(i as i64, UNCHAINABLE_HOP));
        } else if i > 0 && hop.leaves.is_empty() {
            issues.push(ChainIssue::new(i as i64, EMPTY_EXIT));
        }
        hop_infos.push(hop);
    }
    let mut target = String::new();
    if offered {
        target = resolve_target(ix, &mut issues, target_group, hint);
    }
    // An entry picked before its exit is still an entry, so it is
    // checked too.
    if !target.is_empty() {
        let end = hop_infos.len().saturating_sub(1).max(1).min(hop_infos.len());
        for (i, hop) in hop_infos.iter().enumerate().take(end) {
            if hop.name == target || hop.contains.contains(&target) {
                issues.push(ChainIssue::new(i as i64, LOOP));
            }
        }
    }
    // UDP carriage: a hop that needs UDP (hysteria2/tuic/wireguard)
    // fails when an earlier hop cannot carry it; a leaf whose dial is
    // already chained through another proxy is flagged as replaced.
    let carry: Vec<bool> = hop_infos.iter().map(|h| h.carries_udp()).collect();
    let mut lacking: i64 = -1;
    for i in 1..hop_infos.len() {
        if lacking < 0 && !carry[i - 1] {
            lacking = (i - 1) as i64;
        }
        let hop = &hop_infos[i];
        if !hop.code.is_empty() {
            continue;
        }
        if hop.has_dialer(&ix.dialer_proxies) {
            issues.push(ChainIssue::new(i as i64, DIALER_REPLACED));
        }
        if hop.needs_udp() && lacking >= 0 {
            let mut issue = ChainIssue::new(i as i64, UDP_TRANSPORT_MISSING);
            issue.cause = lacking;
            issues.push(issue);
        }
    }
    Analysis {
        issues,
        hops: hop_infos,
        carry,
        target,
    }
}

fn resolve_target(
    ix: &ChainIndex,
    issues: &mut Vec<ChainIssue>,
    target_group: Option<&str>,
    hint: &str,
) -> String {
    let target = match target_group {
        Some(t) if !t.is_empty() => {
            if ix.groups.contains_key(t) {
                t.to_string()
            } else {
                // A script may have renamed the group; match on the
                // plain (letters/digits/spaces) name, as Go does.
                let want = plain_group_name(t);
                let mut found = String::new();
                let mut names: Vec<&String> = ix.groups.keys().collect();
                names.sort();
                for name in names {
                    if plain_group_name(name) == want {
                        found = name.clone();
                        break;
                    }
                }
                found
            }
        }
        _ => ix.main_group(hint),
    };
    if target.is_empty() {
        issues.push(ChainIssue::new(-1, MISSING_TARGET));
        return String::new();
    }
    match ix.groups.get(&target) {
        Some((kind, _)) if kind.eq_ignore_ascii_case("select") => target,
        _ => {
            // A non-select target cannot offer the chain: report it and
            // leave the target unset (so the loop check is skipped, as
            // in Go).
            let mut issue = ChainIssue::new(-1, MAIN_GROUP_AUTOMATIC);
            let mut names: Vec<&String> = ix.groups.keys().collect();
            names.sort();
            for name in names {
                if let Some((kind, _)) = ix.groups.get(name) {
                    if kind.eq_ignore_ascii_case("select") {
                        issue.suggest = vec![name.clone()];
                        break;
                    }
                }
            }
            issues.push(issue);
            String::new()
        }
    }
}

fn plain_group_name(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_alphanumeric() || c.is_whitespace())
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn handle_inspect_chain(call: &MethodCall) -> Vec<u8> {
    let args = &call.arguments;
    let hops: Vec<String> = args
        .get("hops")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let slot: Option<i64> = args.get("slot").and_then(|v| v.as_i64());
    let target_group: Option<String> = args
        .get("target-group")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let hint: String = args
        .get("main-group-hint")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let index = match block_on(async { load_index().await }) {
        Ok(Ok(ix)) => ix,
        Ok(Err(e)) | Err(e) => return err(&call.id, "invalid_arguments", e),
    };
    let offered = true;
    let analysis = analyze(
        &index,
        &hops,
        target_group.as_deref(),
        &hint,
        offered,
    );
    let mut inspection = json!({
        "issues": analysis.issues,
        "leaves": [],
        "udp": analysis.carry,
        "blocked": {},
    });
    if analysis.hops.len() > 1 {
        if let Some(last) = analysis.hops.last() {
            inspection["leaves"] = Value::Array(
                last.leaves
                    .iter()
                    .map(|l| Value::String(l.clone()))
                    .collect(),
            );
        }
    }
    if let Some(slot) = slot {
        if slot >= 0 && slot <= hops.len() as i64 {
            let mut blocked = serde_json::Map::new();
            for candidate in index.candidates() {
                let mut trial = hops.clone();
                let s = slot as usize;
                if s < trial.len() {
                    trial[s] = candidate.clone();
                } else {
                    trial.push(candidate.clone());
                }
                let a = analyze(&index, &trial, target_group.as_deref(), &hint, offered);
                for issue in &a.issues {
                    if is_blocking(&issue.code)
                        && (issue.hop == slot || issue.cause == slot)
                    {
                        blocked.insert(candidate.clone(), Value::String(issue.code.clone()));
                        break;
                    }
                }
            }
            inspection["blocked"] = Value::Object(blocked);
        }
    }
    ok(&call.id, inspection)
}

async fn load_index() -> Result<ChainIndex, String> {
    if let Some(engine) = crate::runtime_state::engine().await {
        return Ok(ChainIndex::from_engine(&engine));
    }
    let home = super::home_dir().ok_or_else(|| "core home dir not set".to_string())?;
    let path = home.join("config.yaml");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
    let cfg = Config::from_str(&text).map_err(|e| e.to_string())?;
    Ok(ChainIndex::from_config(&cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_index() -> ChainIndex {
        let mut proxies = HashMap::new();
        proxies.insert("node-a".to_string(), "vless".to_string());
        proxies.insert("node-b".to_string(), "vmess".to_string());
        proxies.insert("hyst".to_string(), "hysteria2".to_string());
        proxies.insert("http-node".to_string(), "http".to_string());
        let mut groups = HashMap::new();
        groups.insert(
            "Proxy".to_string(),
            ("select".to_string(), vec!["node-a".to_string(), "node-b".to_string()]),
        );
        groups.insert(
            "Auto".to_string(),
            ("url-test".to_string(), vec!["node-a".to_string()]),
        );
        groups.insert(
            "Outer".to_string(),
            ("select".to_string(), vec!["Proxy".to_string()]),
        );
        ChainIndex {
            proxies,
            groups,
            dialer_proxies: HashMap::new(),
            providers: HashSet::new(),
        }
    }

    #[test]
    fn missing_hop_and_empty_exit_are_reported() {
        let ix = test_index();
        let a = analyze(&ix, &["node-a".to_string(), "ghost".to_string()], None, "", true);
        assert!(a.issues.iter().any(|i| i.code == MISSING_HOP && i.hop == 1));
        let a = analyze(&ix, &["node-a".to_string()], None, "", true);
        assert!(a.issues.iter().any(|i| i.code == EMPTY_EXIT));
    }

    #[test]
    fn udp_need_behind_udp_carrier_is_fine_behind_http_is_not() {
        let ix = test_index();
        // A vless entry carries UDP, so a hysteria2 exit behind it is fine.
        let a = analyze(
            &ix,
            &["node-a".to_string(), "hyst".to_string()],
            None,
            "",
            true,
        );
        assert!(!a.issues.iter().any(|i| i.code == UDP_TRANSPORT_MISSING));
        // An http entry cannot carry UDP, so the same exit is blocked
        // (and the cause points at the entry hop).
        let a = analyze(
            &ix,
            &["http-node".to_string(), "hyst".to_string()],
            None,
            "",
            true,
        );
        assert!(a.issues.iter().any(|i| i.code == UDP_TRANSPORT_MISSING));
    }

    #[test]
    fn loop_through_target_group_is_reported() {
        let ix = test_index();
        // The entry IS the target group: the chain routes back into the
        // group its exit is offered to.
        let a = analyze(
            &ix,
            &["Proxy".to_string(), "node-b".to_string()],
            Some("Proxy"),
            "",
            true,
        );
        assert!(a.issues.iter().any(|i| i.code == LOOP && i.hop == 0));
        // A group containing the target nests the same loop.
        let a = analyze(
            &ix,
            &["Outer".to_string(), "node-b".to_string()],
            Some("Proxy"),
            "",
            true,
        );
        assert!(a.issues.iter().any(|i| i.code == LOOP && i.hop == 0));
        // A mere member of the target group is not a loop.
        let a = analyze(
            &ix,
            &["node-a".to_string(), "node-b".to_string()],
            Some("Proxy"),
            "",
            true,
        );
        assert!(!a.issues.iter().any(|i| i.code == LOOP));
    }
}
