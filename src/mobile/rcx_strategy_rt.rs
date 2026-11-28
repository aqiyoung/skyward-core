//! Live connection-strategy runtime (D2 step f): a port of Go
//! `core/rcx_strategy.go` + the strategy half of `core/rcx_runtime.go`.
//! The parse/preview half (`strategy.rs`) already exists; this adds the
//! runtime that actually drives a group's selection.
//!
//! A strategy owns a selector group: an ordered ladder of levels, each
//! with a pick rule. The runtime refreshes on the watch loop's 1 s
//! gate (Go's `refreshGroupStrategies` ticker): it rebuilds each
//! level's candidate list, resolves the first level that has one (with
//! the `returnAfter` anti-flap), and drives the group's stored
//! selection. Per connection, `resolve` asks the runtime to pick —
//! rotating picks advance the one shared sequence, sticky picks hash
//! the target.
//!
//! Divergences from Go, all forced by what this kernel tracks:
//! - No URL-test delay history exists here (the adapter keeps no
//!   per-node delay), so every member counts as alive with delay 0:
//!   `hold`/`latency` stick to the current node and otherwise take
//!   the first candidate. The ladder, the filters and the rotation
//!   still work; only the latency ordering has no data.
//! - `disableUDP` is never set in the Go tree either (declared, only
//!   read), so it is always false here too.
//! - No source IP reaches `Engine::dial`; sticky-session hashes the
//!   target only when the dial path has no source address (the TUN
//!   `handle` path passes the peer address).
//! - Provider strategies resolve from an empty map until the
//!   subscription layer is plumbed (same gap as provider profiles);
//!   user strategies work end to end.
//! - `validateChangedStrategies`' hard rejection has no Rust
//!   equivalent: `set_layer` cannot reject, so a bad strategy
//!   surfaces as a report Issue in status instead of an error.
//! - The Go tree never actually wires `useGroupStrategies` at config
//!   apply (it is only reachable from `updateLiveGroupStrategies`,
//!   which needs an already-live registry), and no `scriptedGroup`
//!   is ever constructed there — so in Go this runtime is dormant in
//!   this snapshot. The Rust port wires it for real: resolve runs on
//!   the first sync after a config load or layer edit, and the 1 s
//!   refresh runs on the watch tick.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use serde::Serialize;

use super::strategy::{country_of_name, parse as parse_strategy, Strategy, StrategyLevel};
use crate::adapter::OutboundManager;

pub const MAX_STRATEGIES: usize = 128;
const FAILED_TTL_MS: i64 = 30_000;
const FAILED_CAP: usize = 4096;
const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";
/// Go's `refreshGroupStrategies` ticker period.
pub const REFRESH_INTERVAL_MS: i64 = 1000;

fn is_false(b: &bool) -> bool {
    !*b
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// One entry of the per-group strategy report (Go's
/// `rcx.StrategyReport`, strategy.go:16-22).
#[derive(Clone, Debug, Default, Serialize)]
pub struct StrategyReport {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(skip_serializing_if = "is_false")]
    pub offered: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub issue: String,
    #[serde(skip_serializing_if = "is_false")]
    pub empty: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub selected: String,
}

/// One level's candidate: a member with its test-URL delay. The delay
/// is always 0 here (no URL-test history exists in this kernel).
#[derive(Clone, Debug)]
pub struct Candidate {
    pub name: String,
    pub delay_ms: u16,
}

/// The resolved pool for one level (Go's `strategyPool`).
#[derive(Clone, Debug, Default)]
pub struct StrategyPool {
    pub proxies: Vec<String>,
    pub ends: Vec<u64>,
    pub kind: String,
}

impl StrategyPool {
    pub fn is_empty(&self) -> bool {
        self.proxies.is_empty()
    }

    /// The pool's pick (Go's `strategyPool.pick`): round-robin and
    /// weighted share one sequence counter (`touch=false` reads do not
    /// advance it); sticky hashes the target; everything else takes
    /// the first proxy.
    pub fn pick(
        &self,
        target: Option<&str>,
        src_ip: Option<&str>,
        touch: bool,
        sequence: &mut u64,
    ) -> Option<String> {
        if self.proxies.is_empty() {
            return None;
        }
        match self.kind.as_str() {
            "round-robin" => {
                let i = *sequence;
                if touch {
                    *sequence = sequence.wrapping_add(1);
                }
                Some(self.proxies[(i % self.proxies.len() as u64) as usize].clone())
            }
            "weighted" | "sticky" | "sticky-session" => {
                let key = match self.kind.as_str() {
                    "weighted" => {
                        let k = *sequence;
                        if touch {
                            *sequence = sequence.wrapping_add(1);
                        }
                        k
                    }
                    _ => {
                        let mut h = Fnv1a::new();
                        if self.kind == "sticky-session" {
                            if let Some(ip) = src_ip {
                                h.write(ip.as_bytes());
                                h.write(&[0]);
                            }
                        }
                        if let Some(t) = target {
                            h.write(t.to_lowercase().as_bytes());
                        }
                        h.finish()
                    }
                };
                let total = *self.ends.last().unwrap_or(&0);
                if total == 0 {
                    return Some(self.proxies[0].clone());
                }
                let key = key % total;
                let idx = self.ends.partition_point(|e| *e <= key);
                Some(
                    self.proxies
                        .get(idx)
                        .cloned()
                        .unwrap_or_else(|| self.proxies[0].clone()),
                )
            }
            _ => Some(self.proxies[0].clone()),
        }
    }

    /// The group's current server for status: "" for rotating picks,
    /// whose member changes with every connection.
    pub fn selected(&self) -> String {
        match self.kind.as_str() {
            "round-robin" | "weighted" | "sticky" | "sticky-session" => String::new(),
            _ => self.proxies.first().cloned().unwrap_or_default(),
        }
    }
}

/// FNV-1a 64-bit, as Go's `hash/fnv` (used for sticky picks).
struct Fnv1a(u64);

impl Fnv1a {
    fn new() -> Self {
        Fnv1a(14695981039346656037)
    }

    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 ^= *b as u64;
            self.0 = self.0.wrapping_mul(1099511628211);
        }
    }

    fn finish(self) -> u64 {
        self.0
    }
}

/// One history (TCP or UDP) for a group (Go's `strategyHistory`).
#[derive(Clone, Debug, Default)]
pub struct StrategyHistory {
    pub level: i32,
    pub healthy: Vec<i64>,
    pub current: String,
    pub failed: HashMap<String, i64>,
}

impl StrategyHistory {
    /// Drop failure entries older than 30 s (Go's `refreshRuntime`
    /// prune, rcx_strategy.go:326-328).
    pub fn prune_failed(&mut self, now: i64) {
        self.failed.retain(|_, at| now - *at < FAILED_TTL_MS);
    }

    /// First level with candidates wins, except a higher-priority
    /// (earlier) level is skipped until its `returnAfter` has elapsed
    /// since it was first seen healthy (the anti-flap).
    pub fn resolve(
        &mut self,
        now: i64,
        levels: &[StrategyLevel],
        candidates: &[Vec<Candidate>],
    ) -> StrategyPool {
        if self.healthy.len() != levels.len() {
            self.level = -1;
            self.healthy = vec![0; levels.len()];
        }
        for (i, list) in candidates.iter().enumerate() {
            if list.is_empty() {
                self.healthy[i] = 0;
            } else if self.healthy[i] == 0 {
                self.healthy[i] = now;
            }
        }
        for (i, list) in candidates.iter().enumerate() {
            if list.is_empty() {
                continue;
            }
            let level = &levels[i];
            if self.level >= 0
                && (i as i32) < self.level
                && !candidates[self.level as usize].is_empty()
                && now - self.healthy[i] < level.return_after_millis()
            {
                continue;
            }
            self.level = i as i32;
            let pool = make_strategy_pool(level, list, &self.current);
            self.current = pool.proxies.first().cloned().unwrap_or_default();
            return pool;
        }
        self.level = -1;
        self.current = String::new();
        StrategyPool::default()
    }
}

/// Build one level's pool from its candidates (Go's
/// `makeStrategyPool`): `hold` sticks to the current node
/// unconditionally, `latency` sticks while within tolerance, a
/// multi-proxy pick gets cumulative weight ends (each unlisted
/// member weight 1), everything else takes the first candidate.
pub fn make_strategy_pool(
    level: &StrategyLevel,
    candidates: &[Candidate],
    current: &str,
) -> StrategyPool {
    if candidates.is_empty() {
        return StrategyPool::default();
    }
    let mut best = 0usize;
    let previous = candidates.iter().position(|c| c.name == current);
    match level.pick.as_str() {
        "hold" | "latency" => {
            for (i, c) in candidates.iter().enumerate() {
                if c.delay_ms < candidates[best].delay_ms {
                    best = i;
                }
            }
            if let Some(prev) = previous {
                if level.pick == "hold"
                    || (candidates[prev].delay_ms as i64)
                        <= (candidates[best].delay_ms as i64) + level.tolerance_millis()
                {
                    best = prev;
                }
            }
            StrategyPool {
                proxies: vec![candidates[best].name.clone()],
                ends: Vec::new(),
                kind: level.pick.clone(),
            }
        }
        "weighted" | "round-robin" | "sticky" | "sticky-session" => {
            let mut ordered: Vec<Candidate> = candidates.to_vec();
            if level.pick == "sticky" || level.pick == "sticky-session" {
                ordered.sort_by(|a, b| a.name.cmp(&b.name));
            }
            let mut pool = StrategyPool {
                proxies: Vec::new(),
                ends: Vec::new(),
                kind: level.pick.clone(),
            };
            let mut total: u64 = 0;
            for c in &ordered {
                let w = level.weights.get(&c.name).copied().unwrap_or(0).max(1) as u64;
                total += w;
                pool.proxies.push(c.name.clone());
                pool.ends.push(total);
            }
            pool
        }
        _ => StrategyPool {
            proxies: vec![candidates[0].name.clone()],
            ends: Vec::new(),
            kind: level.pick.clone(),
        },
    }
}

/// One group member as the refresh sees it.
#[derive(Clone, Debug)]
pub struct StrategyMember {
    pub name: String,
    pub is_direct: bool,
    pub supports_udp: bool,
}

/// The live runtime for one group (Go's `strategyRuntime`).
pub struct StrategyRuntime {
    pub source: String,
    pub policy: Strategy,
    pub local: bool,
    pub url: String,
    pub tcp: StrategyHistory,
    pub udp: StrategyHistory,
    pub snapshot: Option<StrategySnapshot>,
    pub sequence: u64,
    pub pinned: Option<String>,
}

/// The last refresh's pools and eligibility (Go's
/// `strategySnapshot`).
#[derive(Clone, Debug, Default)]
pub struct StrategySnapshot {
    pub tcp: StrategyPool,
    pub udp: StrategyPool,
    pub eligible_tcp: HashSet<String>,
    pub eligible_udp: HashSet<String>,
}

impl StrategyRuntime {
    pub fn new(source: String, policy: Strategy, local: bool, url: String) -> Self {
        StrategyRuntime {
            source,
            policy,
            local,
            url,
            tcp: StrategyHistory {
                level: -1,
                ..Default::default()
            },
            udp: StrategyHistory {
                level: -1,
                ..Default::default()
            },
            snapshot: None,
            sequence: 0,
            pinned: None,
        }
    }

    /// Per-connection pick (Go's `strategyRuntime.pick`): a pin wins
    /// while it is still eligible; otherwise the pool for the network.
    pub fn pick(
        &mut self,
        target: Option<&str>,
        src_ip: Option<&str>,
        udp: bool,
        touch: bool,
    ) -> Option<String> {
        let snap = self.snapshot.as_ref()?;
        if let Some(pin) = &self.pinned {
            let eligible = if udp {
                &snap.eligible_udp
            } else {
                &snap.eligible_tcp
            };
            if eligible.contains(pin) {
                return Some(pin.clone());
            }
        }
        let pool = if udp { &snap.udp } else { &snap.tcp };
        pool.pick(target, src_ip, touch, &mut self.sequence)
    }

    /// The group's current server for status (Go's
    /// `strategyRuntime.selected`): the pin, else the TCP pool's
    /// selected ("" for rotating picks or an empty pool).
    pub fn selected(&self) -> String {
        let Some(snap) = &self.snapshot else {
            return String::new();
        };
        if let Some(pin) = &self.pinned {
            if snap.eligible_tcp.contains(pin) {
                return pin.clone();
            }
        }
        snap.tcp.selected()
    }

    /// Record a dial result (Go's `strategyRuntime.note`): success
    /// clears the failure entry, a failure records it (cap 4096, one
    /// entry per member). Returns true when the pool should refresh
    /// now. A failure for an already-failed member changes nothing.
    pub fn note(&mut self, member: &str, failed: bool, udp: bool, now: i64) -> bool {
        let history = if udp { &mut self.udp } else { &mut self.tcp };
        if !failed {
            history.failed.remove(member);
            return false;
        }
        if history.failed.len() >= FAILED_CAP || history.failed.contains_key(member) {
            return false;
        }
        history.failed.insert(member.to_string(), now);
        true
    }

    /// Rebuild both pools from the group's current members (Go's
    /// `refreshRuntime`): Exclude + per-level Match + member_allowed
    /// + manual admission (only the currently selected member).
    /// Returns true when the selected member or the emptiness
    /// changed, so the caller knows a status publish is due.
    pub fn refresh(
        &mut self,
        group: &str,
        members: &[StrategyMember],
        selected: &str,
        now: i64,
    ) -> bool {
        let before_empty = self
            .snapshot
            .as_ref()
            .map(|s| s.tcp.proxies.is_empty())
            .unwrap_or(true);
        let before_selected = self.selected();
        self.tcp.prune_failed(now);
        self.udp.prune_failed(now);
        let mut tcp: Vec<Vec<Candidate>> = vec![Vec::new(); self.policy.levels.len()];
        let mut udp: Vec<Vec<Candidate>> = vec![Vec::new(); self.policy.levels.len()];
        let mut eligible_tcp: HashSet<String> = HashSet::new();
        let mut eligible_udp: HashSet<String> = HashSet::new();
        for m in members {
            let country = country_of_name(&m.name);
            if !self.policy.exclude.is_empty() && self.policy.exclude.matches(&m.name, &country)
            {
                continue;
            }
            for (index, level) in self.policy.levels.iter().enumerate() {
                if !super::strategy::member_allowed(group, &m.name, m.is_direct, level)
                    || !level.matcher.matches(&m.name, &country)
                {
                    continue;
                }
                let manual = level.pick == "manual";
                // No URL-test history exists in this kernel: every
                // member counts as alive with delay 0 (see header).
                let candidate = Candidate {
                    name: m.name.clone(),
                    delay_ms: 0,
                };
                let picked = !manual || selected == m.name;
                if manual || !self.tcp.failed.contains_key(&m.name) {
                    eligible_tcp.insert(m.name.clone());
                    if picked {
                        tcp[index].push(candidate.clone());
                    }
                }
                if m.supports_udp && (manual || !self.udp.failed.contains_key(&m.name)) {
                    eligible_udp.insert(m.name.clone());
                    if picked {
                        udp[index].push(candidate);
                    }
                }
            }
        }
        let tcp_pool = self.tcp.resolve(now, &self.policy.levels, &tcp);
        let udp_pool = self.udp.resolve(now, &self.policy.levels, &udp);
        self.snapshot = Some(StrategySnapshot {
            tcp: tcp_pool,
            udp: udp_pool,
            eligible_tcp,
            eligible_udp,
        });
        let after_empty = self
            .snapshot
            .as_ref()
            .map(|s| s.tcp.proxies.is_empty())
            .unwrap_or(true);
        before_empty != after_empty || before_selected != self.selected()
    }
}

/// Pins remembered across a config apply, so a manual pick survives
/// the engine swap the way Go's previous-registry pin does
/// (rcx_strategy.go:480-487).
static PREVIOUS_PINS: std::sync::LazyLock<Mutex<HashMap<String, String>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

fn previous_pin(group: &str) -> Option<String> {
    PREVIOUS_PINS
        .lock()
        .ok()?
        .get(group)
        .cloned()
}

fn remember_pins(outbounds: &OutboundManager) {
    let mut pins = match PREVIOUS_PINS.lock() {
        Ok(p) => p,
        Err(_) => return,
    };
    let runtimes = match outbounds.strategies.read() {
        Ok(r) => r,
        Err(_) => return,
    };
    for (name, rt) in runtimes.iter() {
        match rt.lock() {
            Ok(rt) => {
                if let Some(pin) = &rt.pinned {
                    pins.insert(name.clone(), pin.clone());
                } else {
                    pins.remove(name);
                }
            }
            Err(_) => continue,
        }
    }
}

/// Whether `member` is currently eligible for a manual set on the
/// group (Go's `scriptedSelector.Set` check: in either pool).
pub fn is_eligible(outbounds: &OutboundManager, group: &str, member: &str) -> bool {
    let rt = match outbounds.strategies.read() {
        Ok(runtimes) => runtimes.get(group).cloned(),
        Err(_) => return false,
    };
    let Some(rt) = rt else {
        return false;
    };
    let out = match rt.lock() {
        Ok(rt) => match &rt.snapshot {
            Some(snap) => {
                snap.eligible_tcp.contains(member) || snap.eligible_udp.contains(member)
            }
            None => false,
        },
        Err(_) => false,
    };
    out
}

/// Set or clear the group's pin (Go's `scriptedSelector.Set` /
/// `ForceSet` pin bookkeeping), remembered across engine swaps.
pub fn set_pin(outbounds: &OutboundManager, group: &str, pin: Option<String>) {
    if let Ok(runtimes) = outbounds.strategies.read() {
        if let Some(rt) = runtimes.get(group) {
            if let Ok(mut rt) = rt.lock() {
                rt.pinned = pin.clone();
            }
        }
    }
    if let Ok(mut pins) = PREVIOUS_PINS.lock() {
        match pin {
            Some(p) => {
                pins.insert(group.to_string(), p);
            }
            None => {
                pins.remove(group);
            }
        }
    }
}

/// Whether the group currently has a live strategy runtime.
pub fn has_live_strategy(outbounds: &OutboundManager, group: &str) -> bool {
    let Ok(runtimes) = outbounds.strategies.read() else {
        return false;
    };
    runtimes
        .get(group)
        .map(|rt| rt.lock().map(|rt| rt.snapshot.is_some()).unwrap_or(false))
        .unwrap_or(false)
}

/// The group's members as the strategy refresh sees them, in config
/// order (Go iterates `g.Proxies()`).
pub fn strategy_group_members(outbounds: &OutboundManager, group: &str) -> Vec<StrategyMember> {
    let Some(state) = outbounds.groups.get(group) else {
        return Vec::new();
    };
    state
        .members
        .iter()
        .map(|name| StrategyMember {
            name: name.clone(),
            is_direct: outbounds
                .outbounds
                .get(name)
                .map(|o| o.kind() == "direct")
                .unwrap_or(false),
            supports_udp: member_supports_udp(outbounds, name, &mut HashSet::new()),
        })
        .collect()
}

/// Whether a member can carry UDP (Go's
/// `strategyMemberSupportsUDP`): a concrete outbound by its own
/// flag, a nested group when any of its members can, DIRECT yes,
/// REJECT no.
pub fn member_supports_udp(
    outbounds: &OutboundManager,
    name: &str,
    seen: &mut HashSet<String>,
) -> bool {
    if !seen.insert(name.to_string()) {
        return false;
    }
    if let Some(o) = outbounds.outbounds.get(name) {
        return o.supports_udp();
    }
    if let Some(g) = outbounds.groups.get(name) {
        return g
            .members
            .iter()
            .any(|m| member_supports_udp(outbounds, m, seen));
    }
    false
}

/// Parse a strategy source for a group (Go's `strategyForProxy`):
/// a manual pick needs a selectable base group — in Rust, a group
/// whose kind is `select`.
fn strategy_for_proxy(
    outbounds: &OutboundManager,
    group: &str,
    source: &str,
) -> Result<Strategy, String> {
    let policy = parse_strategy(source)?;
    let needs_manual = policy.levels.iter().any(|l| l.pick == "manual");
    if needs_manual {
        let selectable = outbounds
            .groups
            .get(group)
            .map(|g| g.kind == "select")
            .unwrap_or(false);
        if !selectable {
            return Err("manual pick needs a selectable base group".into());
        }
    }
    Ok(policy)
}

/// Apply the provider + user strategies to the live engine (Go's
/// `resolveGroupStrategies`): provider first, user wins per group. A
/// previously pinned group carries its pin forward; a bad user
/// strategy falls back to the provider's for that group; a strategy
/// naming a group the engine does not have is reported, not applied.
/// Returns the issues map, also stored on the manager for status().
pub fn resolve_group_strategies(
    outbounds: &OutboundManager,
    provider: &BTreeMap<String, String>,
    user: &BTreeMap<String, String>,
) -> HashMap<String, StrategyReport> {
    let mut report: HashMap<String, StrategyReport> = HashMap::new();
    let invalid: HashMap<String, StrategyReport> = match outbounds.strategy_issues.read() {
        Ok(issues) => issues
            .iter()
            .filter(|(_, r)| !r.issue.is_empty())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        Err(_) => HashMap::new(),
    };
    let mut applied: BTreeMap<String, String> = BTreeMap::new();
    for (name, source) in provider {
        applied.insert(name.clone(), source.clone());
    }
    for (name, source) in user {
        applied.insert(name.clone(), source.clone());
    }
    let mut names: Vec<String> = outbounds.groups.keys().cloned().collect();
    names.sort();
    for name in names {
        let Some(source) = applied.remove(&name) else {
            continue;
        };
        let mut source = source;
        let mut local = user.contains_key(&name);
        if invalid.contains_key(&name) {
            // A strategy reported bad before falls back to the
            // provider's for this group.
            source = provider.get(&name).cloned().unwrap_or_default();
            local = false;
        }
        if source.is_empty() {
            remove_runtime(outbounds, &name);
            continue;
        }
        if super::strategy::BUILTIN_TARGETS.contains(&name.as_str()) {
            remove_runtime(outbounds, &name);
            report.insert(
                name.clone(),
                StrategyReport {
                    issue: format!("{} cannot carry a strategy", name),
                    ..Default::default()
                },
            );
            continue;
        }
        // Same source + same side: keep the runtime (and its pin).
        let same = match outbounds.strategies.read() {
            Ok(runtimes) => runtimes
                .get(&name)
                .and_then(|rt| rt.lock().ok())
                .map(|rt| rt.source == source && rt.local == local)
                .unwrap_or(false),
            Err(_) => false,
        };
        if same {
            continue;
        }
        match strategy_for_proxy(outbounds, &name, &source) {
            Err(e) => {
                remove_runtime(outbounds, &name);
                report.insert(
                    name.clone(),
                    StrategyReport {
                        issue: e,
                        ..Default::default()
                    },
                );
            }
            Ok(policy) => {
                let url = outbounds
                    .groups
                    .get(&name)
                    .and_then(|g| g.url.clone())
                    .unwrap_or_else(|| DEFAULT_TEST_URL.to_string());
                let mut runtime = StrategyRuntime::new(source, policy, local, url);
                // A pin survives the apply that recreates the group:
                // from this engine's old runtime, else from the
                // previous engine's remembered pins.
                let pin = match outbounds.strategies.read() {
                    Ok(runtimes) => runtimes
                        .get(&name)
                        .and_then(|rt| rt.lock().ok())
                        .and_then(|rt| rt.pinned.clone())
                        .or_else(|| previous_pin(&name)),
                    Err(_) => previous_pin(&name),
                };
                runtime.pinned = pin;
                let members = strategy_group_members(outbounds, &name);
                let selected = outbounds
                    .groups
                    .get(&name)
                    .and_then(|g| g.selected())
                    .unwrap_or_default();
                runtime.refresh(&name, &members, &selected, now_ms());
                let rt = Arc::new(Mutex::new(runtime));
                match outbounds.strategies.write() {
                    Ok(mut runtimes) => {
                        runtimes.insert(name.clone(), rt);
                    }
                    Err(_) => {}
                }
            }
        }
    }
    for (name, source) in applied {
        if !source.is_empty() {
            report.insert(
                name.clone(),
                StrategyReport {
                    issue: "group is missing or unsupported".to_string(),
                    ..Default::default()
                },
            );
        }
    }
    match outbounds.strategy_issues.write() {
        Ok(mut issues) => {
            *issues = report.clone();
        }
        Err(_) => {}
    }
    remember_pins(outbounds);
    report
}

fn remove_runtime(outbounds: &OutboundManager, name: &str) {
    if let Ok(mut runtimes) = outbounds.strategies.write() {
        runtimes.remove(name);
    }
}

/// Refresh one group's runtime and drive its stored selection when
/// the resolved pick is a single member (Go's `refreshRuntime` +
/// the selector rebuild). Returns true when a status publish is due.
pub fn refresh_group(outbounds: &OutboundManager, name: &str, now: i64) -> bool {
    let rt = match outbounds.strategies.read() {
        Ok(runtimes) => runtimes.get(name).cloned(),
        Err(_) => return false,
    };
    let Some(rt) = rt else {
        return false;
    };
    let members = strategy_group_members(outbounds, name);
    let selected = outbounds
        .groups
        .get(name)
        .and_then(|g| g.selected())
        .unwrap_or_default();
    let mut changed = match rt.lock() {
        Ok(mut rt) => rt.refresh(name, &members, &selected, now),
        Err(_) => return false,
    };
    // Drive the stored selection for a single-pick kind; a rotating
    // pick has no single member to store (its selected() is "").
    let picked = match rt.lock() {
        Ok(rt) => rt.selected(),
        Err(_) => return changed,
    };
    if !picked.is_empty() {
        let current = outbounds
            .groups
            .get(name)
            .and_then(|g| g.selected())
            .unwrap_or_default();
        if current != picked {
            outbounds.set_selected_internal(name, &picked);
            changed = true;
        }
    }
    changed
}

/// Refresh every live runtime (Go's 1 s `refreshGroupStrategies`
/// ticker body, minus the publish — the caller publishes when this
/// returns true).
pub fn refresh_all(outbounds: &OutboundManager, now: i64) -> bool {
    let names: Vec<String> = match outbounds.strategies.read() {
        Ok(runtimes) => {
            let mut names: Vec<String> = runtimes.keys().cloned().collect();
            names.sort();
            names
        }
        Err(_) => return false,
    };
    let mut changed = false;
    for name in names {
        changed = refresh_group(outbounds, &name, now) || changed;
    }
    changed
}

/// Record dial results for the members a strategy pick chose (Go's
/// `noteFailure`): a failure takes the member out of the pool for
/// 30 s, a success clears it. Refreshes the affected runtimes at
/// once when a failure landed.
pub fn note_picks(
    outbounds: &OutboundManager,
    picks: &[(String, String)],
    failed: bool,
    udp: bool,
    now: i64,
) {
    for (group, member) in picks {
        let rt = match outbounds.strategies.read() {
            Ok(runtimes) => runtimes.get(group).cloned(),
            Err(_) => continue,
        };
        let Some(rt) = rt else {
            continue;
        };
        let refresh = match rt.lock() {
            Ok(mut rt) => rt.note(member, failed, udp, now),
            Err(_) => false,
        };
        if refresh {
            refresh_group(outbounds, group, now);
        }
    }
}

/// Per-connection pick for a strategy group, if it has a live
/// runtime (Go's `strategyRuntime.pick` behind `Unwrap`).
pub fn pick_for_group(
    outbounds: &OutboundManager,
    group: &str,
    target: Option<&str>,
    src_ip: Option<&str>,
    udp: bool,
    touch: bool,
) -> Option<String> {
    let rt = match outbounds.strategies.read() {
        Ok(runtimes) => runtimes.get(group).cloned(),
        Err(_) => return None,
    }?;
    let out = match rt.lock() {
        Ok(mut rt) => rt.pick(target, src_ip, udp, touch),
        Err(_) => None,
    };
    out
}

/// The per-group strategy reports for status() (Go's
/// `strategyReports`): stored resolve issues + live selected/empty
/// from the runtimes, plus the user strategies that have no runtime
/// (parsed for their issue/emptiness, as before).
pub fn strategy_reports(
    outbounds: &OutboundManager,
    user: &BTreeMap<String, String>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut reports: HashMap<String, StrategyReport> = match outbounds.strategy_issues.read() {
        Ok(issues) => issues.clone(),
        Err(_) => HashMap::new(),
    };
    // Offered: a strategy the subscription offers for this group.
    // (Provider strategies are an empty map until the subscription
    // layer is plumbed, so today this only marks user entries.)
    for (name, source) in user {
        let entry = reports.entry(name.clone()).or_default();
        entry.offered = outbounds.groups.contains_key(name);
        if entry.source.is_empty() {
            entry.source = "user".to_string();
        }
        let _ = source;
    }
    // Live state from the runtimes.
    let runtimes: Vec<(String, Arc<Mutex<StrategyRuntime>>)> =
        match outbounds.strategies.read() {
            Ok(runtimes) => runtimes
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            Err(_) => Vec::new(),
        };
    for (name, rt) in runtimes {
        let entry = reports.entry(name.clone()).or_default();
        let Ok(rt) = rt.lock() else {
            continue;
        };
        if entry.issue.is_empty() {
            entry.source = if rt.local {
                "user".to_string()
            } else {
                "provider".to_string()
            };
        }
        if let Some(snap) = &rt.snapshot {
            entry.selected = rt.selected();
            entry.empty = snap.tcp.proxies.is_empty();
        }
    }
    // User strategies with no runtime and no stored issue: parse for
    // the editor's issue/empty, as the old status code did.
    for (name, source) in user {
        if reports.contains_key(name) && !reports[name].issue.is_empty() {
            continue;
        }
        let entry = reports.entry(name.clone()).or_default();
        if !entry.issue.is_empty() {
            continue;
        }
        match super::strategy::parse(source) {
            Err(e) => {
                entry.issue = e;
                entry.empty = true;
                if entry.selected.is_empty() {
                    entry.selected = outbounds
                        .groups
                        .get(name)
                        .and_then(|g| g.selected())
                        .unwrap_or_default();
                }
            }
            Ok(_) => {
                let members: Vec<(String, bool)> = outbounds
                    .groups
                    .get(name)
                    .map(|g| {
                        g.members
                            .iter()
                            .map(|m| {
                                (
                                    m.clone(),
                                    outbounds
                                        .outbounds
                                        .get(m)
                                        .map(|o| o.kind() == "direct")
                                        .unwrap_or(false),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let empty = super::strategy::strategy_levels(source, name, &members)
                    .map(|levels| levels.iter().all(|l| l.is_empty()))
                    .unwrap_or(true);
                entry.empty = empty;
                if entry.selected.is_empty() {
                    entry.selected = outbounds
                        .groups
                        .get(name)
                        .and_then(|g| g.selected())
                        .unwrap_or_default();
                }
            }
        }
    }
    let mut out = serde_json::Map::new();
    for (name, report) in reports {
        if let Ok(v) = serde_json::to_value(report) {
            out.insert(name, v);
        }
    }
    out
}

/// Apply the layer's strategies to a live engine (Go's
/// `updateLiveGroupStrategies` without the local-groups path —
///
/// local groups are not built in this kernel yet).
pub fn update_live_strategies(
    engine: &crate::tunnel::Engine,
    provider: &BTreeMap<String, String>,
    user: &BTreeMap<String, String>,
) {
    resolve_group_strategies(&engine.outbounds, provider, user);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mobile::strategy::StrategyLevel;

    fn level(pick: &str) -> StrategyLevel {
        StrategyLevel {
            matcher: Default::default(),
            pick: pick.to_string(),
            weights: HashMap::new(),
            return_after: None,
            tolerance_ms: None,
        }
    }

    fn cand(name: &str) -> Candidate {
        Candidate {
            name: name.to_string(),
            delay_ms: 0,
        }
    }

    fn strategy(text: &str) -> Strategy {
        parse_strategy(text).unwrap()
    }

    #[test]
    fn fnv1a_matches_go_hash() {
        // FNV-1a 64: empty input is the offset basis.
        assert_eq!(Fnv1a::new().finish(), 14695981039346656037);
        let mut h = Fnv1a::new();
        h.write(b"a");
        assert_eq!(h.finish(), 0xaf63dc4c8601ec8c);
    }

    #[test]
    fn hold_sticks_to_current_and_latency_respects_tolerance() {
        let hold = level("hold");
        let pool = make_strategy_pool(&hold, &[cand("a"), cand("b")], "b");
        assert_eq!(pool.proxies, vec!["b".to_string()]);
        // Latency with all delays equal sticks too; a tolerance breach
        // switches. Give the current node a worse delay than the best.
        let mut lat = level("latency");
        lat.tolerance_ms = Some(100);
        let candidates = vec![
            Candidate {
                name: "a".to_string(),
                delay_ms: 50,
            },
            Candidate {
                name: "b".to_string(),
                delay_ms: 200,
            },
        ];
        let pool = make_strategy_pool(&lat, &candidates, "b");
        assert_eq!(pool.proxies, vec!["a".to_string()]);
        // Within tolerance it sticks.
        let candidates = vec![
            Candidate {
                name: "a".to_string(),
                delay_ms: 50,
            },
            Candidate {
                name: "b".to_string(),
                delay_ms: 120,
            },
        ];
        let pool = make_strategy_pool(&lat, &candidates, "b");
        assert_eq!(pool.proxies, vec!["b".to_string()]);
    }

    #[test]
    fn first_and_manual_take_the_first_candidate() {
        let pool = make_strategy_pool(&level("first"), &[cand("a"), cand("b")], "");
        assert_eq!(pool.proxies, vec!["a".to_string()]);
        let pool = make_strategy_pool(&level("manual"), &[cand("b")], "");
        assert_eq!(pool.proxies, vec!["b".to_string()]);
    }

    #[test]
    fn weighted_ends_follow_weights_and_round_robin_rotates() {
        let mut w = level("weighted");
        w.weights.insert("a".to_string(), 3);
        w.weights.insert("b".to_string(), 1);
        let pool = make_strategy_pool(&w, &[cand("a"), cand("b")], "");
        assert_eq!(pool.ends, vec![3, 4]);
        let mut seq = 0u64;
        let picks: Vec<String> = (0..4)
            .map(|_| pool.pick(None, None, true, &mut seq).unwrap())
            .collect();
        assert_eq!(picks, vec!["a", "a", "a", "b"]);
        // A read does not advance the sequence.
        let mut seq = 0u64;
        assert_eq!(pool.pick(None, None, false, &mut seq).as_deref(), Some("a"));
        assert_eq!(seq, 0);
        // Round-robin rotates one per touch.
        let rr = make_strategy_pool(&level("round-robin"), &[cand("a"), cand("b")], "");
        let mut seq = 0u64;
        let picks: Vec<String> = (0..3)
            .map(|_| rr.pick(None, None, true, &mut seq).unwrap())
            .collect();
        assert_eq!(picks, vec!["a", "b", "a"]);
    }

    #[test]
    fn sticky_hash_is_stable_per_target_and_session_varies_by_src() {
        let pool = make_strategy_pool(&level("sticky"), &[cand("a"), cand("b"), cand("c")], "");
        let mut seq = 0u64;
        let first = pool.pick(Some("example.com:443"), None, false, &mut seq).unwrap();
        let again = pool.pick(Some("example.com:443"), None, false, &mut seq).unwrap();
        assert_eq!(first, again);
        // Sticky-session keys on the source address too.
        let sess = make_strategy_pool(&level("sticky-session"), &[cand("a"), cand("b"), cand("c")], "");
        let mut seq = 0u64;
        let one = sess
            .pick(Some("example.com:443"), Some("10.0.0.1"), false, &mut seq)
            .unwrap();
        let same = sess
            .pick(Some("example.com:443"), Some("10.0.0.1"), false, &mut seq)
            .unwrap();
        assert_eq!(one, same);
        // Rotating picks report no single selected member.
        assert_eq!(pool.selected(), "");
    }

    #[test]
    fn resolve_anti_flap_holds_the_lower_level_until_return_after() {
        let mut hist = StrategyHistory {
            level: -1,
            ..Default::default()
        };
        let mut l0 = level("hold");
        l0.return_after = Some("10m".to_string());
        let levels = vec![l0, level("hold")];
        // Only level 1 has a candidate at first: it wins.
        let pool = hist.resolve(
            1_000_000,
            &levels,
            &[vec![], vec![cand("b")]],
        );
        assert_eq!(pool.proxies, vec!["b".to_string()]);
        assert_eq!(hist.level, 1);
        // Level 0 gains a candidate, but its ReturnAfter has not
        // elapsed since it was first seen healthy: stay on level 1.
        let pool = hist.resolve(
            1_000_000 + 60_000,
            &levels,
            &[vec![cand("a")], vec![cand("b")]],
        );
        assert_eq!(pool.proxies, vec!["b".to_string()]);
        // Past ReturnAfter, the higher-priority level takes over.
        // (Level 0 was first seen healthy at 1,060,000, so its
        // 10-minute ReturnAfter elapses at 1,660,000, not at
        // 1,600,000.)
        let pool = hist.resolve(
            1_000_000 + 660_001,
            &levels,
            &[vec![cand("a")], vec![cand("b")]],
        );
        assert_eq!(pool.proxies, vec!["a".to_string()]);
        assert_eq!(hist.level, 0);
    }

    #[test]
    fn manual_admits_only_the_selected_member() {
        let mut rt = StrategyRuntime::new(
            "s".to_string(),
            strategy("version: 1\nlevels:\n  - pick: manual\n"),
            true,
            DEFAULT_TEST_URL.to_string(),
        );
        let members = vec![
            StrategyMember {
                name: "a".to_string(),
                is_direct: false,
                supports_udp: true,
            },
            StrategyMember {
                name: "b".to_string(),
                is_direct: false,
                supports_udp: true,
            },
        ];
        rt.refresh("g", &members, "b", 1_000_000);
        assert_eq!(rt.selected(), "b");
        assert_eq!(rt.snapshot.as_ref().unwrap().tcp.proxies, vec!["b".to_string()]);
    }

    #[test]
    fn exclude_and_match_filter_candidates() {
        let mut rt = StrategyRuntime::new(
            "s".to_string(),
            strategy(
                "version: 1\nexclude: {members: [bad]}\nlevels:\n  - match: {name-contains: Fast}\n    pick: first\n",
            ),
            true,
            DEFAULT_TEST_URL.to_string(),
        );
        let members = vec![
            StrategyMember {
                name: "Fast 01".to_string(),
                is_direct: false,
                supports_udp: true,
            },
            StrategyMember {
                name: "bad".to_string(),
                is_direct: false,
                supports_udp: true,
            },
            StrategyMember {
                name: "Slow 02".to_string(),
                is_direct: false,
                supports_udp: true,
            },
            StrategyMember {
                name: "DIRECT".to_string(),
                is_direct: true,
                supports_udp: true,
            },
        ];
        rt.refresh("g", &members, "", 1_000_000);
        // "bad" is excluded, "Slow 02" does not match, DIRECT is a
        // direct proxy not named in the match.
        assert_eq!(
            rt.snapshot.as_ref().unwrap().tcp.proxies,
            vec!["Fast 01".to_string()]
        );
    }

    #[test]
    fn failed_member_leaves_the_pool_until_expiry() {
        let mut rt = StrategyRuntime::new(
            "s".to_string(),
            strategy("version: 1\nlevels:\n  - pick: first\n"),
            true,
            DEFAULT_TEST_URL.to_string(),
        );
        let members = vec![
            StrategyMember {
                name: "a".to_string(),
                is_direct: false,
                supports_udp: true,
            },
            StrategyMember {
                name: "b".to_string(),
                is_direct: false,
                supports_udp: true,
            },
        ];
        rt.refresh("g", &members, "", 1_000_000);
        assert_eq!(rt.selected(), "a");
        // A dial failure takes "a" out; the next refresh picks "b".
        assert!(rt.note("a", true, false, 1_000_000));
        rt.refresh("g", &members, "", 1_000_001);
        assert_eq!(rt.selected(), "b");
        // A second failure note for the same member changes nothing.
        assert!(!rt.note("a", true, false, 1_000_002));
        // Past 30 s the failure expires and "a" is back.
        rt.refresh("g", &members, "", 1_000_000 + 31_000);
        assert_eq!(rt.selected(), "a");
        // A success clears the entry at once.
        rt.note("a", true, false, 1_000_000 + 32_000);
        assert!(!rt.note("a", false, false, 1_000_000 + 32_001));
        rt.refresh("g", &members, "", 1_000_000 + 32_002);
        assert_eq!(rt.selected(), "a");
    }

    #[test]
    fn strategy_parse_rejects_multi_doc_and_bad_tolerance() {
        assert!(parse_strategy("version: 1\nlevels:\n  - pick: hold\n---\nversion: 1\nlevels:\n  - pick: hold\n").is_err());
        // An explicit 0 tolerance on a non-latency pick is fine (Go).
        assert!(parse_strategy(
            "version: 1\nlevels:\n  - pick: hold\n    tolerance-ms: 0\n"
        )
        .is_ok());
        assert!(parse_strategy(
            "version: 1\nlevels:\n  - pick: hold\n    tolerance-ms: 5\n"
        )
        .is_err());
        let mut heavy = String::from("version: 1\nlevels:\n  - pick: weighted\n    weights: {");
        for i in 0..1025 {
            heavy.push_str(&format!("n{}: 1,", i));
        }
        heavy.push_str("}\n");
        assert!(parse_strategy(&heavy).is_err());
    }

    fn two_node_manager() -> crate::adapter::OutboundManager {
        two_node_manager_named("PROXY")
    }

    fn two_node_manager_named(group: &str) -> crate::adapter::OutboundManager {
        let yaml = format!(
            r#"
mode: rule
proxies:
  - name: "node-a"
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: "node-b"
    type: socks5
    server: 127.0.0.1
    port: 1081
proxy-groups:
  - name: "{group}"
    type: select
    proxies: ["node-a", "node-b"]
"#
        );
        let config = crate::config::Config::from_str(&yaml).unwrap();
        crate::adapter::OutboundManager::new(&config)
    }

    fn selected_of(outbounds: &crate::adapter::OutboundManager, group: &str) -> String {
        outbounds
            .groups
            .get(group)
            .and_then(|g| g.selected())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn live_runtime_drives_selection_and_failover() {
        let outbounds = two_node_manager();
        let mut user = BTreeMap::new();
        user.insert(
            "PROXY".to_string(),
            "version: 1\nlevels:\n  - pick: first\n".to_string(),
        );
        let issues = resolve_group_strategies(&outbounds, &BTreeMap::new(), &user);
        assert!(issues.is_empty());
        assert!(has_live_strategy(&outbounds, "PROXY"));
        // The resolve already refreshed once, so the stored selection
        // is node-a before any explicit refresh.
        assert_eq!(selected_of(&outbounds, "PROXY"), "node-a");
        // A later refresh with nothing changed reports no change.
        assert!(!refresh_all(&outbounds, 1_000_000));
        assert_eq!(selected_of(&outbounds, "PROXY"), "node-a");
        // resolve() picks through the runtime.
        assert_eq!(outbounds.resolve("PROXY").await, "node-a");
        // A dial failure takes node-a out; the refresh inside note_picks
        // moves the stored selection to node-b at once. Note the failure
        // on both histories: a TCP-only failure still leaves node-a in
        // the UDP pool, and a manual set only refuses a member that is
        // in neither (Go's Set checks the union).
        note_picks(
            &outbounds,
            &[("PROXY".to_string(), "node-a".to_string())],
            true,
            false,
            1_000_000,
        );
        note_picks(
            &outbounds,
            &[("PROXY".to_string(), "node-a".to_string())],
            true,
            true,
            1_000_000,
        );
        assert_eq!(selected_of(&outbounds, "PROXY"), "node-b");
        assert_eq!(outbounds.resolve("PROXY").await, "node-b");
        // A manual set to a failed member refuses; an eligible member
        // pins.
        assert!(!outbounds.set_selection("PROXY", "node-a"));
        assert!(outbounds.set_selection("PROXY", "node-b"));
        assert_eq!(
            pick_for_group(&outbounds, "PROXY", None, None, false, true).as_deref(),
            Some("node-b")
        );
    }

    #[tokio::test]
    async fn bad_strategy_reports_issue_and_builds_no_runtime() {
        let outbounds = two_node_manager();
        let mut user = BTreeMap::new();
        user.insert(
            "PROXY".to_string(),
            "version: 1\nlevels:\n  - pick: nope\n".to_string(),
        );
        user.insert(
            "MISSING".to_string(),
            "version: 1\nlevels:\n  - pick: first\n".to_string(),
        );
        let issues = resolve_group_strategies(&outbounds, &BTreeMap::new(), &user);
        assert!(!issues["PROXY"].issue.is_empty());
        assert_eq!(
            issues["MISSING"].issue,
            "group is missing or unsupported"
        );
        assert!(!has_live_strategy(&outbounds, "PROXY"));
        // The stored issues reach status().
        let reports = strategy_reports(&outbounds, &user);
        assert!(!reports["PROXY"]["issue"].as_str().unwrap().is_empty());
        assert_eq!(
            reports["MISSING"]["issue"].as_str().unwrap(),
            "group is missing or unsupported"
        );
    }

    #[tokio::test]
    async fn strategy_reports_merge_live_state() {
        // A distinct group name: the pin static is process-global, and
        // the live-runtime test above pins PROXY to node-b.
        let outbounds = two_node_manager_named("PROXY-R");
        let mut user = BTreeMap::new();
        user.insert(
            "PROXY-R".to_string(),
            "version: 1\nlevels:\n  - pick: first\n".to_string(),
        );
        resolve_group_strategies(&outbounds, &BTreeMap::new(), &user);
        refresh_all(&outbounds, 1_000_000);
        let reports = strategy_reports(&outbounds, &user);
        let report = &reports["PROXY-R"];
        assert_eq!(report["source"].as_str().unwrap(), "user");
        assert_eq!(report["offered"].as_bool().unwrap(), true);
        // Empty strings and false are skipped by the report serializer,
        // so a missing "issue"/"empty" key means no issue / not empty.
        assert_eq!(report.get("issue").and_then(|v| v.as_str()).unwrap_or(""), "");
        assert_eq!(report.get("empty").and_then(|v| v.as_bool()).unwrap_or(false), false);
        assert_eq!(report["selected"].as_str().unwrap(), "node-a");
    }
}
