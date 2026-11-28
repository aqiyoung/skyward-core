//! `Decide()` + `rank()` (D2 step c): a port of Go `core/rcx/decide.go`.
//! Pure: the same input always gives the same decision, and the ranking
//! it returns is the one it decided on. No I/O, no globals.
//!
//! Times are wall-clock milliseconds; durations are milliseconds.
//! `Score` is carried on `Ranked` for the machine's use but the App's
//! `RcxRanked` model does not read it (Go's JSON carries it too).

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use super::rcx_cond::{NetSubject, Subject, Tri};
use super::rcx_evidence::{ExitFact, Facts};
use super::rcx_policy::Policy;
use crate::tunnel::connection::iso8601;

pub const CHANGE_COOLDOWN_MS: i64 = 15 * 60 * 1000;
pub const BETTER_TIER_FRESH_MS: i64 = 5 * 60 * 1000;
pub const STABILITY_PENALTY: i64 = 300;
pub const EPISODE_PENALTY: i64 = 50;
pub const UNMEASURED_SCORE: i64 = 1 << 20;
pub const NEEDS_PER_DECISION: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ControlMode {
    Auto,
    Pinned,
    Manual,
}

impl ControlMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ControlMode::Auto => "auto",
            ControlMode::Pinned => "pinned",
            ControlMode::Manual => "manual",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Control {
    pub mode: ControlMode,
    pub pin: String,
    pub pin_name: String,
    pub pin_env: String,
}

impl Default for ControlMode {
    fn default() -> Self {
        ControlMode::Auto
    }
}

/// What the runtime reports about one member of a group.
#[derive(Clone, Debug, Default)]
pub struct Node {
    pub name: String,
    pub provider: String,
    pub type_: String,
    pub udp: bool,
    pub server: String,
    pub strong: String,
    pub endpoint: String,
    /// Country of the node's server address, when it is an IP.
    pub entry: String,
    /// Country the name declares (CountryOfName).
    pub name_country: String,
    /// Nested selectors between the group and the node, which must all
    /// be set for the group to use it.
    pub via: Vec<String>,
}

/// One candidate as `Decide` sees it. `Key` is the identity key (HMAC),
/// not the name — cooldowns and evidence key by it.
#[derive(Clone, Debug)]
pub struct Member {
    pub node: Node,
    pub key: String,
    pub facts: Option<Facts>,
    pub exit: Option<ExitFact>,
}

/// A reason code the host renders as a sentence, with its arguments.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Reason {
    pub code: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, ArgValue>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ArgValue {
    Str(String),
    Int(i64),
    List(Vec<String>),
}

impl Reason {
    pub fn new(code: &str) -> Reason {
        Reason {
            code: code.to_string(),
            args: BTreeMap::new(),
        }
    }

    pub fn with(mut self, key: &str, value: ArgValue) -> Reason {
        self.args.insert(key.to_string(), value);
        self
    }

    /// The `until` argument of the cooldown exclusion is a timestamp
    /// (Go serialises `time.Time` as RFC3339).
    pub fn until_arg(at_ms: i64) -> ArgValue {
        ArgValue::Str(iso8601(at_ms as u64))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Health {
    Alive,
    Stale,
    Unknown,
    Dead,
}

fn health_order(h: Health) -> i64 {
    match h {
        Health::Alive => 0,
        Health::Stale => 1,
        Health::Unknown => 2,
        Health::Dead => 3,
    }
}

/// One row of the explanation. Rows are in decision order: the first
/// eligible row is the best candidate.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ranked {
    pub name: String,
    pub tier: i64,
    #[serde(rename = "tierLabel", default, skip_serializing_if = "String::is_empty")]
    pub tier_label: String,
    pub health: Health,
    #[serde(rename = "latencyMs", default, skip_serializing_if = "is_zero")]
    pub latency_ms: i64,
    #[serde(rename = "spreadMs", default, skip_serializing_if = "is_zero")]
    pub spread_ms: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub score: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub episodes: i64,
    #[serde(rename = "checkedAt", default, skip_serializing_if = "is_zero")]
    pub checked_at: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub current: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excluded: Option<Reason>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exit: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub checks: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pending: String,
    #[serde(skip)]
    pub pending_tier: i64,
    #[serde(skip)]
    pub key: String,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl Ranked {
    pub fn measured(&self) -> bool {
        self.score < UNMEASURED_SCORE
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Decision {
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    pub reason: Reason,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Reason>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranking: Vec<Ranked>,
    #[serde(skip)]
    pub needs: Vec<String>,
}

pub struct DecideInput<'a> {
    pub policy: &'a Policy,
    pub members: &'a [Member],
    pub now: &'a str,
    pub control: &'a Control,
    pub excluded: &'a HashMap<String, i64>,
    pub last_switch: i64,
    pub switches_hour: i64,
    pub freshness: i64,
    pub at: i64,
    pub force_switch: bool,
    pub net: Option<&'a NetSubject>,
    /// The network kind says nothing should be judged now.
    pub paused: bool,
}

fn decide_fixed(input: &DecideInput) -> Decision {
    let fixed = &input.policy.fixed;
    if input.now == fixed {
        return Decision {
            action: "hold".to_string(),
            target: fixed.clone(),
            reason: Reason::new("hold.fixed")
                .with("node", ArgValue::Str(fixed.clone())),
            tier: String::new(),
            until: None,
            ranking: Vec::new(),
            needs: Vec::new(),
        };
    }
    if input.members.iter().any(|m| m.node.name == *fixed) {
        return Decision {
            action: "switch".to_string(),
            target: fixed.clone(),
            reason: Reason::new("switch.fixed")
                .with("node", ArgValue::Str(fixed.clone())),
            tier: String::new(),
            until: None,
            ranking: Vec::new(),
            needs: Vec::new(),
        };
    }
    Decision {
        action: "stranded".to_string(),
        target: input.now.to_string(),
        reason: Reason::new("fixed.missing").with("node", ArgValue::Str(fixed.clone())),
        tier: String::new(),
        until: None,
        ranking: Vec::new(),
        needs: Vec::new(),
    }
}

/// Picks the nodes whose unknown checks could lift them above the best
/// candidate: checking them is what can change the decision.
fn pending_needs(rows: &[Ranked], best: Option<&Ranked>, tiers: i64) -> Vec<String> {
    let bar = match best {
        Some(b) => b.tier,
        None => tiers,
    };
    let mut picks: Vec<&Ranked> = rows
        .iter()
        .filter(|row| {
            row.pending_tier >= 0
                && row.pending_tier < bar
                && row.health != Health::Dead
                && (row.excluded.is_none()
                    || row
                        .excluded
                        .as_ref()
                        .map(|e| e.code == "pending")
                        .unwrap_or(false))
        })
        .collect();
    picks.sort_by_key(|row| row.pending_tier);
    picks
        .iter()
        .take(NEEDS_PER_DECISION)
        .map(|row| row.name.clone())
        .collect()
}

/// Counts the candidate's recent samples that beat the bar, so one lucky
/// measurement never moves the group. Walks newest-first; the first
/// sample failing any condition breaks the loop (a trailing run only).
fn confirmed(best: &Ranked, input: &DecideInput, bar: i64) -> i64 {
    for m in input.members {
        if m.node.name != best.name {
            continue;
        }
        let Some(facts) = &m.facts else {
            continue;
        };
        let mut count = 0i64;
        for s in facts.samples.iter().rev() {
            if count >= input.policy.confirm {
                break;
            }
            if s.ms <= 0 || s.ms > bar || input.at - s.at > input.freshness {
                break;
            }
            count += 1;
        }
        return count;
    }
    0
}

fn stranded_target(stranded: &str, members: &[Member]) -> String {
    let want = if stranded == "direct" {
        "DIRECT".to_string()
    } else if let Some(name) = stranded.strip_prefix("group:") {
        name.to_string()
    } else {
        return String::new();
    };
    if members.iter().any(|m| m.node.name == want) {
        want
    } else {
        String::new()
    }
}

pub(crate) fn is_unroutable(type_: &str) -> bool {
    matches!(
        type_,
        "Reject" | "RejectDrop" | "Pass" | "Compatible" | "Direct" | "Dns"
    )
}

fn subject_of(m: &Member, facts: &Facts, input: &DecideInput) -> Subject {
    let (p50, _, measured) = facts.latency(input.at);
    let exit = m
        .exit
        .as_ref()
        .map(|x| x.country(input.at))
        .unwrap_or_default();
    let mut checks = HashMap::new();
    if !input.policy.check_ids.is_empty() {
        for id in &input.policy.check_ids {
            let verdict = facts
                .checks
                .get(id)
                .map(|c| c.verdict(input.at))
                .unwrap_or(Tri::Unknown);
            checks.insert(id.clone(), verdict);
        }
    }
    Subject {
        name: m.node.name.clone(),
        provider: m.node.provider.clone(),
        ty: m.node.type_.clone(),
        server: m.node.server.clone(),
        udp: m.node.udp,
        alive: facts.alive_since(input.at - input.freshness),
        dead: facts.dead(),
        measured,
        current: m.node.name == input.now,
        latency: p50,
        tags: HashMap::new(),
        exit: exit.clone(),
        entry: m.node.entry.clone(),
        country: if !exit.is_empty() {
            exit
        } else {
            m.node.name_country.clone()
        },
        checks,
        net: input.net.cloned(),
    }
}

fn health_of(facts: &Facts, input: &DecideInput) -> Health {
    if facts.dead() {
        Health::Dead
    } else if facts.alive_since(input.at - input.freshness) {
        Health::Alive
    } else if facts.ok_at != 0 {
        Health::Stale
    } else {
        Health::Unknown
    }
}

/// The current node is credited the tolerance, so a challenger must
/// beat it by more than that to rank first; the order stays transitive.
fn effective_score(row: &Ranked, policy: &Policy) -> i64 {
    if row.current && row.measured() {
        row.score - policy.tolerance
    } else {
        row.score
    }
}

fn score(row: &Ranked, policy: &Policy) -> i64 {
    if row.latency_ms == 0 {
        return UNMEASURED_SCORE;
    }
    if policy.rank_by == "stability" {
        row.latency_ms + row.spread_ms + row.episodes * STABILITY_PENALTY
    } else {
        row.latency_ms + row.spread_ms / 2 + row.episodes * EPISODE_PENALTY
    }
}

fn rank(input: &DecideInput) -> (Vec<Ranked>, HashMap<String, usize>) {
    let p = input.policy;
    let mut rows: Vec<Ranked> = Vec::with_capacity(input.members.len());
    for m in input.members {
        let empty = Facts::default();
        let facts = m.facts.as_ref().unwrap_or(&empty);
        let mut subject = subject_of(m, facts, input);
        for tag in &p.tags {
            let eval = match &tag.cond {
                Some(c) => c.eval(&subject),
                None => true,
            };
            if eval {
                subject.tags.insert(tag.name.clone(), true);
            }
        }
        let mut row = Ranked {
            name: m.node.name.clone(),
            tier: p.tiers.len() as i64,
            tier_label: String::new(),
            health: Health::Unknown,
            latency_ms: 0,
            spread_ms: 0,
            score: 0,
            episodes: 0,
            checked_at: facts.last_sample_at(),
            current: m.node.name == input.now,
            excluded: None,
            exit: subject.exit.clone(),
            checks: BTreeMap::new(),
            pending: String::new(),
            pending_tier: -1,
            key: m.key.clone(),
        };
        for (id, v) in &subject.checks {
            let label = match v {
                Tri::Yes => "pass",
                Tri::No => "fail",
                Tri::Neither => "soft",
                Tri::Unknown => "",
            };
            if !label.is_empty() {
                row.checks.insert(id.clone(), label.to_string());
            }
        }
        row.health = health_of(facts, input);
        row.episodes = facts.recent_episodes(input.at) as i64;
        if let (p50, spread, true) = facts.latency(input.at) {
            row.latency_ms = p50;
            row.spread_ms = spread;
        }
        row.score = score(&row, p);
        // A pool rule over a fact not yet known admits the node; the
        // check that settles it rides along with its next probe.
        let include_test = match &p.include {
            Some(c) => c.test(&subject),
            None => Tri::Yes,
        };
        if include_test == Tri::No {
            row.excluded = Some(Reason::new("pool.no-match"));
        } else if let Some(ex) = &p.exclude {
            if ex.eval(&subject) {
                row.excluded = Some(Reason::new("pool.excluded"));
            }
        }
        if row.excluded.is_none() && is_unroutable(&m.node.type_) {
            row.excluded = Some(Reason::new("pool.unroutable"));
        }
        if let Some(until) = input.excluded.get(&m.key) {
            if *until > input.at && row.excluded.is_none() {
                row.excluded = Some(
                    Reason::new("cooldown").with("until", Reason::until_arg(*until)),
                );
            }
        }
        if row.excluded.is_none() && row.health == Health::Dead {
            row.excluded = Some(Reason::new("dead"));
        }
        if row.excluded.is_none() {
            row.tier = -1;
            for (i, tier) in p.tiers.iter().enumerate() {
                let v = match &tier.when {
                    Some(c) => c.test(&subject),
                    None => Tri::Yes,
                };
                if v == Tri::Yes {
                    row.tier = i as i64;
                    row.tier_label = tier.label.clone();
                    break;
                }
                if v == Tri::Unknown && row.pending_tier < 0 {
                    row.pending_tier = i as i64;
                    row.pending = tier.label.clone();
                }
            }
            if row.tier < 0 && row.pending_tier >= 0 {
                row.tier = p.tiers.len() as i64;
                row.excluded = Some(Reason::new("pending"));
            } else if row.tier < 0 {
                row.tier = p.tiers.len() as i64;
                row.excluded = Some(Reason::new("no-tier"));
            }
        }
        rows.push(row);
    }
    rows.sort_by(|a, b| {
        let a_elig = a.excluded.is_none();
        let b_elig = b.excluded.is_none();
        if a_elig != b_elig {
            return if a_elig {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            };
        }
        if a.tier != b.tier {
            return a.tier.cmp(&b.tier);
        }
        let ha = health_order(a.health);
        let hb = health_order(b.health);
        if ha != hb {
            return ha.cmp(&hb);
        }
        let sa = effective_score(a, p);
        let sb = effective_score(b, p);
        if sa != sb {
            return sa.cmp(&sb);
        }
        a.name.cmp(&b.name)
    });
    let mut by_name = HashMap::new();
    for (i, row) in rows.iter().enumerate() {
        by_name.insert(row.name.clone(), i);
    }
    (rows, by_name)
}

/// Decide is pure: the same input always gives the same decision, and
/// the ranking it returns is the one it decided on.
pub fn decide(input: &DecideInput) -> Decision {
    let p = input.policy;
    if input.control.mode == ControlMode::Manual {
        return Decision {
            action: "manual".to_string(),
            target: input.now.to_string(),
            reason: Reason::new("manual"),
            tier: String::new(),
            until: None,
            ranking: Vec::new(),
            needs: Vec::new(),
        };
    }
    // A pin is the user's word, so it still beats the scenario's fixed member.
    if !p.fixed.is_empty() && input.control.mode != ControlMode::Pinned {
        return decide_fixed(input);
    }
    let (rows, by_name) = rank(input);
    let current_idx = by_name.get(input.now).copied();
    let has_current = current_idx.is_some();
    let best_idx = rows.iter().position(|r| r.excluded.is_none());
    let mut d = Decision {
        action: "hold".to_string(),
        target: input.now.to_string(),
        reason: Reason::new(""),
        tier: String::new(),
        until: None,
        ranking: rows,
        needs: Vec::new(),
    };
    if input.paused {
        d.action = "hold".to_string();
        d.target = input.now.to_string();
        d.reason = Reason::new("hold.paused").with(
            "kind",
            ArgValue::Str(input.net.map(|n| n.kind.clone()).unwrap_or_default()),
        );
        if let Some(i) = current_idx {
            d.tier = d.ranking[i].tier_label.clone();
        }
        return d;
    }
    let best_ref = best_idx.map(|i| &d.ranking[i]);
    d.needs = pending_needs(&d.ranking, best_ref, p.tiers.len() as i64);

    if input.control.mode == ControlMode::Pinned {
        if let Some(pin_idx) = by_name.get(&input.control.pin_name) {
            let pin = &d.ranking[*pin_idx];
            if pin.health != Health::Dead && pin.excluded.is_none() {
                if input.now == pin.name {
                    d.action = "hold".to_string();
                    d.target = pin.name.clone();
                    d.reason = Reason::new("hold.pinned");
                } else {
                    d.action = "switch".to_string();
                    d.target = pin.name.clone();
                    d.reason = Reason::new("switch.pinned")
                        .with("node", ArgValue::Str(pin.name.clone()));
                }
                d.tier = pin.tier_label.clone();
                return d;
            }
        }
        d.needs.push(input.control.pin_name.clone());
    }

    let current_cooldown = current_idx
        .map(|i| {
            d.ranking[i]
                .excluded
                .as_ref()
                .map(|e| e.code == "cooldown")
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if best_idx.is_none() && has_current && current_cooldown {
        d.action = "hold".to_string();
        d.target = input.now.to_string();
        d.reason = Reason::new("hold.no-alternative");
        return d;
    }
    if best_idx.is_none() {
        d.action = "stranded".to_string();
        d.target = input.now.to_string();
        d.reason = Reason::new("stranded.no-candidates");
        let target = stranded_target(&p.stranded, input.members);
        if !target.is_empty() && target != input.now {
            d.action = "switch".to_string();
            d.target = target.clone();
            d.reason =
                Reason::new("switch.stranded").with("node", ArgValue::Str(target));
        }
        return d;
    }
    let pin_down = input.control.mode == ControlMode::Pinned;
    // Closures, inlined as helpers over the decision being built.
    let switch_to = |d: &mut Decision, best: &Ranked, code: &str, extra: Vec<(&str, ArgValue)>| {
        d.action = "switch".to_string();
        d.target = best.name.clone();
        d.tier = best.tier_label.clone();
        let mut reason = Reason::new(code);
        for (k, v) in extra {
            reason = reason.with(k, v);
        }
        if pin_down {
            reason = reason.with("pin", ArgValue::Str(input.control.pin_name.clone()));
        }
        d.reason = reason;
    };
    let hold = |d: &mut Decision, current: &Ranked, code: &str, extra: Vec<(&str, ArgValue)>| {
        d.action = "hold".to_string();
        d.target = input.now.to_string();
        d.tier = current.tier_label.clone();
        let mut reason = Reason::new(code);
        for (k, v) in extra {
            reason = reason.with(k, v);
        }
        d.reason = reason;
    };

    let best = &d.ranking[best_idx.unwrap()];
    let best_name = best.name.clone();
    let best_tier = best.tier;
    let best_tier_label = best.tier_label.clone();
    let best_health = best.health;
    let best_measured = best.measured();
    let best_score = best.score;
    let best_checked_at = best.checked_at;

    if !has_current {
        let best = d.ranking[best_idx.unwrap()].clone();
        switch_to(&mut d, &best, "switch.initial", vec![]);
        return d;
    }
    let current = &d.ranking[current_idx.unwrap()];
    let current_health = current.health;
    let current_excluded_code = current
        .excluded
        .as_ref()
        .map(|e| e.code.clone());
    let current_tier = current.tier;
    let current_score = current.score;
    let current_measured = current.measured();

    if input.force_switch && best_name != input.now {
        let best = d.ranking[best_idx.unwrap()].clone();
        switch_to(
            &mut d,
            &best,
            "switch.change-server",
            vec![("from", ArgValue::Str(input.now.to_string()))],
        );
        return d;
    }
    if current_health == Health::Dead {
        let best = d.ranking[best_idx.unwrap()].clone();
        switch_to(
            &mut d,
            &best,
            "switch.failover",
            vec![("from", ArgValue::Str(input.now.to_string()))],
        );
        return d;
    }
    if let Some(code) = &current_excluded_code {
        if code != "cooldown" {
            let best = d.ranking[best_idx.unwrap()].clone();
            switch_to(
                &mut d,
                &best,
                "switch.out-of-pool",
                vec![
                    ("from", ArgValue::Str(input.now.to_string())),
                    ("why", ArgValue::Str(code.clone())),
                ],
            );
            return d;
        }
        // Only "Change server" puts the current node on cooldown, and it
        // switches at once, so an incumbent on cooldown here had no better
        // candidate.
        let current = d.ranking[current_idx.unwrap()].clone();
        hold(&mut d, &current, "hold.no-alternative", vec![]);
        return d;
    }
    if best_name == input.now {
        let current = d.ranking[current_idx.unwrap()].clone();
        hold(&mut d, &current, "hold.best", vec![]);
        return d;
    }

    if best_tier < current_tier {
        if input.at - best_checked_at <= BETTER_TIER_FRESH_MS && best_health == Health::Alive {
            let best = d.ranking[best_idx.unwrap()].clone();
            switch_to(
                &mut d,
                &best,
                "switch.better-tier",
                vec![("tier", ArgValue::Str(best_tier_label.clone()))],
            );
            return d;
        }
        d.needs.push(best_name.clone());
        let current = d.ranking[current_idx.unwrap()].clone();
        hold(&mut d, &current, "hold.checking", vec![]);
        d.until = Some(
            Reason::new("until.check-better-tier")
                .with("node", ArgValue::Str(best_name.clone()))
                .with("tier", ArgValue::Str(best_tier_label.clone())),
        );
        return d;
    }
    if !p.improve {
        let current = d.ranking[current_idx.unwrap()].clone();
        hold(&mut d, &current, "hold.working", vec![]);
        return d;
    }
    if !current_measured || !best_measured {
        let current = d.ranking[current_idx.unwrap()].clone();
        hold(&mut d, &current, "hold.best", vec![]);
        return d;
    }
    let gain = current_score - best_score;
    let need = p
        .min_gain_ms
        .max(current_score * p.min_gain_pct / 100)
        .max(p.tolerance);
    if gain < need {
        let current = d.ranking[current_idx.unwrap()].clone();
        hold(&mut d, &current, "hold.best", vec![]);
        return d;
    }
    let wait = p.dwell.as_millis() as i64 - (input.at - input.last_switch);
    if wait > 0 {
        let current = d.ranking[current_idx.unwrap()].clone();
        hold(&mut d, &current, "hold.dwell", vec![]);
        d.until = Some(
            Reason::new("until.dwell")
                .with("node", ArgValue::Str(best_name.clone()))
                .with("seconds", ArgValue::Int(wait / 1000))
                .with("gainMs", ArgValue::Int(gain)),
        );
        return d;
    }
    if input.switches_hour >= p.max_per_hour {
        let current = d.ranking[current_idx.unwrap()].clone();
        hold(
            &mut d,
            &current,
            "hold.flap-limit",
            vec![("limit", ArgValue::Int(p.max_per_hour))],
        );
        return d;
    }
    let best = d.ranking[best_idx.unwrap()].clone();
    if confirmed(&best, input, current_score - need) < p.confirm {
        d.needs.push(best_name.clone());
        let current = d.ranking[current_idx.unwrap()].clone();
        hold(&mut d, &current, "hold.confirming", vec![]);
        d.until = Some(
            Reason::new("until.confirm")
                .with("node", ArgValue::Str(best_name.clone()))
                .with("gainMs", ArgValue::Int(gain)),
        );
        return d;
    }
    switch_to(
        &mut d,
        &best,
        "switch.faster",
        vec![
            ("from", ArgValue::Str(input.now.to_string())),
            ("gainMs", ArgValue::Int(gain)),
        ],
    );
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mobile::rcx_evidence::Source;
    use crate::mobile::rcx_policy::{Binding, Library};

    const T0: i64 = 1_769_000_000_000;

    fn library() -> Library {
        let mut lib = Library::new(vec![], vec![]);
        for (name, text) in [
            ("simple", include_str!("rcx_builtin/simple.yaml")),
            ("fastest", include_str!("rcx_builtin/fastest.yaml")),
            ("stable", include_str!("rcx_builtin/stable.yaml")),
        ] {
            lib.add(&format!("builtin/{}", name), "", "builtin", text);
        }
        lib
    }

    fn policy(lib: &Library, id: &str) -> Policy {
        lib.compile(id, &Binding::default()).unwrap()
    }

    fn measured(at: i64, ms: &[i64]) -> Facts {
        let mut f = Facts::default();
        for (i, v) in ms.iter().enumerate() {
            f.note_sample(at + (i as i64 - ms.len() as i64) * 60_000, *v, Source::Probe);
        }
        f
    }

    fn dead(at: i64) -> Facts {
        let mut f = Facts::default();
        f.mark_dead(at);
        f
    }

    fn member(name: &str, facts: Option<Facts>) -> Member {
        Member {
            node: Node {
                name: name.to_string(),
                type_: "Vless".to_string(),
                ..Default::default()
            },
            key: format!("k-{}", name),
            facts,
            exit: None,
        }
    }

    fn input<'a>(
        policy: &'a Policy,
        now: &'a str,
        members: &'a [Member],
        excluded: &'a HashMap<String, i64>,
        control: &'a Control,
        force_switch: bool,
    ) -> DecideInput<'a> {
        DecideInput {
            policy,
            members,
            now,
            control,
            excluded,
            last_switch: T0 - 3_600_000,
            switches_hour: 0,
            freshness: 45 * 60_000,
            at: T0,
            force_switch,
            net: None,
            paused: false,
        }
    }

    fn auto() -> Control {
        Control::default()
    }

    #[test]
    fn simple_holds_a_working_node() {
        let lib = library();
        let p = policy(&lib, "builtin/simple");
        let ms = vec![
            member("A", Some(measured(T0, &[300, 300]))),
            member("B", Some(measured(T0, &[40, 40, 40]))),
        ];
        let excluded = HashMap::new();
        let control = auto();
        let d = decide(&input(&p, "A", &ms, &excluded, &control, false));
        assert_eq!(d.action, "hold");
        assert_eq!(d.target, "A");
        assert_eq!(d.reason.code, "hold.working");
    }

    #[test]
    fn failover_picks_the_best_known_standby() {
        let lib = library();
        let p = policy(&lib, "builtin/simple");
        let ms = vec![
            member("A", Some(dead(T0))),
            member("B", Some(measured(T0, &[200]))),
            member("C", Some(measured(T0, &[90]))),
            member("D", None),
        ];
        let excluded = HashMap::new();
        let control = auto();
        let d = decide(&input(&p, "A", &ms, &excluded, &control, false));
        assert_eq!(d.action, "switch");
        assert_eq!(d.target, "C");
        assert_eq!(d.reason.code, "switch.failover");
        let last = d.ranking.last().unwrap();
        assert_eq!(last.name, "A");
        assert_eq!(last.excluded.as_ref().unwrap().code, "dead");
    }

    #[test]
    fn fastest_needs_gain_dwell_and_confirmation() {
        let lib = library();
        let p = policy(&lib, "builtin/fastest");
        let excluded = HashMap::new();
        let control = auto();
        let ms1 = vec![
            member("A", Some(measured(T0, &[200, 200]))),
            member("B", Some(measured(T0, &[100]))),
        ];
        let mut in1 = input(&p, "A", &ms1, &excluded, &control, false);
        in1.freshness = 3 * 60 * 60 * 1000;
        let d = decide(&in1);
        assert_eq!(d.action, "hold");
        assert_eq!(d.reason.code, "hold.confirming");
        assert_eq!(d.needs, vec!["B".to_string()]);

        let ms2 = vec![
            member("A", Some(measured(T0, &[200, 200]))),
            member("B", Some(measured(T0, &[100, 100]))),
        ];
        let mut in2 = input(&p, "A", &ms2, &excluded, &control, false);
        in2.freshness = 3 * 60 * 60 * 1000;
        let d = decide(&in2);
        assert_eq!(d.action, "switch");
        assert_eq!(d.reason.code, "switch.faster");

        let mut in3 = input(&p, "A", &ms2, &excluded, &control, false);
        in3.freshness = 3 * 60 * 60 * 1000;
        in3.last_switch = T0 - 60_000;
        let d = decide(&in3);
        assert_eq!(d.reason.code, "hold.dwell");
        assert!(d.until.is_some());

        let mut in4 = input(&p, "A", &ms2, &excluded, &control, false);
        in4.freshness = 3 * 60 * 60 * 1000;
        in4.switches_hour = p.max_per_hour;
        let d = decide(&in4);
        assert_eq!(d.reason.code, "hold.flap-limit");

        let ms5 = vec![
            member("A", Some(measured(T0, &[200, 200]))),
            member("B", Some(measured(T0, &[185, 185]))),
        ];
        let mut in5 = input(&p, "A", &ms5, &excluded, &control, false);
        in5.freshness = 3 * 60 * 60 * 1000;
        let d = decide(&in5);
        assert_eq!(d.action, "hold");
        assert_eq!(d.reason.code, "hold.best");
    }

    #[test]
    fn incumbent_wins_within_tolerance() {
        let lib = library();
        let p = policy(&lib, "builtin/fastest");
        let ms = vec![
            member("A", Some(measured(T0, &[110]))),
            member("B", Some(measured(T0, &[100]))),
        ];
        let excluded = HashMap::new();
        let control = auto();
        let d = decide(&input(&p, "A", &ms, &excluded, &control, false));
        assert_eq!(d.ranking[0].name, "A");
        assert_eq!(d.reason.code, "hold.best");
    }

    #[test]
    fn pin_holds_until_the_node_dies() {
        let lib = library();
        let p = policy(&lib, "builtin/fastest");
        let excluded = HashMap::new();
        let control = Control {
            mode: ControlMode::Pinned,
            pin_name: "A".to_string(),
            ..Default::default()
        };
        let ms = vec![
            member("A", Some(measured(T0, &[400]))),
            member("B", Some(measured(T0, &[50, 50, 50]))),
        ];
        let d = decide(&input(&p, "A", &ms, &excluded, &control, false));
        assert_eq!(d.action, "hold");
        assert_eq!(d.reason.code, "hold.pinned");

        let ms2 = vec![
            member("A", Some(dead(T0))),
            member("B", Some(measured(T0, &[50, 50, 50]))),
        ];
        let d = decide(&input(&p, "A", &ms2, &excluded, &control, false));
        assert_eq!(d.target, "B");
        assert_eq!(d.reason.code, "switch.failover");
        assert_eq!(
            d.reason.args.get("pin"),
            Some(&ArgValue::Str("A".to_string()))
        );
        assert!(!d.needs.is_empty());
    }

    #[test]
    fn change_server_excludes_and_cooldown_holds() {
        let lib = library();
        let p = policy(&lib, "builtin/fastest");
        let ms = vec![
            member("A", Some(measured(T0, &[200]))),
            member("B", Some(measured(T0, &[50]))),
        ];
        let excluded = HashMap::new();
        let control = auto();
        let d = decide(&input(&p, "A", &ms, &excluded, &control, true));
        assert_eq!(d.action, "switch");
        assert_eq!(d.reason.code, "switch.change-server");
        assert_eq!(
            d.reason.args.get("from"),
            Some(&ArgValue::Str("A".to_string()))
        );

        // Current on cooldown with a better candidate: no switch, hold.
        let mut excluded2 = HashMap::new();
        excluded2.insert("k-A".to_string(), T0 + CHANGE_COOLDOWN_MS);
        let d = decide(&input(&p, "A", &ms, &excluded2, &control, false));
        assert_eq!(d.action, "hold");
        assert_eq!(d.reason.code, "hold.no-alternative");
    }

    #[test]
    fn pool_filter_gives_reasons() {
        let mut lib = library();
        lib.add(
            "user/de-only",
            "",
            "user",
            "rcx: 1\nlevel: simple\npool:\n  include: 'country = DE'\n",
        );
        let p = lib.compile("user/de-only", &Binding::default()).unwrap();
        let mut a = member("A", Some(measured(T0, &[100])));
        a.node.name_country = "DE".to_string();
        let mut b = member("B", Some(measured(T0, &[50])));
        b.node.name_country = "US".to_string();
        let mut c = member("C", Some(measured(T0, &[60])));
        c.node.type_ = "Direct".to_string();
        c.node.name_country = "DE".to_string();
        let ms = vec![a, b, c];
        let excluded = HashMap::new();
        let control = auto();
        let d = decide(&input(&p, "A", &ms, &excluded, &control, false));
        let by_name: HashMap<&str, &Ranked> =
            d.ranking.iter().map(|r| (r.name.as_str(), r)).collect();
        assert_eq!(by_name["B"].excluded.as_ref().unwrap().code, "pool.no-match");
        assert_eq!(
            by_name["C"].excluded.as_ref().unwrap().code,
            "pool.unroutable"
        );
        assert_eq!(d.ranking[0].name, "A");
    }

    #[test]
    fn stranded_holds_or_falls_back_to_direct() {
        let lib = library();
        let p = policy(&lib, "builtin/simple");
        let ms = vec![
            member("A", Some(dead(T0))),
            member("B", Some(dead(T0))),
        ];
        let excluded = HashMap::new();
        let control = auto();
        let d = decide(&input(&p, "A", &ms, &excluded, &control, false));
        assert_eq!(d.action, "stranded");
        assert_eq!(d.reason.code, "stranded.no-candidates");

        // A profile with stranded: direct and a DIRECT member present.
        let mut lib2 = library();
        lib2.add(
            "user/direct-fallback",
            "",
            "user",
            "rcx: 1\nlevel: simple\nstranded: direct\n",
        );
        let p2 = lib2.compile("user/direct-fallback", &Binding::default()).unwrap();
        let mut direct = member("DIRECT", Some(measured(T0, &[10])));
        direct.node.type_ = "Direct".to_string();
        let ms2 = vec![member("A", Some(dead(T0))), direct];
        let d = decide(&input(&p2, "A", &ms2, &excluded, &control, false));
        assert_eq!(d.action, "switch");
        assert_eq!(d.target, "DIRECT");
        assert_eq!(d.reason.code, "switch.stranded");
    }

    #[test]
    fn manual_mode_never_acts() {
        let lib = library();
        let p = policy(&lib, "builtin/fastest");
        let ms = vec![
            member("A", Some(dead(T0))),
            member("B", Some(measured(T0, &[10]))),
        ];
        let excluded = HashMap::new();
        let control = Control {
            mode: ControlMode::Manual,
            ..Default::default()
        };
        let d = decide(&input(&p, "A", &ms, &excluded, &control, false));
        assert_eq!(d.action, "manual");
        assert_eq!(d.target, "A");
        assert!(d.ranking.is_empty());
    }

    #[test]
    fn decide_is_deterministic() {
        let lib = library();
        let p = policy(&lib, "builtin/fastest");
        let ms = vec![
            member("A", Some(measured(T0, &[200, 200]))),
            member("B", Some(measured(T0, &[100, 100]))),
            member("C", Some(measured(T0, &[150]))),
        ];
        let excluded = HashMap::new();
        let control = auto();
        let d1 = decide(&input(&p, "A", &ms, &excluded, &control, false));
        let d2 = decide(&input(&p, "A", &ms, &excluded, &control, false));
        assert_eq!(d1.action, d2.action);
        assert_eq!(d1.target, d2.target);
        assert_eq!(d1.reason.code, d2.reason.code);
        let names1: Vec<&str> = d1.ranking.iter().map(|r| r.name.as_str()).collect();
        let names2: Vec<&str> = d2.ranking.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names1, names2);
    }

    #[test]
    fn last_resort_yields_to_steps_below_it() {
        // Mirrors Go's TestLastResortYieldsToStepsBelowIt: it asserts the
        // compiled tier order, not a ranking outcome — a last-resort step
        // sorts after every other step even when listed first, keeping
        // its original position as Source.
        let mut lib = library();
        lib.add(
            "user/ladder",
            "",
            "user",
            "rcx: 1\nlevel: simple\nprefer:\n  - { label: Spare, when: 'name ~ /spare/', last-resort: true }\n  - { label: Main, when: 'not dead' }\n",
        );
        let p = lib.compile("user/ladder", &Binding::default()).unwrap();
        assert_eq!(p.tiers[0].label, "Main");
        assert_eq!(p.tiers[1].label, "Spare");
        assert_eq!(p.tiers[1].source, 0);
    }

    #[test]
    fn verified_exit_beats_name_country() {
        let mut lib = library();
        lib.add(
            "user/de-only",
            "",
            "user",
            "rcx: 1\nlevel: simple\npool:\n  include: 'country = DE'\n",
        );
        let p = lib.compile("user/de-only", &Binding::default()).unwrap();
        // Name says US, but a verified exit says DE: admitted.
        let mut a = member("A", Some(measured(T0, &[100])));
        a.node.name_country = "US".to_string();
        a.exit = Some(ExitFact {
            country: "DE".to_string(),
            at: T0 - 1000,
            sources: 2,
        });
        let ms = vec![a];
        let excluded = HashMap::new();
        let control = auto();
        let d = decide(&input(&p, "A", &ms, &excluded, &control, false));
        assert!(d.ranking[0].excluded.is_none());
        assert_eq!(d.ranking[0].exit, "DE");
    }
}
