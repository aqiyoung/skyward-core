//! Evidence store (D2 step b): a port of Go `core/rcx/evidence.go`.
//! `Facts` is what is known about one node on one network. Every value
//! carries the time it was learned; nothing is a bare flag.
//!
//! Times are wall-clock milliseconds (the snapshot serialises them the
//! same way Go does, as ISO-8601 strings — see `iso8601_ms`); in-memory
//! timers that need monotonic behaviour (cooldowns, probe gaps) live in
//! the machine state and use `Instant` there. The two are never mixed.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::rcx_cond::Tri;

pub const MAX_SAMPLES: usize = 8;
pub const MAX_EPISODES: usize = 16;
pub const MAX_ENVIRONMENTS: usize = 16;
pub const EPISODE_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
pub const SAMPLE_WINDOW_MS: i64 = 6 * 60 * 60 * 1000;
pub const DIAL_FAIL_WINDOW_MS: i64 = 20 * 1000;
pub const SUSPECT_DIAL_FAILS: usize = 3;
pub const BASE_FRESHNESS_MS: i64 = 45 * 60 * 1000;
pub const STABLE_FRESHNESS_MS: i64 = 3 * 60 * 60 * 1000;
pub const STABLE_NETWORK_MS: i64 = 2 * 60 * 60 * 1000;
pub const CHECK_WINDOW_MS: i64 = 6 * 60 * 60 * 1000;
pub const EXIT_TTL_MS: i64 = 24 * 60 * 60 * 1000;
pub const EXIT_RETRY_MS: i64 = 2 * 60 * 60 * 1000;

/// Where a success was learned.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Source {
    #[serde(rename = "traffic")]
    Traffic,
    #[serde(rename = "probe")]
    Probe,
    #[serde(rename = "test")]
    Test,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Sample {
    pub at: i64,
    pub ms: i64,
}

/// The latest outcome of one declared check and how many times in a row
/// it came out that way.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CheckFact {
    pub at: i64,
    pub ok: bool,
    pub run: u32,
    #[serde(rename = "passedAt", default, skip_serializing_if = "is_zero")]
    pub passed_at: i64,
    /// An optional check failed, which is no evidence either way.
    #[serde(default, skip_serializing_if = "is_false")]
    pub soft: bool,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl CheckFact {
    /// A verdict needs a second failure to overturn a pass, so one
    /// dropped request never moves a node down a tier; until then the
    /// check is unknown.
    pub fn verdict(&self, now: i64) -> Tri {
        if now - self.at > CHECK_WINDOW_MS {
            Tri::Unknown
        } else if self.ok {
            Tri::Yes
        } else if self.soft {
            Tri::Neither
        } else if self.run < 2 && self.passed_at != 0 {
            Tri::Unknown
        } else {
            Tri::No
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Facts {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub samples: Vec<Sample>,
    #[serde(rename = "okAt", default, skip_serializing_if = "is_zero")]
    pub ok_at: i64,
    #[serde(rename = "okSource", default, skip_serializing_if = "Option::is_none")]
    pub ok_source: Option<Source>,
    #[serde(rename = "failAt", default, skip_serializing_if = "is_zero")]
    pub fail_at: i64,
    #[serde(rename = "failRun", default, skip_serializing_if = "is_zero_i32")]
    pub fail_run: i32,
    #[serde(rename = "deadAt", default, skip_serializing_if = "is_zero")]
    pub dead_at: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub episodes: Vec<i64>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub checks: HashMap<String, CheckFact>,
    /// Dial failures inside the window; not serialised (Go's `dialFails`
    /// is unexported).
    #[serde(skip)]
    pub dial_fails: Vec<i64>,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

impl Facts {
    pub fn dead(&self) -> bool {
        self.dead_at != 0 && self.ok_at <= self.dead_at
    }

    pub fn alive_since(&self, cutoff: i64) -> bool {
        !self.dead() && self.ok_at > cutoff && self.fail_at <= self.ok_at
    }

    /// In-window samples with `ms > 0`, sorted; `p50` is the **upper**
    /// median (2 samples → the larger); `p90 = values[min(len-1,
    /// len*9/10)]`. Returns `(p50, p90-p50, true)`, or `(0, 0, false)`
    /// with no qualifying samples.
    pub fn latency(&self, now: i64) -> (i64, i64, bool) {
        let mut values: Vec<i64> = self
            .samples
            .iter()
            .filter(|s| s.ms > 0 && now - s.at < SAMPLE_WINDOW_MS)
            .map(|s| s.ms)
            .collect();
        if values.is_empty() {
            return (0, 0, false);
        }
        values.sort_unstable();
        let p50 = values[values.len() / 2];
        let p90 = values[std::cmp::min(values.len() - 1, values.len() * 9 / 10)];
        (p50, p90 - p50, true)
    }

    /// `At` of the last sample (append order), 0 if empty.
    pub fn last_sample_at(&self) -> i64 {
        self.samples.last().map(|s| s.at).unwrap_or(0)
    }

    pub fn recent_episodes(&self, now: i64) -> usize {
        self.episodes
            .iter()
            .filter(|at| now - **at < EPISODE_WINDOW_MS)
            .count()
    }

    pub fn note_ok(&mut self, at: i64, source: Source) {
        if at > self.ok_at {
            self.ok_at = at;
            self.ok_source = Some(source);
        }
        self.fail_run = 0;
        self.dial_fails.clear();
    }

    pub fn note_sample(&mut self, at: i64, ms: i64, source: Source) {
        self.note_ok(at, source);
        self.samples.push(Sample { at, ms });
        if self.samples.len() > MAX_SAMPLES {
            let drop = self.samples.len() - MAX_SAMPLES;
            self.samples.drain(..drop);
        }
    }

    /// Record a failed probe. The node is not dead yet: the engine
    /// confirms a death only once it has ruled out the link.
    pub fn note_probe_fail(&mut self, at: i64) {
        self.fail_at = at;
        self.fail_run += 1;
    }

    pub fn mark_dead(&mut self, at: i64) {
        if self.dead() {
            return;
        }
        self.dead_at = at;
        self.episodes.push(at);
        if self.episodes.len() > MAX_EPISODES {
            let drop = self.episodes.len() - MAX_EPISODES;
            self.episodes.drain(..drop);
        }
    }

    /// Reports whether real traffic now suspects the node: several
    /// failed dials in a short window with no success between them.
    pub fn note_dial_fail(&mut self, at: i64) -> bool {
        self.dial_fails.retain(|t| at - *t < DIAL_FAIL_WINDOW_MS);
        self.dial_fails.push(at);
        self.dial_fails.len() >= SUSPECT_DIAL_FAILS
            && self.ok_at <= self.dial_fails[0]
    }

    pub fn note_check(&mut self, id: &str, at: i64, ok: bool, optional: bool) {
        let c = self.checks.entry(id.to_string()).or_default();
        if c.run > 0 && c.ok == ok {
            c.run += 1;
        } else {
            c.run = 1;
        }
        c.at = at;
        c.ok = ok;
        c.soft = !ok && optional;
        if ok {
            c.passed_at = at;
        }
    }
}

// ================= Exit country =================

/// Where a node's traffic leaves, global to the node: an empty country
/// is a verification that did not agree.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExitFact {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub country: String,
    pub at: i64,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub sources: i32,
}

impl ExitFact {
    pub fn country(&self, now: i64) -> String {
        if now - self.at > EXIT_TTL_MS {
            String::new()
        } else {
            self.country.clone()
        }
    }

    pub fn due(&self, now: i64) -> bool {
        if self.country.is_empty() {
            now - self.at > EXIT_RETRY_MS
        } else {
            now - self.at > EXIT_TTL_MS
        }
    }
}

#[derive(Clone, Debug)]
pub struct ExitVote {
    pub source: String,
    pub country: String,
}

/// Accept a country only when enough distinct sources name it and no
/// source names another.
pub fn exit_verdict(votes: &[ExitVote], agree: i32) -> (String, i32) {
    let mut sources: HashMap<String, Vec<String>> = HashMap::new();
    for v in votes {
        let code = v.country.trim().to_uppercase();
        if !is_country_code(&code) {
            continue;
        }
        let from = sources.entry(code).or_default();
        if !from.contains(&v.source) {
            from.push(v.source.clone());
        }
    }
    if sources.len() != 1 {
        return (String::new(), 0);
    }
    for (code, from) in &sources {
        if from.len() as i32 >= agree {
            return (code.clone(), from.len() as i32);
        }
    }
    (String::new(), 0)
}

/// ISO 3166-1 alpha-2 only; XX, T1 (Tor) and EU say nothing about a
/// country.
pub fn is_country_code(code: &str) -> bool {
    if code.len() != 2 || code == "XX" || code == "T1" || code == "EU" {
        return false;
    }
    code.bytes()
        .all(|b| (b'A'..=b'Z').contains(&b))
}

/// The memory of one network.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Environment {
    #[serde(rename = "seenAt")]
    pub seen_at: i64,
    pub since: i64,
    #[serde(default)]
    pub nodes: HashMap<String, Facts>,
    /// Latest outcome per direct diagnostic target, and the confirmed
    /// network kind per policy: the memory of this network.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub diag: HashMap<String, DiagFact>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub kinds: HashMap<String, String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct DiagFact {
    pub at: i64,
    pub ok: bool,
}

impl Environment {
    /// One named diagnostic: it holds when any target answered, fails
    /// when every target was tried and none did.
    pub fn diagnosis(&self, targets: &[crate::mobile::rcx_policy::Target]) -> Tri {
        let mut out = Tri::No;
        for target in targets {
            let key = format!("{} {}", target.kind, target.addr);
            match self.diag.get(&key) {
                Some(fact) if fact.ok => return Tri::Yes,
                None => out = Tri::Unknown,
                _ => {}
            }
        }
        out
    }

    pub fn facts(&mut self, key: &str) -> &mut Facts {
        self.nodes.entry(key.to_string()).or_default()
    }

    /// Freshness follows network stability: a network that has not
    /// changed for a while keeps its knowledge longer.
    pub fn freshness(&self, now: i64) -> i64 {
        if now - self.since >= STABLE_NETWORK_MS {
            STABLE_FRESHNESS_MS
        } else {
            BASE_FRESHNESS_MS
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Evidence {
    #[serde(default)]
    pub envs: HashMap<String, Environment>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub exits: HashMap<String, ExitFact>,
}

impl Evidence {
    pub fn env(&mut self, key: &str, now: i64) -> &mut Environment {
        if !self.envs.contains_key(key) {
            self.envs.insert(
                key.to_string(),
                Environment {
                    since: now,
                    seen_at: now,
                    ..Default::default()
                },
            );
            // Evict the oldest *other* environment. (Go's evict runs
            // before the new entry's SeenAt is set, so it can evict the
            // just-created entry and still hand the caller the pointer;
            // Rust cannot return a removed entry, so the new key is
            // exempt — the intent is the same: keep the newest env.)
            self.evict(Some(key));
        }
        let env = self.envs.get_mut(key).unwrap();
        env.seen_at = now;
        env
    }

    fn evict(&mut self, keep: Option<&str>) {
        while self.envs.len() > MAX_ENVIRONMENTS {
            let oldest = self
                .envs
                .iter()
                .filter(|(k, _)| Some(k.as_str()) != keep)
                .min_by_key(|(_, env)| env.seen_at)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.envs.remove(&k);
                }
                None => break,
            }
        }
    }

    /// Drop facts for nodes the identity index has forgotten.
    pub fn prune(&mut self, live: &std::collections::HashSet<String>) {
        self.exits.retain(|k, _| live.contains(k));
        for env in self.envs.values_mut() {
            env.nodes.retain(|k, _| live.contains(k));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_769_000_000_000; // a fixed wall-clock base (ms)

    #[test]
    fn samples_cap_and_upper_median() {
        let mut f = Facts::default();
        for i in 0..10 {
            f.note_sample(T0 + i * 1000, 100 + i, Source::Probe);
        }
        assert_eq!(f.samples.len(), MAX_SAMPLES);
        assert_eq!(f.samples[0].ms, 102); // oldest two dropped
        let (p50, spread, ok) = f.latency(T0 + 10_000);
        assert!(ok);
        // Sorted 102..109; len 8 → p50 = values[4] = 106, p90 = values[7] = 109.
        assert_eq!(p50, 106);
        assert_eq!(spread, 3);
        // Two samples → the larger (upper median).
        let mut g = Facts::default();
        g.note_sample(T0, 40, Source::Traffic);
        g.note_sample(T0 + 1000, 80, Source::Traffic);
        assert_eq!(g.latency(T0 + 2000).0, 80);
    }

    #[test]
    fn dead_revives_on_later_ok() {
        let mut f = Facts::default();
        f.note_sample(T0, 50, Source::Probe);
        f.mark_dead(T0 + 1000);
        assert!(f.dead());
        f.note_ok(T0 + 2000, Source::Traffic);
        assert!(!f.dead());
        // mark_dead again re-arms (DeadAt is set, no success after it).
        f.mark_dead(T0 + 3000);
        assert!(f.dead());
        // A second mark_dead while dead is a no-op (episodes don't grow).
        let episodes = f.episodes.len();
        f.mark_dead(T0 + 4000);
        assert_eq!(f.episodes.len(), episodes);
    }

    #[test]
    fn dial_fails_need_three_in_window_without_success() {
        let mut f = Facts::default();
        assert!(!f.note_dial_fail(T0));
        assert!(!f.note_dial_fail(T0 + 5000));
        assert!(f.note_dial_fail(T0 + 10_000));
        // A success clears the suspicion.
        f.note_ok(T0 + 11_000, Source::Traffic);
        assert!(!f.note_dial_fail(T0 + 12_000));
        // Old fails age out of the 20 s window.
        let mut g = Facts::default();
        g.note_dial_fail(T0);
        g.note_dial_fail(T0 + 1000);
        assert!(!g.note_dial_fail(T0 + 25_000));
    }

    #[test]
    fn check_verdict_needs_a_second_failure() {
        let mut f = Facts::default();
        f.note_check("health", T0, true, false);
        assert_eq!(f.checks["health"].verdict(T0 + 1000), Tri::Yes);
        // One failure after a pass is still unknown.
        f.note_check("health", T0 + 2000, false, false);
        assert_eq!(f.checks["health"].verdict(T0 + 3000), Tri::Unknown);
        // A second failure in a row is a real No.
        f.note_check("health", T0 + 4000, false, false);
        assert_eq!(f.checks["health"].verdict(T0 + 5000), Tri::No);
        // An optional failure is neither.
        f.note_check("soft", T0, false, true);
        assert_eq!(f.checks["soft"].verdict(T0 + 1000), Tri::Neither);
        // Stale facts are unknown (the last outcome was at T0+4000, so
        // the window ends at T0+4000+6h).
        assert_eq!(
            f.checks["health"].verdict(T0 + 4000 + CHECK_WINDOW_MS + 1000),
            Tri::Unknown
        );
    }

    #[test]
    fn exit_verdict_needs_agreement_and_no_dissent() {
        let votes = vec![
            ExitVote { source: "echo".into(), country: "de".into() },
            ExitVote { source: "mmdb".into(), country: "DE".into() },
        ];
        assert_eq!(exit_verdict(&votes, 2), ("DE".to_string(), 2));
        // One dissenting source voids it.
        let mut dissent = votes.clone();
        dissent.push(ExitVote { source: "dns".into(), country: "FR".into() });
        assert_eq!(exit_verdict(&dissent, 2), (String::new(), 0));
        // XX / T1 / EU are not countries.
        let junk = vec![
            ExitVote { source: "a".into(), country: "XX".into() },
            ExitVote { source: "b".into(), country: "T1".into() },
        ];
        assert_eq!(exit_verdict(&junk, 1), (String::new(), 0));
        // Not enough distinct sources.
        assert_eq!(exit_verdict(&votes, 3), (String::new(), 0));
    }

    #[test]
    fn exit_fact_ttl_and_retry() {
        let mut x = ExitFact { country: "DE".into(), at: T0, sources: 2 };
        assert_eq!(x.country(T0 + 1000), "DE");
        assert_eq!(x.country(T0 + EXIT_TTL_MS + 1), "");
        assert!(!x.due(T0 + 1000));
        assert!(x.due(T0 + EXIT_TTL_MS + 1));
        x.country = String::new();
        assert!(x.due(T0 + EXIT_RETRY_MS + 1));
        assert!(!x.due(T0 + 1000));
    }

    #[test]
    fn environment_freshness_follows_stability() {
        let mut env = Environment { since: T0, ..Default::default() };
        assert_eq!(env.freshness(T0 + 1000), BASE_FRESHNESS_MS);
        assert_eq!(env.freshness(T0 + STABLE_NETWORK_MS), STABLE_FRESHNESS_MS);
        // Diagnosis: any OK target holds; untried target → unknown;
        // all tried and failed → No.
        let targets = vec![
            crate::mobile::rcx_policy::Target { kind: "http".into(), addr: "https://a.example".into() },
            crate::mobile::rcx_policy::Target { kind: "tcp".into(), addr: "b.example:443".into() },
        ];
        assert_eq!(env.diagnosis(&targets), Tri::Unknown);
        env.diag.insert("http https://a.example".into(), DiagFact { at: T0, ok: false });
        assert_eq!(env.diagnosis(&targets), Tri::Unknown);
        env.diag.insert("tcp b.example:443".into(), DiagFact { at: T0, ok: false });
        assert_eq!(env.diagnosis(&targets), Tri::No);
        env.diag.insert("tcp b.example:443".into(), DiagFact { at: T0, ok: true });
        assert_eq!(env.diagnosis(&targets), Tri::Yes);
    }

    #[test]
    fn evidence_evicts_oldest_environment() {
        let mut e = Evidence::default();
        for i in 0..=MAX_ENVIRONMENTS {
            e.env(&format!("env{}", i), T0 + i as i64 * 1000);
        }
        assert_eq!(e.envs.len(), MAX_ENVIRONMENTS);
        assert!(!e.envs.contains_key("env0"));
        assert!(e.envs.contains_key(&format!("env{}", MAX_ENVIRONMENTS)));
    }
}
