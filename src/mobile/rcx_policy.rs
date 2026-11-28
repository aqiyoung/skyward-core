//! Policy compilation (D2 step a): a port of Go `core/rcx/policy.go`
//! (`compileProfile`, `Library.Compile`, `chain`, `mergeProfile`,
//! `narrowPool`) plus the consent pieces of `trust.go` that `Compile`
//! needs. The condition evaluator lives in `rcx_cond.rs`; profile/
//! scenario parsing and validation in `rcx_profile.rs`.
//!
//! Divergences, documented where they occur:
//! - `siteOf` has no public-suffix data in this kernel, so a host is
//!   its own site (conservative: a provider subdomain needs explicit
//!   trust instead of matching by registrable domain).
//! - The `Library` here is built from the built-in YAML files and the
//!   user layer the App sends; subscription (provider) entries do not
//!   exist yet, so consent is always empty until they arrive.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use serde_json::Value as Json;
use serde_yaml::Value as Y;

use super::rcx_cond::{parse_cond_scoped_pub, Cond, CondScope};

pub const DEFAULT_PROFILE: &str = "builtin/simple";
pub const BUILTIN_SOURCE: &str = "builtin";
pub const PROVIDER_SOURCE: &str = "provider";
pub const USER_SOURCE: &str = "user";

const DEFAULT_ECHO: &[&str] = &[
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://ipinfo.io/json",
];
const DEFAULT_AGREE: i64 = 2;
const MAX_TIERS: usize = 16;
const MAX_EXTENDS_DEPTH: usize = 4;

/// One compile/validation error with its path (Go's `PathError`).
/// `Display` returns only the message, as Go's `Error()` does.
#[derive(Clone, Debug)]
pub struct PathError {
    pub path: Vec<String>,
    pub message: String,
}

impl PathError {
    pub fn new(path: &[&str], message: String) -> Self {
        PathError {
            path: path.iter().map(|s| s.to_string()).collect(),
            message,
        }
    }

    pub fn at_path(&self) -> String {
        self.path.join(".")
    }
}

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PathError {}

/// A `Library::compile` failure. `consent` is true only for the
/// consent error (the group falls back to the default profile);
/// every other failure marks the group `profile.invalid`.
#[derive(Clone, Debug)]
pub struct CompileError {
    pub err: PathError,
    pub consent: bool,
    /// The unallowed hosts, when `consent` is true.
    pub hosts: Vec<String>,
}

/// `CanonicalID` (policy.go:224-231): trim; "" or contains `/` → as-is;
/// else `"provider/" + id`.
pub fn canonical_id(id: &str) -> String {
    let id = id.trim();
    if id.is_empty() || id.contains('/') {
        id.to_string()
    } else {
        format!("{}/{}", PROVIDER_SOURCE, id)
    }
}

// ================= Parsed profile documents =================

#[derive(Clone, Default, Debug)]
pub struct Pool {
    pub include: String,
    pub exclude: String,
}

#[derive(Clone, Default, Debug)]
pub struct TierSpec {
    pub label: String,
    pub when: String,
    pub last_resort: bool,
}

#[derive(Clone, Default, Debug)]
pub struct RankSpec {
    pub by: String,
    pub tolerance: i64,
}

#[derive(Clone, Default, Debug)]
pub struct SwitchSpec {
    pub feel: String,
    pub improve: Option<bool>,
    pub dwell: Duration,
    pub min_gain_ms: i64,
    pub min_gain_pct: i64,
    pub confirm: i64,
    pub max_per_hour: i64,
}

#[derive(Clone, Default, Debug)]
pub struct Check {
    pub http: String,
    pub tcp: String,
    pub tls: String,
    pub sni: String,
    pub expect: Vec<i64>,
    pub optional: bool,
}

#[derive(Clone, Default, Debug)]
pub struct Diagnostic {
    pub http: Vec<String>,
    pub tcp: Vec<String>,
    pub tls: Vec<String>,
}

impl Diagnostic {
    pub fn targets(&self) -> Vec<Target> {
        let mut out = Vec::new();
        for addr in &self.http {
            out.push(Target {
                kind: "http".to_string(),
                addr: addr.clone(),
            });
        }
        for addr in &self.tcp {
            out.push(Target {
                kind: "tcp".to_string(),
                addr: addr.clone(),
            });
        }
        for addr in &self.tls {
            out.push(Target {
                kind: "tls".to_string(),
                addr: addr.clone(),
            });
        }
        out
    }
}

#[derive(Clone, Default, Debug)]
pub struct KindSpec {
    pub kind: String,
    pub when: String,
    pub pause: bool,
}

#[derive(Clone, Default, Debug)]
pub struct NetworkSpec {
    pub diagnose: BTreeMap<String, Diagnostic>,
    pub kinds: Vec<KindSpec>,
}

#[derive(Clone, Default, Debug)]
pub struct Egress {
    pub echo: Vec<String>,
    pub agree: i64,
}

/// A network-override layer (`on` value): the `Layer` subset of a profile.
#[derive(Clone, Default, Debug)]
pub struct Layer {
    pub pool: Pool,
    pub prefer: Vec<TierSpec>,
    pub rank: RankSpec,
    pub switch: SwitchSpec,
    pub stranded: String,
    pub energy: String,
}

/// A parsed profile document (Go's `Profile`, profile.go:38-63).
#[derive(Clone, Default, Debug)]
pub struct Profile {
    pub rcx: i64,
    pub title: String,
    pub description: String,
    pub level: String,
    pub extends: String,
    pub pool: Pool,
    pub tags: BTreeMap<String, String>,
    pub prefer: Vec<TierSpec>,
    pub rank: RankSpec,
    pub switch: SwitchSpec,
    pub stranded: String,
    pub energy: String,
    pub checks: BTreeMap<String, Check>,
    pub network: NetworkSpec,
    pub on: BTreeMap<String, Layer>,
    pub direct_split: String,
    pub egress: Egress,
    pub l10n: BTreeMap<String, BTreeMap<String, String>>,
}

fn ystr(doc: &Y, key: &str) -> String {
    doc.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

fn ypool(doc: &Y) -> Pool {
    let Some(pool) = doc.get("pool") else {
        return Pool::default();
    };
    Pool {
        include: ystr(pool, "include"),
        exclude: ystr(pool, "exclude"),
    }
}

fn ytier(doc: &Y) -> TierSpec {
    TierSpec {
        label: ystr(doc, "label"),
        when: ystr(doc, "when"),
        last_resort: doc
            .get("last-resort")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    }
}

fn yswitch(doc: &Y) -> SwitchSpec {
    let Some(sw) = doc.get("switch") else {
        return SwitchSpec::default();
    };
    let dwell = sw
        .get("dwell")
        .and_then(|v| v.as_str())
        .and_then(super::rcx_profile::parse_go_duration_pub)
        .unwrap_or(Duration::ZERO);
    SwitchSpec {
        feel: ystr(sw, "feel"),
        improve: sw.get("improve").and_then(|v| v.as_bool()),
        dwell,
        min_gain_ms: sw.get("min-gain-ms").and_then(|v| v.as_i64()).unwrap_or(0),
        min_gain_pct: sw.get("min-gain-pct").and_then(|v| v.as_i64()).unwrap_or(0),
        confirm: sw.get("confirm").and_then(|v| v.as_i64()).unwrap_or(0),
        max_per_hour: sw.get("max-per-hour").and_then(|v| v.as_i64()).unwrap_or(0),
    }
}

fn ycheck(doc: &Y) -> Check {
    Check {
        http: ystr(doc, "http"),
        tcp: ystr(doc, "tcp"),
        tls: ystr(doc, "tls"),
        sni: ystr(doc, "sni"),
        expect: doc
            .get("expect")
            .and_then(|v| v.as_sequence())
            .map(|s| s.iter().filter_map(|v| v.as_i64()).collect())
            .unwrap_or_default(),
        optional: doc.get("optional").and_then(|v| v.as_bool()).unwrap_or(false),
    }
}

fn ydiagnostic(doc: &Y) -> Diagnostic {
    let list = |key: &str| {
        doc.get(key)
            .and_then(|v| v.as_sequence())
            .map(|s| {
                s.iter()
                    .filter_map(|v| v.as_str().map(|t| t.to_string()))
                    .collect()
            })
            .unwrap_or_default()
    };
    Diagnostic {
        http: list("http"),
        tcp: list("tcp"),
        tls: list("tls"),
    }
}

fn ylayer(doc: &Y) -> Layer {
    Layer {
        pool: ypool(doc),
        prefer: doc
            .get("prefer")
            .and_then(|v| v.as_sequence())
            .map(|s| s.iter().map(ytier).collect())
            .unwrap_or_default(),
        rank: RankSpec {
            by: doc
                .get("rank")
                .map(|r| ystr(r, "by"))
                .unwrap_or_default(),
            tolerance: doc
                .get("rank")
                .and_then(|r| r.get("tolerance"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
        },
        switch: yswitch(doc),
        stranded: ystr(doc, "stranded"),
        energy: ystr(doc, "energy"),
    }
}

impl Profile {
    /// Parse a validated YAML document into a `Profile`. Validation lives
    /// in `rcx_profile::parse_profile`; this only reads fields.
    pub fn from_yaml(doc: &Y) -> Profile {
        let mut tags = BTreeMap::new();
        if let Some(map) = doc.get("tags").and_then(|v| v.as_mapping()) {
            for (k, v) in map {
                if let (Some(k), Some(v)) = (k.as_str(), v.as_str()) {
                    tags.insert(k.to_string(), v.to_string());
                }
            }
        }
        let mut checks = BTreeMap::new();
        if let Some(map) = doc.get("checks").and_then(|v| v.as_mapping()) {
            for (k, v) in map {
                if let Some(k) = k.as_str() {
                    checks.insert(k.to_string(), ycheck(v));
                }
            }
        }
        let mut diagnose = BTreeMap::new();
        if let Some(map) = doc
            .get("network")
            .and_then(|v| v.get("diagnose"))
            .and_then(|v| v.as_mapping())
        {
            for (k, v) in map {
                if let Some(k) = k.as_str() {
                    diagnose.insert(k.to_string(), ydiagnostic(v));
                }
            }
        }
        let kinds = doc
            .get("network")
            .and_then(|v| v.get("kinds"))
            .and_then(|v| v.as_sequence())
            .map(|s| {
                s.iter()
                    .map(|k| KindSpec {
                        kind: ystr(k, "kind"),
                        when: ystr(k, "when"),
                        pause: k.get("pause").and_then(|v| v.as_bool()).unwrap_or(false),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut on = BTreeMap::new();
        if let Some(map) = doc.get("on").and_then(|v| v.as_mapping()) {
            for (k, v) in map {
                if let Some(k) = k.as_str() {
                    on.insert(k.to_string(), ylayer(v));
                }
            }
        }
        let mut l10n = BTreeMap::new();
        if let Some(map) = doc.get("l10n").and_then(|v| v.as_mapping()) {
            for (lang, entries) in map {
                if let (Some(lang), Some(entries)) =
                    (lang.as_str(), entries.as_mapping())
                {
                    let mut phrases = BTreeMap::new();
                    for (src, txt) in entries {
                        if let (Some(src), Some(txt)) = (src.as_str(), txt.as_str()) {
                            phrases.insert(src.to_string(), txt.to_string());
                        }
                    }
                    l10n.insert(lang.to_string(), phrases);
                }
            }
        }
        Profile {
            rcx: doc.get("rcx").and_then(|v| v.as_i64()).unwrap_or(0),
            title: ystr(doc, "title"),
            description: ystr(doc, "description"),
            level: ystr(doc, "level"),
            extends: ystr(doc, "extends"),
            pool: ypool(doc),
            tags,
            prefer: doc
                .get("prefer")
                .and_then(|v| v.as_sequence())
                .map(|s| s.iter().map(ytier).collect())
                .unwrap_or_default(),
            rank: RankSpec {
                by: doc.get("rank").map(|r| ystr(r, "by")).unwrap_or_default(),
                tolerance: doc
                    .get("rank")
                    .and_then(|r| r.get("tolerance"))
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0),
            },
            switch: yswitch(doc),
            stranded: ystr(doc, "stranded"),
            energy: ystr(doc, "energy"),
            checks,
            network: NetworkSpec { diagnose, kinds },
            on,
            direct_split: ystr(doc, "direct-split"),
            egress: Egress {
                echo: doc
                    .get("egress-verify")
                    .and_then(|v| v.get("echo"))
                    .and_then(|v| v.as_sequence())
                    .map(|s| {
                        s.iter()
                            .filter_map(|v| v.as_str().map(|t| t.to_string()))
                            .collect()
                    })
                    .unwrap_or_default(),
                agree: doc
                    .get("egress-verify")
                    .and_then(|v| v.get("agree"))
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0),
            },
            l10n,
        }
    }
}

// ================= Compiled policy =================

#[derive(Clone, Debug)]
pub struct Target {
    pub kind: String,
    pub addr: String,
}

impl Target {
    /// The dedup key Go's `Target.String()` returns: `kind + " " + addr`.
    pub fn key(&self) -> String {
        format!("{} {}", self.kind, self.addr)
    }
}

#[derive(Clone, Debug)]
pub struct NamedCond {
    pub name: String,
    pub cond: Option<Cond>,
}

#[derive(Clone, Debug)]
pub struct Tier {
    pub label: String,
    pub when: Option<Cond>,
    pub last_resort: bool,
    pub source: usize,
}

#[derive(Clone, Debug)]
pub struct KindRule {
    pub kind: String,
    pub when: Option<Cond>,
    pub pause: bool,
}

/// A profile compiled for one group: every condition parsed and every
/// default resolved, so `Decide` never interprets text.
#[derive(Clone, Debug)]
pub struct Policy {
    pub id: String,
    pub title: String,
    pub level: String,
    pub include: Option<Cond>,
    pub exclude: Option<Cond>,
    pub tags: Vec<NamedCond>,
    pub tiers: Vec<Tier>,
    pub rank_by: String,
    pub tolerance: i64,
    pub improve: bool,
    pub dwell: Duration,
    pub min_gain_ms: i64,
    pub min_gain_pct: i64,
    pub confirm: i64,
    pub max_per_hour: i64,
    pub stranded: String,
    pub energy: String,
    /// Holds the group on this member; a scenario sets it.
    pub fixed: String,
    pub checks: BTreeMap<String, Check>,
    pub check_ids: Vec<String>,
    pub uses_exit: bool,
    pub egress: Egress,
    pub diagnostics: BTreeMap<String, Vec<Target>>,
    pub kinds: Vec<KindRule>,
    pub direct_split: Option<Cond>,
    /// The policy compiled for each network kind with an override.
    pub on: BTreeMap<String, Policy>,
}

impl Policy {
    /// The policy in force on a network of the given kind.
    pub fn for_kind(&self, kind: &str) -> &Policy {
        self.on.get(kind).unwrap_or(self)
    }

    /// The policy's tier rests on a check or an exit country
    /// (Policy.checksNode, machine.go:1207).
    pub fn checks_node(&self) -> bool {
        !self.check_ids.is_empty() || self.uses_exit
    }

    pub fn pauses(&self, kind: &str) -> bool {
        self.kinds
            .iter()
            .any(|rule| rule.kind == kind && rule.pause)
    }
}

struct Feel {
    dwell: Duration,
    min_gain_ms: i64,
    min_gain_pct: i64,
    confirm: i64,
    max_per_hour: i64,
}

fn feel_preset(name: &str) -> Feel {
    match name {
        "calm" => Feel {
            dwell: Duration::from_secs(30 * 60),
            min_gain_ms: 60,
            min_gain_pct: 30,
            confirm: 3,
            max_per_hour: 2,
        },
        "eager" => Feel {
            dwell: Duration::from_secs(2 * 60),
            min_gain_ms: 15,
            min_gain_pct: 10,
            confirm: 2,
            max_per_hour: 8,
        },
        _ => Feel {
            dwell: Duration::from_secs(10 * 60),
            min_gain_ms: 30,
            min_gain_pct: 20,
            confirm: 2,
            max_per_hour: 4,
        },
    }
}

/// `pick(value, fallback)`: the fallback iff `value` is the zero value —
/// an explicit 0 can never be chosen.
fn pick_i64(value: i64, fallback: i64) -> i64 {
    if value == 0 {
        fallback
    } else {
        value
    }
}

fn pick_duration(value: Duration, fallback: Duration) -> Duration {
    if value.is_zero() {
        fallback
    } else {
        value
    }
}

fn node_scope(profile: &Profile) -> CondScope {
    let mut tags = HashMap::new();
    for name in profile.tags.keys() {
        tags.insert(name.clone(), true);
    }
    let mut checks = HashMap::new();
    for id in profile.checks.keys() {
        checks.insert(id.clone(), true);
    }
    CondScope {
        tags: Some(tags),
        checks,
        diags: None,
    }
}

/// Compile one profile document into a `Policy` (Go's `compileProfile`,
/// policy.go:554-661). The document must already have passed
/// `parse_profile` validation; the errors here are the compile-time-only
/// rules (condition parse failures, `on`-kind declarations).
pub fn compile_profile(id: &str, profile: &Profile) -> Result<Policy, PathError> {
    let level = if profile.level.is_empty() {
        "simple".to_string()
    } else {
        profile.level.clone()
    };
    let rank_by = if profile.rank.by.is_empty() {
        "latency".to_string()
    } else {
        profile.rank.by.clone()
    };
    let stranded = if profile.stranded.is_empty() {
        "hold".to_string()
    } else {
        profile.stranded.clone()
    };
    let energy = if profile.energy.is_empty() {
        "balanced".to_string()
    } else {
        profile.energy.clone()
    };

    // Tags: each parsed with ParseCond(text, nil) — a tag definition may
    // not reference another tag.
    let mut tags = Vec::new();
    for name in profile.tags.keys() {
        let text = &profile.tags[name];
        let cond = parse_cond_scoped_pub(
            text,
            CondScope {
                tags: None,
                checks: HashMap::new(),
                diags: None,
            },
        )
        .map_err(|e| {
            PathError::new(
                &["tags", name],
                format!("tag {}: {}", name, e),
            )
        })?;
        tags.push(NamedCond {
            name: name.clone(),
            cond,
        });
    }

    let scope = node_scope(profile);
    let include = parse_cond_scoped_pub(&profile.pool.include, scope.clone()).map_err(|e| {
        PathError::new(&["pool", "include"], format!("pool include: {}", e))
    })?;
    let exclude = parse_cond_scoped_pub(&profile.pool.exclude, scope.clone()).map_err(|e| {
        PathError::new(&["pool", "exclude"], format!("pool exclude: {}", e))
    })?;

    let mut tiers = Vec::new();
    for (i, spec) in profile.prefer.iter().enumerate() {
        let when = parse_cond_scoped_pub(&spec.when, scope.clone()).map_err(|e| {
            PathError::new(
                &["prefer", &i.to_string(), "when"],
                format!("prefer {} ({}): {}", i + 1, spec.label, e),
            )
        })?;
        let label = if spec.label.is_empty() {
            format!("Tier {}", i + 1)
        } else {
            spec.label.clone()
        };
        tiers.push(Tier {
            label,
            when,
            last_resort: spec.last_resort,
            source: i,
        });
    }
    // A last-resort step yields to every other step, even one below it.
    tiers.sort_by_key(|t| t.last_resort);
    if tiers.is_empty() {
        let when = parse_cond_scoped_pub(
            "not dead",
            CondScope {
                tags: None,
                checks: HashMap::new(),
                diags: None,
            },
        )
        .ok()
        .flatten();
        tiers.push(Tier {
            label: "Working".to_string(),
            when,
            last_resort: false,
            source: 0,
        });
    }

    let feel_name = if profile.switch.feel.is_empty() {
        "balanced"
    } else {
        profile.switch.feel.as_str()
    };
    let preset = feel_preset(feel_name);
    let dwell = pick_duration(profile.switch.dwell, preset.dwell);
    let min_gain_ms = pick_i64(profile.switch.min_gain_ms, preset.min_gain_ms);
    let min_gain_pct = pick_i64(profile.switch.min_gain_pct, preset.min_gain_pct);
    let confirm = pick_i64(profile.switch.confirm, preset.confirm);
    let max_per_hour = pick_i64(profile.switch.max_per_hour, preset.max_per_hour);
    let improve = profile.switch.improve.unwrap_or(false);

    // Network: diagnostics, kinds, direct split (net scope).
    let mut diagnostics = BTreeMap::new();
    let mut net_scope = CondScope {
        tags: None,
        checks: HashMap::new(),
        diags: Some(HashMap::new()),
    };
    for name in profile.network.diagnose.keys() {
        net_scope
            .diags
            .as_mut()
            .unwrap()
            .insert(name.clone(), true);
        diagnostics.insert(
            name.clone(),
            profile.network.diagnose[name].targets(),
        );
    }
    let mut kinds = Vec::new();
    for (i, spec) in profile.network.kinds.iter().enumerate() {
        let when = parse_cond_scoped_pub(&spec.when, net_scope.clone()).map_err(|e| {
            PathError::new(
                &["network", "kinds", &i.to_string(), "when"],
                format!("network kind {}: {}", spec.kind, e),
            )
        })?;
        kinds.push(KindRule {
            kind: spec.kind.clone(),
            when,
            pause: spec.pause,
        });
    }
    let direct_split = parse_cond_scoped_pub(&profile.direct_split, net_scope).map_err(|e| {
        PathError::new(&["direct-split"], format!("direct-split: {}", e))
    })?;

    // Which checks the compiled conditions actually reference (walk),
    // and whether any of them reads exit.country.
    let mut used: Vec<String> = Vec::new();
    let mut uses_exit = false;
    let mut walk = |cond: &Option<Cond>| {
        if let Some(cond) = cond {
            cond.walk_refs(|r| match r {
                super::rcx_cond::NodeRef::Check(check) => {
                    if !used.contains(&check.to_string()) {
                        used.push(check.to_string());
                    }
                }
                super::rcx_cond::NodeRef::ExitCountry => uses_exit = true,
            });
        }
    };
    walk(&include);
    walk(&exclude);
    for tier in &tiers {
        walk(&tier.when);
    }
    used.sort();

    let echo = if profile.egress.echo.is_empty() {
        DEFAULT_ECHO.iter().map(|s| s.to_string()).collect()
    } else {
        profile.egress.echo.clone()
    };
    let agree = pick_i64(profile.egress.agree, DEFAULT_AGREE);

    Ok(Policy {
        id: id.to_string(),
        title: profile.title.clone(),
        level,
        include,
        exclude,
        tags,
        tiers,
        rank_by,
        tolerance: profile.rank.tolerance,
        improve,
        dwell,
        min_gain_ms,
        min_gain_pct,
        confirm,
        max_per_hour,
        stranded,
        energy,
        fixed: String::new(),
        checks: profile.checks.clone(),
        check_ids: used,
        uses_exit,
        egress: Egress { echo, agree },
        diagnostics,
        kinds,
        direct_split,
        on: BTreeMap::new(),
    })
}

// ================= mergeProfile / narrowPool =================

/// Pools only ever narrow: includes joined with `and`, excludes with
/// `or`, so no layer can admit what a lower one kept out.
pub fn narrow_pool(base: &Pool, child: &Pool) -> Pool {
    let join = |a: &str, b: &str, op: &str| -> String {
        if a.trim().is_empty() {
            b.to_string()
        } else if b.trim().is_empty() {
            a.to_string()
        } else {
            format!("({}) {} ({})", a, op, b)
        }
    };
    Pool {
        include: join(&base.include, &child.include, "and"),
        exclude: join(&base.exclude, &child.exclude, "or"),
    }
}

fn merge_map<V: Clone>(base: &BTreeMap<String, V>, child: &BTreeMap<String, V>) -> BTreeMap<String, V> {
    let mut out = base.clone();
    for (k, v) in child {
        out.insert(k.clone(), v.clone());
    }
    out
}

/// Layer child over base (Go's `mergeProfile`, policy.go:381-474).
/// Scalars: child wins iff non-empty/non-zero. `Switch`: a new `feel`
/// resets the whole switch to `{feel, base improve}` — changing feel
/// discards the base's explicit dwell/gain/confirm/max-per-hour.
pub fn merge_profile(base: &Profile, child: &Profile) -> Profile {
    let mut out = base.clone();
    if child.rcx != 0 {
        out.rcx = child.rcx;
    }
    if !child.title.is_empty() {
        out.title = child.title.clone();
    }
    if !child.description.is_empty() {
        out.description = child.description.clone();
    }
    if !child.level.is_empty() {
        out.level = child.level.clone();
    }
    out.pool = narrow_pool(&base.pool, &child.pool);
    for (name, cond) in &child.tags {
        out.tags.insert(name.clone(), cond.clone());
    }
    if !child.prefer.is_empty() {
        out.prefer = child.prefer.clone();
    }
    if !child.rank.by.is_empty() {
        out.rank.by = child.rank.by.clone();
    }
    if child.rank.tolerance != 0 {
        out.rank.tolerance = child.rank.tolerance;
    }
    {
        let s = &mut out.switch;
        let c = &child.switch;
        if !c.feel.is_empty() {
            *s = SwitchSpec {
                feel: c.feel.clone(),
                improve: s.improve,
                ..Default::default()
            };
        }
        if c.improve.is_some() {
            s.improve = c.improve;
        }
        if !c.dwell.is_zero() {
            s.dwell = c.dwell;
        }
        if c.min_gain_ms != 0 {
            s.min_gain_ms = c.min_gain_ms;
        }
        if c.min_gain_pct != 0 {
            s.min_gain_pct = c.min_gain_pct;
        }
        if c.confirm != 0 {
            s.confirm = c.confirm;
        }
        if c.max_per_hour != 0 {
            s.max_per_hour = c.max_per_hour;
        }
    }
    if !child.stranded.is_empty() {
        out.stranded = child.stranded.clone();
    }
    if !child.energy.is_empty() {
        out.energy = child.energy.clone();
    }
    out.checks = merge_map(&base.checks, &child.checks);
    out.network.diagnose = merge_map(&base.network.diagnose, &child.network.diagnose);
    if !child.network.kinds.is_empty() {
        out.network.kinds = child.network.kinds.clone();
    }
    out.on = merge_map(&base.on, &child.on);
    if !child.direct_split.is_empty() {
        out.direct_split = child.direct_split.clone();
    }
    if !child.egress.echo.is_empty() {
        out.egress.echo = child.egress.echo.clone();
    }
    if child.egress.agree != 0 {
        out.egress.agree = child.egress.agree;
    }
    if !child.l10n.is_empty() {
        let mut l10n = BTreeMap::new();
        for lang in merge_map(&base.l10n, &child.l10n).keys() {
            let base_lang = base.l10n.get(lang).cloned().unwrap_or_default();
            let child_lang = child.l10n.get(lang).cloned().unwrap_or_default();
            l10n.insert(lang.clone(), merge_map(&base_lang, &child_lang));
        }
        out.l10n = l10n;
    }
    out
}

/// A `Layer` (`on` value) as a `Profile` fragment, for the layered
/// compile in `Library::compile` (Go builds `&Profile{Pool, Prefer,
/// Rank, Switch, Stranded, Energy}` from the layer).
fn layer_as_profile(layer: &Layer) -> Profile {
    Profile {
        pool: layer.pool.clone(),
        prefer: layer.prefer.clone(),
        rank: layer.rank.clone(),
        switch: layer.switch.clone(),
        stranded: layer.stranded.clone(),
        energy: layer.energy.clone(),
        ..Default::default()
    }
}

// ================= Binding =================

#[derive(Clone, Default, Debug)]
pub struct Chip {
    pub label: String,
    pub include: String,
}

/// A group's binding: the profile it runs plus the user's narrowing and
/// slider choices (Go's `Binding`, profile.go:407-455). `fixed`/`extra`/
/// `tags`/`prefer_scenario` are scenario-private, set by `applyScenario`
/// only — the App never sends them.
#[derive(Clone, Default, Debug)]
pub struct Binding {
    pub profiles: Vec<String>,
    pub default_profile: String,
    pub profile: String,
    pub pool: Pool,
    pub feel: String,
    pub energy: String,
    pub chips: Vec<Chip>,
    pub prefer: Vec<TierSpec>,
    pub direct_split: bool,
    pub fixed: String,
    pub extra: Pool,
    pub tags: BTreeMap<String, String>,
    pub prefer_scenario: Vec<TierSpec>,
}

impl Binding {
    pub fn from_json(doc: &Json) -> Binding {
        let list_str = |key: &str| {
            doc.get(key)
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default()
        };
        let pool = match doc.get("pool") {
            Some(p) => Pool {
                include: p.get("include").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                exclude: p.get("exclude").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            },
            None => Pool::default(),
        };
        let prefer = doc
            .get("prefer")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .map(|t| TierSpec {
                        label: t.get("label").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        when: t.get("when").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        last_resort: t
                            .get("last-resort")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let chips = doc
            .get("chips")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .map(|c| Chip {
                        label: c.get("label").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        include: c
                            .get("include")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Binding {
            profiles: list_str("profiles"),
            default_profile: doc
                .get("default")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            profile: doc.get("profile").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            pool,
            feel: doc.get("feel").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            energy: doc.get("energy").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            chips,
            prefer,
            direct_split: doc
                .get("directSplit")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            ..Default::default()
        }
    }

    /// Chips that are usable (Go's `usableChips`, profile.go:457-477):
    /// non-empty label, unique `include`, at most 12, and an `include`
    /// that parses (against the policy's tags) to a non-nil condition.
    pub fn usable_chips(&self, tags: &HashMap<String, bool>) -> Vec<Chip> {
        let mut out = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for chip in &self.chips {
            if chip.label.is_empty() || seen.contains(&chip.include) {
                continue;
            }
            seen.push(chip.include.clone());
            if out.len() >= 12 {
                break;
            }
            let scope = CondScope {
                tags: Some(tags.clone()),
                checks: HashMap::new(),
                diags: None,
            };
            match parse_cond_scoped_pub(&chip.include, scope) {
                Ok(Some(_)) => out.push(chip.clone()),
                _ => continue,
            }
        }
        out
    }
}

// ================= Library =================

#[derive(Clone, Debug)]
pub struct LibraryEntry {
    pub id: String,
    pub kind: String,
    pub source: String,
    pub title: String,
    pub description: String,
    pub level: String,
    /// What this profile extends, if anything (Go's `info.Extends`).
    pub extends: String,
    pub error: String,
    pub l10n: BTreeMap<String, BTreeMap<String, String>>,
    pub profile: Option<Profile>,
    pub text: String,
}

/// One scenario entry (Go's `scenarioEntry`, policy.go:143-147):
/// the parsed document when it parsed, else the error that stopped
/// it. The title falls back to the id, as Go's `addScenario` does.
pub struct ScenarioEntry {
    pub id: String,
    pub source: String,
    pub title: String,
    pub description: String,
    pub error: String,
    pub scenario: Option<super::rcx_scenario::Scenario>,
    pub text: String,
}

/// The profile library: built-ins first, then subscription (provider),
/// then user entries (Go's `NewLibrary` load order, policy.go:157-251).
/// Subscription entries do not exist in this kernel yet.
#[derive(Default)]
pub struct Library {
    pub entries: BTreeMap<String, LibraryEntry>,
    pub scenarios: BTreeMap<String, ScenarioEntry>,
    pub provider_hosts: Vec<String>,
    pub trusted: Vec<String>,
}

impl Library {
    pub fn new(provider_hosts: Vec<String>, trusted: Vec<String>) -> Library {
        Library {
            entries: BTreeMap::new(),
            scenarios: BTreeMap::new(),
            provider_hosts,
            trusted,
        }
    }

    /// Add one entry. On parse/validate failure the entry stays listed
    /// with `error` set and `profile = None` (Go's `add`, policy.go:206).
    pub fn add(&mut self, id: &str, kind: &str, source: &str, text: &str) {
        // Scenarios live in their own map (Go's `addScenario`,
        // policy.go:275-291): a scenario id must never resolve as a
        // profile. The parsed document is kept when it parsed; the
        // error when it did not.
        if kind == "scenario" {
            let cid = canonical_id(id);
            match super::rcx_profile::parse_scenario(text) {
                Ok(doc) => {
                    let scenario = super::rcx_scenario::Scenario::from_yaml(&doc);
                    let title = if scenario.title.is_empty() {
                        cid.clone()
                    } else {
                        scenario.title.clone()
                    };
                    self.scenarios.insert(
                        cid.clone(),
                        ScenarioEntry {
                            id: cid,
                            source: source.to_string(),
                            title,
                            description: scenario.description.clone(),
                            error: String::new(),
                            scenario: Some(scenario),
                            text: text.to_string(),
                        },
                    );
                }
                Err(issues) => {
                    self.scenarios.insert(
                        cid.clone(),
                        ScenarioEntry {
                            id: cid.clone(),
                            source: source.to_string(),
                            title: cid,
                            description: String::new(),
                            error: issues
                                .first()
                                .map(|i| i.message.clone())
                                .unwrap_or_default(),
                            scenario: None,
                            text: text.to_string(),
                        },
                    );
                }
            }
            return;
        }
        let parsed = super::rcx_profile::parse_profile(text).map(|_| ());
        // Best-effort partial parse: Go's `add` (policy.go:203-215)
        // keeps title/level/description/extends from the document even
        // when validation fails (title falls back to the id).
        let doc: Y = serde_yaml::from_str(text).unwrap_or(Y::Null);
        let partial = Profile::from_yaml(&doc);
        let (profile, error) = match parsed {
            Ok(()) => (Some(partial.clone()), String::new()),
            Err(issues) => (
                None,
                issues.first().map(|i| i.message.clone()).unwrap_or_default(),
            ),
        };
        let (title, description, level, l10n) = match &profile {
            Some(p) => (
                p.title.clone(),
                p.description.clone(),
                p.level.clone(),
                p.l10n.clone(),
            ),
            None => (
                if partial.title.is_empty() {
                    id.to_string()
                } else {
                    partial.title.clone()
                },
                partial.description.clone(),
                partial.level.clone(),
                partial.l10n.clone(),
            ),
        };
        self.entries.insert(
            id.to_string(),
            LibraryEntry {
                id: id.to_string(),
                kind: kind.to_string(),
                source: source.to_string(),
                title,
                description,
                level,
                extends: partial.extends.clone(),
                error,
                l10n,
                profile,
                text: text.to_string(),
            },
        );
    }

    /// The extends chain, profile first (Go's `chain`, policy.go:339-379).
    pub fn chain(&self, id: &str) -> Result<Vec<String>, PathError> {
        let id = canonical_id(id);
        let mut chain: Vec<String> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        let mut current = id.clone();
        while !current.is_empty() {
            if seen.contains(&current) {
                return Err(PathError::new(
                    &[],
                    format!("profile {} extends itself", current),
                ));
            }
            if chain.len() > MAX_EXTENDS_DEPTH {
                return Err(PathError::new(
                    &[],
                    format!(
                        "profile {} extends more than {} levels deep",
                        id, MAX_EXTENDS_DEPTH
                    ),
                ));
            }
            seen.push(current.clone());
            let Some(entry) = self.entries.get(&current) else {
                return Err(PathError::new(
                    &[],
                    format!("profile {} not found", current),
                ));
            };
            let Some(profile) = &entry.profile else {
                return Err(PathError::new(
                    &[],
                    format!("profile {}: {}", current, entry.error),
                ));
            };
            chain.push(current.clone());
            current = canonical_id(&profile.extends);
        }
        Ok(chain)
    }

    /// Merge the chain base-first and clear `Extends` on the result
    /// (Go's `Resolve`, policy.go:336-350).
    pub fn resolve(&self, id: &str) -> Result<Profile, PathError> {
        let chain = self.chain(id)?;
        let mut merged = Profile::default();
        for entry_id in chain.iter().rev() {
            let entry = &self.entries[entry_id];
            let profile = entry.profile.as_ref().unwrap();
            merged = merge_profile(&merged, profile);
        }
        merged.extends = String::new();
        Ok(merged)
    }

    /// Hosts in the extends chain that need the user's consent (Go's
    /// `Library.consent`, trust.go:140-164): only provider-source entries
    /// are checked; a host is allowed when it is neutral (a default-echo
    /// host or an endpoint host of a built-in profile), the provider's
    /// own registrable domain, or user-trusted.
    pub fn consent_hosts(&self, id: &str) -> Result<Vec<String>, PathError> {
        let chain = self.chain(id)?;
        let mut hosts: Vec<String> = Vec::new();
        for entry_id in &chain {
            let entry = &self.entries[entry_id];
            if entry.source != PROVIDER_SOURCE {
                continue;
            }
            if entry.profile.is_none() {
                continue;
            }
            let doc: Y = serde_yaml::from_str(&entry.text).unwrap_or(Y::Null);
            for (host, _, _) in super::rcx_profile::doc_endpoints(&doc) {
                if self.allows(&host) {
                    continue;
                }
                if !hosts.contains(&host) {
                    hosts.push(host);
                }
            }
        }
        hosts.sort();
        Ok(hosts)
    }

    pub fn consent(&self, id: &str) -> Result<(), PathError> {
        let hosts = self.consent_hosts(id)?;
        if hosts.is_empty() {
            Ok(())
        } else {
            Err(PathError::new(
                &[],
                format!(
                    "profile {} contacts {}; allow them first",
                    canonical_id(id),
                    hosts.join(", ")
                ),
            ))
        }
    }

    /// A scenario's title and source for status (Go's `ScenarioInfo`,
    /// policy.go:299-305).
    pub fn scenario_info(&self, id: &str) -> Option<(String, String)> {
        self.scenarios
            .get(&canonical_id(id))
            .map(|e| (e.title.clone(), e.source.clone()))
    }

    /// A subscription scenario may only contact hosts the user allowed
    /// (Go's `scenarioConsent`, scenario.go:351-366). User and built-in
    /// scenarios need no consent.
    pub fn scenario_consent(&self, id: &str) -> Result<(), CompileError> {
        let id = canonical_id(id);
        let Some(entry) = self.scenarios.get(&id) else {
            return Ok(());
        };
        if entry.source != PROVIDER_SOURCE {
            return Ok(());
        }
        let doc: Y = serde_yaml::from_str(&entry.text).unwrap_or(Y::Null);
        let mut hosts: Vec<String> = Vec::new();
        for (host, _, _) in super::rcx_profile::doc_endpoints(&doc) {
            if self.allows(&host) {
                continue;
            }
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        hosts.sort();
        if hosts.is_empty() {
            Ok(())
        } else {
            Err(CompileError {
                err: PathError::new(
                    &[],
                    format!(
                        "profile {} contacts {}; allow them first",
                        id,
                        hosts.join(", ")
                    ),
                ),
                consent: true,
                hosts,
            })
        }
    }

    fn allows(&self, host: &str) -> bool {
        let host = host.to_lowercase();
        if neutral_hosts().contains(&host) {
            return true;
        }
        if self.trusted.iter().any(|t| t.to_lowercase().trim() == host) {
            return true;
        }
        let site = site_of(&host);
        self.provider_hosts
            .iter()
            .any(|p| site_of(&p.to_lowercase()) == site)
    }

    /// Whether this library holds an entry for `id`.
    pub fn has(&self, id: &str) -> bool {
        self.entries.contains_key(&canonical_id(id))
    }

    /// Build the policy a group runs (Go's `Library.Compile`,
    /// policy.go:496-552). A consent failure is reported as a
    /// `CompileError` with `consent == true` so the caller can fall
    /// back to the default profile instead of failing the group.
    pub fn compile(&self, id: &str, binding: &Binding) -> Result<Policy, CompileError> {
        let mut profile = self.resolve(id).map_err(|e| CompileError {
            err: e,
            consent: false,
            hosts: Vec::new(),
        })?;
        // A scenario program's own order beats the binding's (policy.go:500).
        let mut order = binding.prefer_scenario.clone();
        if order.is_empty() {
            order = binding.prefer.clone();
        }
        if !order.is_empty() {
            if order.len() > MAX_TIERS {
                return Err(CompileError {
                    err: PathError::new(
                        &["prefer"],
                        format!("more than {} preference tiers", MAX_TIERS),
                    ),
                    consent: false,
                    hosts: Vec::new(),
                });
            }
            let mut with_order = Profile::default();
            with_order.prefer = order;
            profile = merge_profile(&profile, &with_order);
        }
        self.consent(id).map_err(|e| {
            let hosts = self.consent_hosts(id).unwrap_or_default();
            CompileError {
                err: e,
                consent: true,
                hosts,
            }
        })?;
        let mut overlay = Profile {
            pool: narrow_pool(&binding.pool, &binding.extra),
            energy: binding.energy.clone(),
            tags: binding.tags.clone(),
            ..Default::default()
        };
        if !binding.feel.is_empty() {
            overlay.switch.feel = binding.feel.clone();
        }
        validate_overlay(&overlay).map_err(|e| CompileError {
            err: e,
            consent: false,
            hosts: Vec::new(),
        })?;
        let mut policy = compile_profile(&canonical_id(id), &merge_profile(&profile, &overlay))
            .map_err(|e| CompileError {
            err: e,
            consent: false,
            hosts: Vec::new(),
        })?;
        policy.fixed = binding.fixed.clone();
        // Per-`on` layer: the kind must be declared by the profile, and
        // the user overlay sits above the network override too.
        let declared: Vec<String> = policy.kinds.iter().map(|k| k.kind.clone()).collect();
        let mut on_keys: Vec<String> = profile.on.keys().cloned().collect();
        on_keys.sort();
        for kind in on_keys {
            if !declared.contains(&kind) {
                return Err(CompileError {
                    err: PathError::new(
                        &["on", &kind],
                        format!(
                            "on {}: the profile declares no network kind {}",
                            kind, kind
                        ),
                    ),
                    consent: false,
                    hosts: Vec::new(),
                });
            }
            let layer = &profile.on[&kind];
            let layered = merge_profile(
                &merge_profile(&profile, &layer_as_profile(layer)),
                &overlay,
            );
            let mut compiled = compile_profile(&canonical_id(id), &layered).map_err(|e| {
                CompileError {
                    err: PathError::new(
                        &["on", &kind],
                        format!("on {}: {}", kind, e.message),
                    ),
                    consent: false,
                    hosts: Vec::new(),
                }
            })?;
            compiled.fixed = binding.fixed.clone();
            policy.on.insert(kind, compiled);
        }
        Ok(policy)
    }
}

/// The overlay's own validation (Go runs `overlay.validate()` in
/// `Compile`): only Energy and Switch.Feel can be set on it, so only
/// those two rules can fire.
fn validate_overlay(overlay: &Profile) -> Result<(), PathError> {
    if !overlay.energy.is_empty()
        && !matches!(overlay.energy.as_str(), "eco" | "balanced" | "precise")
    {
        return Err(PathError::new(
            &["energy"],
            format!(
                "energy {:?} is not eco, balanced or precise",
                overlay.energy
            ),
        ));
    }
    if !overlay.switch.feel.is_empty()
        && !matches!(overlay.switch.feel.as_str(), "calm" | "balanced" | "eager")
    {
        return Err(PathError::new(
            &["switch", "feel"],
            format!(
                "switch feel {:?} is not calm, balanced or eager",
                overlay.switch.feel
            ),
        ));
    }
    Ok(())
}

/// Neutral hosts (Go's `neutralHosts`, trust.go:59-75): the two
/// default-echo hosts plus every endpoint host of every built-in profile.
/// "Shipped with the app, they need nobody's consent."
fn neutral_hosts() -> Vec<String> {
    let mut hosts: Vec<String> = DEFAULT_ECHO
        .iter()
        .filter_map(|u| super::rcx_profile::endpoint_host_pub(u))
        .collect();
    for text in [
        include_str!("rcx_builtin/bypass-cn.yaml"),
        include_str!("rcx_builtin/bypass-ir.yaml"),
        include_str!("rcx_builtin/bypass-ru.yaml"),
        include_str!("rcx_builtin/fastest.yaml"),
        include_str!("rcx_builtin/from-list.yaml"),
        include_str!("rcx_builtin/simple.yaml"),
        include_str!("rcx_builtin/stable.yaml"),
        include_str!("rcx_builtin/whitelist-ru.yaml"),
        include_str!("rcx_builtin/scenarios/every-group.yaml"),
        include_str!("rcx_builtin/scenarios/whitelist-ru.yaml"),
    ] {
        let doc: Y = serde_yaml::from_str(text).unwrap_or(Y::Null);
        for (host, _, _) in super::rcx_profile::doc_endpoints(&doc) {
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
    }
    hosts
}

/// `siteOf` (trust.go:115-124): lowercase, strip trailing `.`; an IP is
/// its own site; otherwise the registrable domain. This kernel has no
/// public-suffix data, so a host is its own site — the conservative
/// fallback: a provider subdomain needs explicit trust instead of
/// matching by registrable domain.
fn site_of(host: &str) -> String {
    let host = host.to_lowercase();
    let host = host.trim_end_matches('.');
    host.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(text: &str) -> Profile {
        let doc: Y = serde_yaml::from_str(text).unwrap();
        Profile::from_yaml(&doc)
    }

    fn builtin_library() -> Library {
        let mut lib = Library::new(vec![], vec![]);
        for (name, text) in [
            ("simple", include_str!("rcx_builtin/simple.yaml")),
            ("fastest", include_str!("rcx_builtin/fastest.yaml")),
            ("from-list", include_str!("rcx_builtin/from-list.yaml")),
            ("stable", include_str!("rcx_builtin/stable.yaml")),
        ] {
            lib.add(&format!("builtin/{}", name), "", BUILTIN_SOURCE, text);
        }
        lib
    }

    #[test]
    fn compile_builtin_simple_applies_defaults() {
        let lib = builtin_library();
        let p = lib.compile("builtin/simple", &Binding::default()).unwrap();
        assert_eq!(p.id, "builtin/simple");
        assert_eq!(p.level, "simple");
        assert_eq!(p.rank_by, "latency");
        assert_eq!(p.tolerance, 50);
        assert_eq!(p.stranded, "hold");
        assert_eq!(p.energy, "balanced");
        // simple.yaml: feel calm, improve false.
        assert!(!p.improve);
        assert_eq!(p.dwell, Duration::from_secs(30 * 60));
        assert_eq!(p.max_per_hour, 2);
        assert_eq!(p.min_gain_ms, 60);
        assert_eq!(p.tiers.len(), 1);
        assert_eq!(p.tiers[0].label, "Working");
        assert_eq!(p.egress.agree, 2);
        assert_eq!(p.egress.echo.len(), 2);
        assert!(p.check_ids.is_empty());
        assert!(!p.uses_exit);
    }

    #[test]
    fn compile_fastest_improves() {
        let lib = builtin_library();
        let p = lib.compile("builtin/fastest", &Binding::default()).unwrap();
        assert!(p.improve);
        assert_eq!(p.dwell, Duration::from_secs(10 * 60));
        assert_eq!(p.max_per_hour, 4);
    }

    #[test]
    fn compile_time_condition_errors_carry_paths() {
        let bad_tag = profile("rcx: 1\ntags:\n  fast: 'bogus = 1'\n");
        let err = compile_profile("x", &bad_tag).unwrap_err();
        assert_eq!(err.at_path(), "tags.fast");
        assert!(err.message.contains("tag fast:"), "{}", err.message);

        let bad_tier = profile("rcx: 1\nprefer:\n  - { label: A, when: 'latency ~ /x/' }\n");
        let err = compile_profile("x", &bad_tier).unwrap_err();
        assert_eq!(err.at_path(), "prefer.0.when");
        assert!(err.message.contains("prefer 1 (A):"), "{}", err.message);
    }

    #[test]
    fn extends_chain_merges_base_first() {
        let lib = builtin_library();
        let merged = lib.resolve("builtin/from-list").unwrap();
        assert_eq!(merged.extends, "");
        // from-list extends simple: simple's Working tier survives.
        assert!(merged.prefer.iter().any(|t| t.label == "Working"));
        let err = lib.resolve("builtin/nope").unwrap_err();
        assert!(err.message.contains("not found"));
    }

    #[test]
    fn merge_pool_narrows_only() {
        let base = Pool {
            include: "country = US".to_string(),
            exclude: String::new(),
        };
        let child = Pool {
            include: "not dead".to_string(),
            exclude: "dead".to_string(),
        };
        let merged = narrow_pool(&base, &child);
        assert_eq!(merged.include, "(country = US) and (not dead)");
        assert_eq!(merged.exclude, "dead");
    }

    #[test]
    fn merge_profile_feel_change_resets_switch() {
        let mut base = Profile::default();
        base.switch = SwitchSpec {
            feel: "calm".to_string(),
            dwell: Duration::from_secs(999),
            min_gain_ms: 99,
            ..Default::default()
        };
        let mut child = Profile::default();
        child.switch.feel = "eager".to_string();
        let merged = merge_profile(&base, &child);
        assert_eq!(merged.switch.feel, "eager");
        // Changing feel discards the base's explicit dwell/gain.
        assert_eq!(merged.switch.dwell, Duration::ZERO);
        assert_eq!(merged.switch.min_gain_ms, 0);
    }

    #[test]
    fn binding_prefer_overrides_profile_tiers() {
        let lib = builtin_library();
        let mut binding = Binding::default();
        binding.prefer = vec![TierSpec {
            label: "Mine".to_string(),
            when: "not dead".to_string(),
            last_resort: false,
        }];
        let p = lib.compile("builtin/simple", &binding).unwrap();
        assert_eq!(p.tiers.len(), 1);
        assert_eq!(p.tiers[0].label, "Mine");
    }

    #[test]
    fn consent_is_empty_without_provider_entries() {
        let lib = builtin_library();
        assert!(lib.consent("builtin/simple").is_ok());
        assert!(lib.consent("builtin/from-list").is_ok());
    }

    #[test]
    fn usable_chips_drop_bad_includes() {
        let mut binding = Binding::default();
        binding.chips = vec![
            Chip {
                label: "Good".to_string(),
                include: "not dead".to_string(),
            },
            Chip {
                label: "Bad".to_string(),
                include: "bogus = 1".to_string(),
            },
            Chip {
                label: String::new(),
                include: "not dead".to_string(),
            },
        ];
        let usable = binding.usable_chips(&HashMap::new());
        assert_eq!(usable.len(), 1);
        assert_eq!(usable[0].label, "Good");
    }

    #[test]
    fn canonical_id_rules() {
        assert_eq!(canonical_id("simple"), "provider/simple");
        assert_eq!(canonical_id("builtin/simple"), "builtin/simple");
        assert_eq!(canonical_id(""), "");
        assert_eq!(canonical_id("  simple  "), "provider/simple");
    }
}
