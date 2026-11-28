//! The RCX scenario engine (D2 step e): a port of Go `core/rcx/
//! scenario.go` + `route.go` — `ParseScenario`'s compile half,
//! `CompileScenario`, `targets` / `fixedMembers` / `modeFor`,
//! `activeScenario`, `routesKey`, and the `AppliedRoutes` shape the
//! config-load hook and status report.
//!
//! Parse-time validation lives in `rcx_profile.rs` (`parse_scenario`);
//! this module is the typed document and everything that runs after
//! the document is known good. Route match parsing (`ParseRouteMatch`,
//! `normalizeMatch`) also lives here because the validator in
//! `rcx_profile.rs` calls it — one definition, two users.
//!
//! Go notes kept in the code:
//! - `checkProgram`'s shortcut: a program with no profile but a pool or
//!   prefer list is NOT checked here — its tags resolve when it runs.
//! - `routesKey` covers name/match/`to` only; a program change applies
//!   live and needs no new config.
//! - A route name that is also a group name takes its program on the
//!   route, not under groups (validated in `rcx_profile.rs`).

use std::collections::{BTreeMap, HashMap};

use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use super::rcx_cond::{parse_cond_scoped_pub, CondScope};
use super::rcx_decide::Reason;
use super::rcx_machine::{SubscriptionLayer, UserLayer};
use super::rcx_policy::{
    canonical_id, compile_profile, CompileError, Library, NetworkSpec, PathError, Policy, Pool,
    Profile, TierSpec,
};

type Y = serde_yaml::Value;

pub const MAIN_TARGET: &str = "$main";
pub const ALL_TARGET: &str = "*";
pub const GLOBAL_TARGET: &str = "GLOBAL";

pub const MAX_ROUTES: usize = 32;
pub const MAX_ROUTE_MATCHES: usize = 128;
pub const MAX_ROUTE_NAME: usize = 64;
pub const MAX_ROUTE_DESCRIBE: usize = 240;

/// Names a route group can never take: mihomo targets and the
/// scenario's own wildcards (route.go `reservedRouteNames`).
pub const RESERVED_ROUTE_NAMES: &[&str] = &[
    MAIN_TARGET,
    ALL_TARGET,
    GLOBAL_TARGET,
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
];

/// Route match types; `true` marks the ones that take `no-resolve`
/// (route.go `routeTypes`).
const ROUTE_TYPES: &[(&str, bool)] = &[
    ("DOMAIN", false),
    ("DOMAIN-SUFFIX", false),
    ("DOMAIN-KEYWORD", false),
    ("DOMAIN-WILDCARD", false),
    ("DOMAIN-REGEX", false),
    ("GEOSITE", false),
    ("GEOIP", true),
    ("IP-CIDR", true),
    ("IP-CIDR6", true),
    ("IP-ASN", true),
    ("SRC-IP-CIDR", false),
    ("DST-PORT", false),
    ("PROCESS-NAME", false),
    ("PROCESS-PATH", false),
    ("RULE-SET", true),
];

fn route_type_takes_no_resolve(ty: &str) -> Option<bool> {
    ROUTE_TYPES
        .iter()
        .find(|(name, _)| *name == ty)
        .map(|(_, takes)| *takes)
}

// ================= Route matches =================

/// One parsed match entry (route.go `RouteMatch`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteMatch {
    pub type_: String,
    pub payload: String,
    pub no_resolve: bool,
}

impl RouteMatch {
    /// Canonical `TYPE,payload[,no-resolve]` form.
    pub fn as_str(&self) -> String {
        let mut out = format!("{},{}", self.type_, self.payload);
        if self.no_resolve {
            out.push_str(",no-resolve");
        }
        out
    }

    /// The mihomo rule sending this match to `target`.
    pub fn rule(&self, target: &str) -> String {
        let mut out = format!("{},{},{}", self.type_, self.payload, target);
        if self.no_resolve {
            out.push_str(",no-resolve");
        }
        out
    }
}

/// Parse one match entry (Go's `ParseRouteMatch`, route.go:72-113).
/// Error strings are verbatim so the studio shows Go's text.
pub fn parse_route_match(entry: &str) -> Result<RouteMatch, String> {
    let (kind, rest) = match entry.split_once(',') {
        Some((k, r)) => (k, r),
        None => (entry, ""),
    };
    let type_ = kind.trim().to_uppercase();
    let Some(takes_no_resolve) = route_type_takes_no_resolve(&type_) else {
        return Err(format!(
            "{:?} is not a match type a route can use",
            kind.trim()
        ));
    };
    let mut m = RouteMatch {
        type_,
        payload: String::new(),
        no_resolve: false,
    };
    if m.type_ == "DOMAIN-REGEX" {
        // The regex keeps the whole remainder, commas included.
        m.payload = rest.trim().to_string();
    } else {
        let mut parts = rest.split(',');
        m.payload = parts.next().unwrap_or("").trim().to_string();
        for param in parts {
            let param = param.trim();
            if param != "no-resolve" || !takes_no_resolve {
                return Err(format!("{} takes no option {:?}", m.type_, param));
            }
            m.no_resolve = true;
        }
    }
    if m.payload.is_empty() {
        return Err(format!("{} needs a value", m.type_));
    }
    match m.type_.as_str() {
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => {
            if !is_cidr(&m.payload) {
                return Err(format!(
                    "{} {:?} is not an address range like 10.0.0.0/8",
                    m.type_, m.payload
                ));
            }
        }
        "IP-ASN" => {
            if m.payload.parse::<u32>().is_err() {
                return Err(format!("IP-ASN {:?} is not a number", m.payload));
            }
        }
        "DST-PORT" => {
            if !valid_ports(&m.payload) {
                return Err(format!(
                    "DST-PORT {:?} is not a port or range like 443 or 8000-8100",
                    m.payload
                ));
            }
        }
        _ => {}
    }
    Ok(m)
}

fn is_cidr(s: &str) -> bool {
    let Some((addr, prefix)) = s.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u32>() else {
        return false;
    };
    match addr.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => prefix <= 32,
        Ok(std::net::IpAddr::V6(_)) => prefix <= 128,
        Err(_) => false,
    }
}

/// Go's `validPorts` (route.go:115-129): slash-separated groups, each
/// a single 16-bit port or a `low-high` range.
fn valid_ports(spec: &str) -> bool {
    for part in spec.split('/') {
        let (low, high) = match part.split_once('-') {
            Some((l, h)) => (l, h),
            None => (part, part),
        };
        for port in [low, high] {
            if port.parse::<u16>().is_err() {
                return false;
            }
        }
    }
    true
}

/// Accept each entry as `TYPE,value` and also the split form a flow
/// sequence `[GEOSITE, youtube]` decodes to — a bare type, then the
/// payload, then optionally a bare `no-resolve` (Go's `normalizeMatch`,
/// route.go:131-153). Returns the canonical entries, or the index and
/// message of the first bad one.
pub fn normalize_matches(items: &[String]) -> Result<Vec<String>, (usize, String)> {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < items.len() {
        let at = i;
        let mut entry = items[i].trim().to_string();
        if route_type_takes_no_resolve(&entry.to_uppercase()).is_some() && i + 1 < items.len() {
            i += 1;
            entry.push(',');
            entry.push_str(items[i].trim());
            if i + 1 < items.len() && items[i + 1].trim() == "no-resolve" {
                i += 1;
                entry.push_str(",no-resolve");
            }
        }
        match parse_route_match(&entry) {
            Ok(m) => out.push(m.as_str()),
            Err(e) => return Err((at, e)),
        }
        i += 1;
    }
    Ok(out)
}

// ================= Typed scenario documents =================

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

/// One group's program: a profile, a pool, preference tiers, or a
/// fixed member (Go's `Program`, scenario.go:36-40).
#[derive(Clone, Debug, Default)]
pub struct Program {
    pub profile: String,
    pub pool: Pool,
    pub prefer: Vec<TierSpec>,
    pub to: String,
}

impl Program {
    pub fn from_yaml(doc: &Y) -> Program {
        Program {
            profile: ystr(doc, "profile"),
            pool: ypool(doc),
            prefer: doc
                .get("prefer")
                .and_then(|v| v.as_sequence())
                .map(|s| s.iter().map(ytier).collect())
                .unwrap_or_default(),
            to: ystr(doc, "to"),
        }
    }

    /// Go's `program.Pool != (Pool{})`.
    pub fn has_pool(&self) -> bool {
        !self.pool.include.is_empty() || !self.pool.exclude.is_empty()
    }
}

/// One scenario route: match entries plus an inline program (Go's
/// `Route`, route.go:24-30).
#[derive(Clone, Debug, Default)]
pub struct Route {
    pub name: String,
    pub description: String,
    /// Canonical match entries (normalised at parse time).
    pub match_: Vec<String>,
    pub program: Program,
}

impl Route {
    pub fn from_yaml(doc: &Y) -> Route {
        Route {
            name: ystr(doc, "name"),
            description: ystr(doc, "description"),
            match_: doc
                .get("match")
                .and_then(|v| v.as_sequence())
                .map(|s| {
                    s.iter()
                        .filter_map(|v| v.as_str().map(|t| t.to_string()))
                        .collect()
                })
                .unwrap_or_default(),
            program: Program::from_yaml(doc),
        }
    }
}

/// A per-network layer: a mode plus the programs it replaces
/// (Go's `ScenarioLayer`, scenario.go:31-34).
#[derive(Clone, Debug, Default)]
pub struct ScenarioLayer {
    pub mode: String,
    pub groups: BTreeMap<String, Program>,
}

/// A parsed scenario document (Go's `Scenario`, scenario.go:18-29).
/// `l10n` is not kept: compile never reads it.
#[derive(Clone, Debug, Default)]
pub struct Scenario {
    pub title: String,
    pub description: String,
    pub tags: BTreeMap<String, String>,
    pub network: NetworkSpec,
    pub mode: String,
    pub base: BTreeMap<String, Program>,
    pub on: BTreeMap<String, ScenarioLayer>,
    pub routes: Vec<Route>,
}

impl Scenario {
    pub fn from_yaml(doc: &Y) -> Scenario {
        let mut tags = BTreeMap::new();
        if let Some(map) = doc.get("tags").and_then(|v| v.as_mapping()) {
            for (k, v) in map {
                if let (Some(k), Some(v)) = (k.as_str(), v.as_str()) {
                    tags.insert(k.to_string(), v.to_string());
                }
            }
        }
        let mut base = BTreeMap::new();
        if let Some(map) = doc.get("groups").and_then(|v| v.as_mapping()) {
            for (k, v) in map {
                if let Some(k) = k.as_str() {
                    base.insert(k.to_string(), Program::from_yaml(v));
                }
            }
        }
        let mut on = BTreeMap::new();
        if let Some(map) = doc.get("on").and_then(|v| v.as_mapping()) {
            for (k, v) in map {
                let Some(k) = k.as_str() else { continue };
                let mut groups = BTreeMap::new();
                if let Some(gm) = v.get("groups").and_then(|g| g.as_mapping()) {
                    for (name, prog) in gm {
                        if let Some(name) = name.as_str() {
                            groups.insert(name.to_string(), Program::from_yaml(prog));
                        }
                    }
                }
                on.insert(
                    k.to_string(),
                    ScenarioLayer {
                        mode: ystr(v, "mode"),
                        groups,
                    },
                );
            }
        }
        let routes = doc
            .get("routes")
            .and_then(|v| v.as_sequence())
            .map(|s| s.iter().map(Route::from_yaml).collect())
            .unwrap_or_default();
        Scenario {
            title: ystr(doc, "title"),
            description: ystr(doc, "description"),
            tags,
            // The network parses exactly like a profile's (diagnose +
            // kinds); reuse the profile parser for it.
            network: Profile::from_yaml(doc).network,
            mode: ystr(doc, "mode"),
            base,
            on,
            routes,
        }
    }
}

/// What the running config was built with: the key of the routes it
/// was given, the groups that made it in, and why a route was left
/// out (Go's `AppliedRoutes`, route.go:221-228).
#[derive(Clone, Debug, Default)]
pub struct AppliedRoutes {
    pub applied: bool,
    pub key: String,
    pub groups: Vec<String>,
    pub problems: BTreeMap<String, Reason>,
}

/// One route of the scenario in priority order, as status reports it
/// (Go's `RouteStatus`, status.go:64-70).
#[derive(Clone, Debug)]
pub struct RouteStatus {
    pub name: String,
    pub to: String,
    pub problem: Option<Reason>,
}

// ================= Compiled scenario =================

/// A scenario resolved against the library: every profile it names
/// exists and every condition parses (Go's `compiledScenario`,
/// scenario.go:147-160).
#[derive(Clone, Debug)]
pub struct CompiledScenario {
    pub id: String,
    pub title: String,
    pub tags: BTreeMap<String, String>,
    pub net: Policy,
    pub mode: String,
    pub mode_on: BTreeMap<String, String>,
    pub base: BTreeMap<String, Program>,
    pub on: BTreeMap<String, BTreeMap<String, Program>>,
    pub routes: Vec<Route>,
    pub routes_key: String,
}

/// A program resolved to one group, with the key that named it
/// (Go's `assignment`, scenario.go:174-177).
#[derive(Clone, Debug)]
pub struct Assignment {
    pub key: String,
    pub program: Program,
}

impl CompiledScenario {
    pub fn kinds(&self) -> Vec<String> {
        self.net.kinds.iter().map(|r| r.kind.clone()).collect()
    }

    /// The tunnel mode on this network kind (scenario.go:162-167).
    pub fn mode_for(&self, kind: &str) -> String {
        match self.mode_on.get(kind) {
            Some(mode) if !mode.is_empty() => mode.clone(),
            _ => self.mode.clone(),
        }
    }

    /// Whether the scenario holds the mode on any network
    /// (scenario.go:169-171).
    pub fn holds_mode(&self) -> bool {
        !self.mode.is_empty() || self.mode_on.values().any(|m| !m.is_empty())
    }

    /// The programs in force on this network kind: a layer program
    /// replaces the base program for that group whole
    /// (scenario.go:173-178).
    pub fn programs(&self, kind: &str) -> &BTreeMap<String, Program> {
        self.on.get(kind).unwrap_or(&self.base)
    }

    /// Resolve program keys to group names: a group's own name, the
    /// group the final MATCH rule routes to, or every other select
    /// group. A group's own name wins over $main, and both over *
    /// (scenario.go:184-214).
    pub fn targets(
        &self,
        kind: &str,
        groups: &[String],
        main: &str,
        route_groups: &[String],
    ) -> BTreeMap<String, Assignment> {
        let programs = self.programs(kind);
        let mut out: BTreeMap<String, Assignment> = BTreeMap::new();
        for (key, program) in programs {
            if key != ALL_TARGET && key != MAIN_TARGET {
                out.insert(
                    key.clone(),
                    Assignment {
                        key: key.clone(),
                        program: program.clone(),
                    },
                );
            }
        }
        for route in &self.routes {
            if !out.contains_key(&route.name)
                && route.program.to.is_empty()
                && route_groups.contains(&route.name)
            {
                out.insert(
                    route.name.clone(),
                    Assignment {
                        key: route.name.clone(),
                        program: route.program.clone(),
                    },
                );
            }
        }
        if let Some(program) = programs.get(MAIN_TARGET) {
            if !main.is_empty() && !out.contains_key(main) {
                out.insert(
                    main.to_string(),
                    Assignment {
                        key: MAIN_TARGET.to_string(),
                        program: program.clone(),
                    },
                );
            }
        }
        if let Some(program) = programs.get(ALL_TARGET) {
            for name in groups {
                if !out.contains_key(name) && name != GLOBAL_TARGET {
                    out.insert(
                        name.clone(),
                        Assignment {
                            key: ALL_TARGET.to_string(),
                            program: program.clone(),
                        },
                    );
                }
            }
        }
        out
    }

    /// Every group the scenario names on any network kind
    /// (scenario.go:217-225).
    pub fn all_targets(&self, groups: &[String], main: &str) -> Vec<String> {
        let mut seen: BTreeMap<String, bool> = BTreeMap::new();
        let mut kinds: Vec<String> = vec![String::new()];
        kinds.extend(self.on.keys().cloned());
        for kind in kinds {
            for name in self.targets(&kind, groups, main, &[]).keys() {
                seen.insert(name.clone(), true);
            }
        }
        seen.keys().cloned().collect()
    }

    /// The members scenarios hold groups on; the runtime keeps them
    /// whole instead of opening them up (scenario.go:335-346).
    pub fn fixed_members(&self) -> Vec<String> {
        let mut seen: BTreeMap<String, bool> = BTreeMap::new();
        let mut maps: Vec<&BTreeMap<String, Program>> = vec![&self.base];
        maps.extend(self.on.values());
        for programs in maps {
            for program in programs.values() {
                if !program.to.is_empty() {
                    seen.insert(program.to.clone(), true);
                }
            }
        }
        seen.keys().cloned().collect()
    }
}

/// The memory key for a scenario's confirmed network kind
/// (scenario.go:227).
pub fn scenario_key(id: &str) -> String {
    format!("scenario:{}", id)
}

/// Identify what the routes put into the config; a program change
/// applies live and needs no new config (route.go:200-216). Empty
/// routes → empty key.
pub fn routes_key(routes: &[Route]) -> String {
    if routes.is_empty() {
        return String::new();
    }
    let mut shapes: Vec<Json> = Vec::new();
    for r in routes {
        let mut shape = serde_json::Map::new();
        shape.insert("n".to_string(), Json::String(r.name.clone()));
        shape.insert(
            "m".to_string(),
            Json::Array(
                r.match_
                    .iter()
                    .map(|m| Json::String(m.clone()))
                    .collect(),
            ),
        );
        if !r.program.to.is_empty() {
            shape.insert("t".to_string(), Json::String(r.program.to.clone()));
        }
        shapes.push(Json::Object(shape));
    }
    let data = serde_json::to_string(&shapes).unwrap_or_default();
    let sum = Sha256::digest(data.as_bytes());
    hex_of(&sum[..8])
}

fn hex_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// The scenario that runs for these layers, or "" (route.go:242-247).
/// The user beats the subscription; `scenarioOff` turns it off.
pub fn active_scenario(sub: &SubscriptionLayer, user: &UserLayer) -> String {
    if user.scenario_off {
        return String::new();
    }
    let user_id = user.scenario.as_deref().unwrap_or("");
    let sub_id = sub.scenario.as_deref().unwrap_or("");
    let user_id = canonical_id(user_id);
    if !user_id.is_empty() {
        return user_id;
    }
    canonical_id(sub_id)
}

/// The routes of the scenario that runs for these layers, with the
/// key the engine later compares the running config against
/// (route.go:230-240). A scenario that cannot compile contributes
/// nothing — the machine reports why through `load_scenario`
/// instead of failing the config load.
pub fn scenario_routes(sub: &SubscriptionLayer, user: &UserLayer) -> (Vec<Route>, String) {
    let id = active_scenario(sub, user);
    if id.is_empty() {
        return (Vec::new(), String::new());
    }
    let library = super::rcx_machine::build_library(sub, user);
    match library.compile_scenario(&id) {
        Ok(c) => (c.routes.clone(), c.routes_key.clone()),
        Err(_) => (Vec::new(), String::new()),
    }
}

// ================= Compile =================

impl Library {
    /// Compile the scenario the user picked, else the subscription's
    /// default (Go's `CompileScenario` / `compileScenario`,
    /// scenario.go:229-302).
    pub fn compile_scenario(&self, id: &str) -> Result<CompiledScenario, CompileError> {
        let id = canonical_id(id);
        let Some(entry) = self.scenarios.get(&id) else {
            return Err(CompileError {
                err: PathError::new(&[], format!("scenario {} not found", id)),
                consent: false,
                hosts: Vec::new(),
            });
        };
        let Some(scenario) = &entry.scenario else {
            return Err(CompileError {
                err: PathError::new(&[], entry.error.clone()),
                consent: false,
                hosts: Vec::new(),
            });
        };
        self.scenario_consent(&id)?;
        self.compile_scenario_doc(&id, scenario)
    }

    fn compile_scenario_doc(
        &self,
        id: &str,
        s: &Scenario,
    ) -> Result<CompiledScenario, CompileError> {
        // The network compiles alone, like Go's compileNetwork into a
        // fresh Policy{ID: id}: only kinds/diagnostics matter here.
        let mut net_profile = Profile::default();
        net_profile.network = s.network.clone();
        let net = compile_profile(id, &net_profile).map_err(|e| CompileError {
            err: e,
            consent: false,
            hosts: Vec::new(),
        })?;
        let mut out = CompiledScenario {
            id: id.to_string(),
            title: s.title.clone(),
            tags: s.tags.clone(),
            net,
            mode: s.mode.clone(),
            mode_on: BTreeMap::new(),
            base: s.base.clone(),
            on: BTreeMap::new(),
            routes: s.routes.clone(),
            routes_key: routes_key(&s.routes),
        };
        let mut tags: HashMap<String, bool> = HashMap::new();
        for name in s.tags.keys() {
            tags.insert(name.clone(), true);
        }
        for name in s.tags.keys().collect::<Vec<_>>() {
            let text = &s.tags[name];
            parse_cond_scoped_pub(
                text,
                CondScope {
                    tags: None,
                    checks: HashMap::new(),
                    diags: None,
                },
            )
            .map_err(|e| CompileError {
                err: PathError::new(
                    &["tags", name],
                    format!("tag {}: {}", name, e),
                ),
                consent: false,
                hosts: Vec::new(),
            })?;
        }
        self.check_programs(&s.base, &tags, &["groups".to_string()])?;
        for (i, route) in s.routes.iter().enumerate() {
            self.check_program(
                &route.name,
                &route.program,
                &tags,
                &["routes".to_string(), i.to_string()],
            )?;
        }
        let mut declared: HashMap<String, bool> = HashMap::new();
        for rule in &out.net.kinds {
            declared.insert(rule.kind.clone(), true);
        }
        for kind in s.on.keys() {
            if !declared.contains_key(kind) {
                return Err(CompileError {
                    err: PathError::new(
                        &["on", kind],
                        format!(
                            "on {}: the scenario declares no network kind {}",
                            kind, kind
                        ),
                    ),
                    consent: false,
                    hosts: Vec::new(),
                });
            }
            let layer = &s.on[kind];
            self.check_programs(
                &layer.groups,
                &tags,
                &["on".to_string(), kind.clone(), "groups".to_string()],
            )?;
            out.mode_on.insert(kind.clone(), layer.mode.clone());
            let mut merged = out.base.clone();
            for (name, program) in &layer.groups {
                merged.insert(name.clone(), program.clone());
            }
            out.on.insert(kind.clone(), merged);
        }
        Ok(out)
    }

    /// Parse each pool in the scope of the scenario's tags and of the
    /// profile the program names; a group keeping its own profile is
    /// checked once it runs (scenario.go:305-333).
    fn check_programs(
        &self,
        programs: &BTreeMap<String, Program>,
        tags: &HashMap<String, bool>,
        path: &[String],
    ) -> Result<(), CompileError> {
        for (target, program) in programs {
            let mut at = path.to_vec();
            at.push(target.clone());
            self.check_program(target, program, tags, &at)?;
        }
        Ok(())
    }

    fn check_program(
        &self,
        target: &str,
        program: &Program,
        tags: &HashMap<String, bool>,
        path: &[String],
    ) -> Result<(), CompileError> {
        let mut scope = CondScope {
            tags: Some(tags.clone()),
            checks: HashMap::new(),
            diags: None,
        };
        if !program.profile.is_empty() {
            let profile = self.resolve(&program.profile).map_err(|e| {
                let mut at = path.to_vec();
                at.push("profile".to_string());
                CompileError {
                    err: PathError {
                        path: at,
                        message: format!("group {}: {}", target, e),
                    },
                    consent: false,
                    hosts: Vec::new(),
                }
            })?;
            let tags = scope.tags.as_mut().unwrap();
            for name in profile.tags.keys() {
                tags.insert(name.clone(), true);
            }
            for check in profile.checks.keys() {
                scope.checks.insert(check.clone(), true);
            }
        }
        if program.profile.is_empty() && (program.has_pool() || !program.prefer.is_empty()) {
            // The group's own profile is not known here; its tags
            // resolve when it runs.
            return Ok(());
        }
        let err = |at: Vec<String>, message: String| CompileError {
            err: PathError {
                path: at,
                message,
            },
            consent: false,
            hosts: Vec::new(),
        };
        let mut at = path.to_vec();
        at.extend(["pool".to_string(), "include".to_string()]);
        parse_cond_scoped_pub(&program.pool.include, scope.clone()).map_err(|e| {
            err(
                at.clone(),
                format!("group {} pool include: {}", target, e),
            )
        })?;
        let mut at = path.to_vec();
        at.extend(["pool".to_string(), "exclude".to_string()]);
        parse_cond_scoped_pub(&program.pool.exclude, scope.clone()).map_err(|e| {
            err(
                at.clone(),
                format!("group {} pool exclude: {}", target, e),
            )
        })?;
        for (i, tier) in program.prefer.iter().enumerate() {
            let mut at = path.to_vec();
            at.extend([
                "prefer".to_string(),
                i.to_string(),
                "when".to_string(),
            ]);
            parse_cond_scoped_pub(&tier.when, scope.clone()).map_err(|e| {
                err(
                    at.clone(),
                    format!("group {} prefer {}: {}", target, i + 1, e),
                )
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mobile::rcx_machine::{build_library, SubscriptionLayer, UserLayer};

    fn lib_with_user_scenario(text: &str) -> crate::mobile::rcx_policy::Library {
        let user = UserLayer {
            scenarios: BTreeMap::from([("x".to_string(), text.to_string())]),
            ..Default::default()
        };
        build_library(&SubscriptionLayer::default(), &user)
    }


    #[test]
    fn route_match_parsing() {
        // DOMAIN-REGEX keeps the whole remainder, commas included.
        let m = parse_route_match("DOMAIN-REGEX,^a,b$").unwrap();
        assert_eq!(m.type_, "DOMAIN-REGEX");
        assert_eq!(m.payload, "^a,b$");
        assert!(!m.no_resolve);

        // GEOIP takes no-resolve; DOMAIN does not.
        let m = parse_route_match("GEOIP,CN,no-resolve").unwrap();
        assert!(m.no_resolve);
        let err = parse_route_match("DOMAIN,example.com,no-resolve").unwrap_err();
        assert!(err.contains("takes no option"));

        // Unknown type names the trimmed pre-comma text.
        let err = parse_route_match("WIDGET,example.com").unwrap_err();
        assert!(err.contains("not a match type"));

        // DST-PORT: ranges and lists, no protocols.
        assert!(parse_route_match("DST-PORT,8000-8100").is_ok());
        assert!(parse_route_match("DST-PORT,443/8080").is_ok());
        assert!(parse_route_match("DST-PORT,8000-8100-9000").is_err());
        assert!(parse_route_match("DST-PORT,443/udp").is_err());

        // IP-ASN wants a bare number; IP-CIDR a real range.
        assert!(parse_route_match("IP-ASN,AS123").is_err());
        assert!(parse_route_match("IP-ASN,12345").is_ok());
        assert!(parse_route_match("IP-CIDR,10.0.0.0/33").is_err());
        assert!(parse_route_match("IP-CIDR,10.0.0.0/8").is_ok());
        assert!(parse_route_match("DOMAIN,").is_err());
    }

    #[test]
    fn normalize_matches_joins_split_form() {
        // Split form: a bare type, then the payload, then optionally a
        // bare no-resolve — but only the type the split entry names
        // can take it.
        let out = normalize_matches(&[
            "GEOSITE".to_string(),
            "youtube".to_string(),
            "GEOIP".to_string(),
            "1.0.0.0/8".to_string(),
            "no-resolve".to_string(),
        ])
        .unwrap();
        assert_eq!(out, vec!["GEOSITE,youtube", "GEOIP,1.0.0.0/8,no-resolve"]);
        // A bare type with nothing after it has no payload.
        assert!(normalize_matches(&["GEOSITE".to_string()]).is_err());
        // A no-resolve the type cannot take is an error, not a join.
        assert!(normalize_matches(&["DOMAIN,example.com".to_string(), "no-resolve".to_string()]).is_err());
        // Go does not join a bare no-resolve after a complete entry
        // either — it starts a new entry and fails as an unknown type.
        assert!(normalize_matches(&["GEOIP,1.0.0.0/8".to_string(), "no-resolve".to_string()]).is_err());
    }

    #[test]
    fn routes_key_ignores_program_but_not_matches() {
        let base = Route {
            name: "yt".to_string(),
            description: String::new(),
            match_: vec!["DOMAIN-SUFFIX,youtube.com".to_string()],
            program: Program {
                profile: "builtin/simple".to_string(),
                ..Default::default()
            },
        };
        assert_eq!(routes_key(&[]), "");
        let key = routes_key(&[base.clone()]);
        assert!(!key.is_empty());
        // A program-only change needs no new config.
        let mut changed = base.clone();
        changed.program.profile = "builtin/fastest".to_string();
        assert_eq!(routes_key(&[changed]), key);
        // A match change does.
        let mut changed = base.clone();
        changed.match_ = vec!["DOMAIN-SUFFIX,googlevideo.com".to_string()];
        assert_ne!(routes_key(&[changed]), key);
    }

    #[test]
    fn builtin_scenarios_compile() {
        let lib = build_library(&SubscriptionLayer::default(), &UserLayer::default());
        let every = lib.compile_scenario("builtin/every-group").unwrap();
        assert!(every.routes.is_empty());
        assert_eq!(every.routes_key, "");
        let targets = every.targets(
            "",
            &["g".to_string(), "h".to_string()],
            "",
            &[],
        );
        assert_eq!(targets.len(), 2);
        assert_eq!(targets["g"].key, "*");
        assert_eq!(targets["h"].key, "*");

        let ru = lib.compile_scenario("builtin/whitelist-ru").unwrap();
        assert_eq!(ru.mode_for("whitelist"), "global");
        assert_eq!(ru.mode_for(""), "");
        // Its whitelist layer holds a mode (global), the base holds none.
        assert!(ru.holds_mode());
        assert!(ru.kinds().contains(&"whitelist".to_string()));
    }

    #[test]
    fn compile_scenario_targets_and_to_program() {
        let text = "rcx: 1\ngroups:\n  '*':\n    profile: builtin/simple\n  $main:\n    profile: builtin/fastest\n  g:\n    profile: builtin/stable\n  h:\n    to: DIRECT\n";
        let lib = lib_with_user_scenario(text);
        let c = lib.compile_scenario("user/x").unwrap();
        // Explicit name wins over $main; $main wins over *; To is a program.
        let targets = c.targets("", &["g".to_string(), "h".to_string(), "i".to_string()], "h", &[]);
        assert_eq!(targets["g"].program.profile, "builtin/stable");
        assert_eq!(targets["h"].program.to, "DIRECT");
        assert_eq!(targets["i"].program.profile, "builtin/simple");
        assert_eq!(c.fixed_members(), vec!["DIRECT".to_string()]);

        // The same scenario with main = i: $main lands on i, * covers the rest.
        let targets = c.targets("", &["g".to_string(), "i".to_string()], "i", &[]);
        assert_eq!(targets["i"].program.profile, "builtin/fastest");
    }

    #[test]
    fn compile_scenario_unknown_profile_errors() {
        let text = "rcx: 1\ngroups:\n  g:\n    profile: user/nope\n";
        let lib = lib_with_user_scenario(text);
        let err = lib.compile_scenario("user/x").unwrap_err();
        assert!(err.err.message.contains("group g"));
    }

    #[test]
    fn active_scenario_prefers_user_then_subscription() {
        let sub = SubscriptionLayer {
            scenario: Some("builtin/every-group".to_string()),
            ..Default::default()
        };
        let user = UserLayer {
            scenario: Some("user/x".to_string()),
            ..Default::default()
        };
        assert_eq!(active_scenario(&sub, &user), "user/x");
        assert_eq!(
            active_scenario(&sub, &UserLayer::default()),
            "builtin/every-group"
        );
        let off = UserLayer {
            scenario_off: true,
            scenario: Some("user/x".to_string()),
            ..Default::default()
        };
        assert_eq!(active_scenario(&sub, &off), "");
    }
}
