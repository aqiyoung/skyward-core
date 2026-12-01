//! Auto-route (RCX) core methods. The App sends a "user layer" (saved
//! scenarios + profiles + per-group bindings); this module reports a live
//! status and applies manual actions to the engine's selections. It mirrors
//! the shape of the Go kernel's rcx protocol so the App's routing pages work.

use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Mutex, OnceLock,
};

static STATE: OnceLock<Mutex<RcxState>> = OnceLock::new();
fn state() -> &'static Mutex<RcxState> {
    STATE.get_or_init(|| Mutex::new(RcxState::default()))
}

/// Ordered members of a group as (name, is_direct), for strategy preview.
fn yaml_to_json(value: &serde_yaml::Value) -> Value {
    serde_json::to_value(value).unwrap_or_else(|_| json!({}))
}

/// Profile document the editor renders. The Go core returns this from
/// `ParseProfile` via `lint`; the App needs the keys below or it renders a
/// completely blank page (`routing_studio.dart:368` gates on `profile`).
fn profile_document(text: &str) -> Value {
    let doc = serde_yaml::from_str::<serde_yaml::Value>(text).unwrap_or(serde_yaml::Value::Null);
    let mut profile = yaml_to_json(&doc);
    if !profile.is_object() {
        profile = json!({});
    }
    if let Some(map) = profile.as_object_mut() {
        for (key, value) in [
            ("title", json!("")),
            ("description", json!("")),
            ("pool", json!({})),
            ("prefer", json!([])),
            ("switch", json!({ "feel": "balanced" })),
            ("energy", json!("balanced")),
            ("stranded", json!("hold")),
            ("level", json!("simple")),
            ("tags", json!({})),
        ] {
            map.entry(key.to_string()).or_insert(value);
        }
    }
    profile
}

/// The parsed scenario object the editor works with, with the same
/// defaults treatment as `profile_document`.
fn scenario_document(text: &str) -> Value {
    let doc = serde_yaml::from_str::<serde_yaml::Value>(text).unwrap_or(serde_yaml::Value::Null);
    let mut scenario = yaml_to_json(&doc);
    if !scenario.is_object() {
        scenario = json!({});
    }
    if let Some(map) = scenario.as_object_mut() {
        for (key, value) in [
            ("title", json!("")),
            ("description", json!("")),
            ("mode", json!("rule")),
            ("groups", json!({})),
            ("routes", json!([])),
            ("tags", json!({})),
        ] {
            map.entry(key.to_string()).or_insert(value);
        }
    }
    scenario
}

fn group_members(engine: &crate::tunnel::Engine, group: &str) -> Vec<(String, bool)> {
    let Some(state) = engine.outbounds.groups.get(group) else {
        return Vec::new();
    };
    state
        .members
        .iter()
        .map(|name| {
            let is_direct = engine
                .outbounds
                .outbounds
                .get(name)
                .map(|o| o.kind() == "direct")
                .unwrap_or(false);
            (name.clone(), is_direct)
        })
        .collect()
}


/// Set whenever the status payload may have changed (layer, manual action,
/// selection). The rcxStatus push loop publishes at most every 500 ms and
/// only when this is set, mirroring Go's `statusDirty` + `publishInterval`
/// (core/rcx/engine.go:184) — an unconditional 500 ms heartbeat would
/// rebuild the status and wake the App forever, even on an idle page.
static DIRTY: AtomicBool = AtomicBool::new(false);

/// Generation of the profile/scenario library. The App refetches the
/// library whenever this changes, so it must move only when the library
/// content moves — not on every layer receipt (Go's `libraryGen`).
static LIBRARY_GEN: AtomicU64 = AtomicU64::new(0);

pub(crate) fn mark_dirty() {
    DIRTY.store(true, Ordering::Relaxed);
}

pub(crate) fn take_dirty() -> bool {
    DIRTY.swap(false, Ordering::Relaxed)
}

/// The user-owned half of the layer (profiles + scenarios). Only this part
/// feeds the library; the per-group bindings live elsewhere in the layer.
fn library_part(layer: &Value) -> Value {
    json!({
        "profiles": layer.get("profiles").cloned().unwrap_or(Value::Null),
        "scenarios": layer.get("scenarios").cloned().unwrap_or(Value::Null),
    })
}

/// The decision engine (D2 step d). `rcx.rs` stays the JNI/dispatch-facing
/// API; all group state — controls, cooldowns, decisions, kind memory,
/// evidence, power/env — lives in the machine, and this module only
/// translates between it and the App's JSON. The machine is global because
/// the JNI calls arrive without an engine handle; the live engine is
/// fetched per call and bridged in as the machine's `Runtime`.
static MACHINE: OnceLock<Mutex<super::rcx_machine::Machine>> = OnceLock::new();

fn machine() -> &'static Mutex<super::rcx_machine::Machine> {
    MACHINE.get_or_init(|| Mutex::new(super::rcx_machine::Machine::new()))
}

struct RcxState {
    /// Latest user layer received from the App (raw JSON, preserved so the
    /// App can read back profiles/scenarios it owns).
    layer: Value,
    /// Whether the machine snapshot was loaded once (at first engine
    /// sync); a failed load is silent, exactly as Go's `load()`.
    snapshot_loaded: bool,
    /// What the running config was built with (scenario routes): set
    /// by the config-load hook, read by the machine at sync time.
    applied_routes: super::rcx_scenario::AppliedRoutes,
    /// Fingerprint of the last topology+layer the machine rebuilt from;
    /// a change rebuilds (config reload, selection moved outside the
    /// machine, layer edit).
    topo_fingerprint: String,
    /// The engine the strategies were last resolved against (by Arc
    /// pointer); a new engine re-resolves them.
    strategy_engine: usize,
    /// Last strategy refresh, ms (Go's 1 s refreshGroupStrategies
    /// ticker, gated on the watch tick).
    last_strategy_refresh: i64,
}

impl Default for RcxState {
    fn default() -> Self {
        RcxState {
            layer: Value::Null,
            snapshot_loaded: false,
            topo_fingerprint: String::new(),
            applied_routes: super::rcx_scenario::AppliedRoutes::default(),
            strategy_engine: 0,
            last_strategy_refresh: 0,
        }
    }
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Path of the machine snapshot (salt + identities + evidence +
/// controls), next to the journal and energy files.
fn snapshot_path() -> Option<std::path::PathBuf> {
    super::home_dir().map(|h| h.join("rcx-snapshot.json"))
}

/// Save the machine snapshot now (best-effort); updates lastSave and the
/// failure flag Go reports as a `store.failed` problem. On failure the
/// next try comes soon (lastSave = now - saveInterval + 15 s), not on
/// every tick.
fn save_machine_snapshot(m: &mut super::rcx_machine::Machine, now: i64) {
    let Some(path) = snapshot_path() else {
        return;
    };
    let ok = m.save_snapshot(&path);
    let failed_before = m.save_failed;
    if ok {
        m.last_save = now;
        m.dirty = false;
        m.save_failed = false;
    } else {
        m.last_save = now - super::rcx_machine::SAVE_INTERVAL_MS + 15_000;
        m.save_failed = true;
    }
    if m.save_failed != failed_before {
        m.status_dirty = true;
    }
}

/// The live engine as the machine's `Runtime` (plan §4.1). `Select` walks
/// the selector chain group → via… → node calling `set_selection` per hop.
/// `CloseConnections` closes the connections on the old node after a
/// failover. `ApplyMode` is recorded for the async caller — the tunnel
/// mode lock cannot be taken from sync code running on the tokio runtime.
/// `SuppressHealthChecks` is a no-op: this kernel has no provider
/// health-check loop for the machine to suppress yet.
struct EngineRuntime {
    engine: std::sync::Arc<crate::tunnel::Engine>,
    mode_wish: Option<String>,
}

impl super::rcx_machine::Runtime for EngineRuntime {
    fn select(&mut self, group: &str, via: &[String], node: &str) -> Result<(), String> {
        // A group owned by a live strategy runtime refuses machine
        // selections outright (Go's rcxRuntime.Select:
        // "group is using a connection strategy").
        let mut current = group;
        for hop in via {
            if super::rcx_strategy_rt::has_live_strategy(&self.engine.outbounds, current) {
                return Err(format!("{} is using a connection strategy", current));
            }
            if !self.engine.outbounds.set_selection(current, hop) {
                return Err(format!("{} is not in {}", hop, current));
            }
            current = hop;
        }
        if super::rcx_strategy_rt::has_live_strategy(&self.engine.outbounds, current) {
            return Err(format!("{} is using a connection strategy", current));
        }
        if !self.engine.outbounds.set_selection(current, node) {
            return Err(format!("{} is not in {}", node, current));
        }
        Ok(())
    }

    fn close_connections(&mut self, group: &str, node: &str) {
        self.engine.connections.close_for(group, node);
    }

    fn suppress_health_checks(&mut self, _providers: &[String]) {}

    fn apply_mode(&mut self, mode: &str) {
        self.mode_wish = Some(mode.to_string());
    }
}

/// Apply a scenario mode wish to the engine: a wish sets the
/// effective tunnel mode; clearing it restores the profile's mode
/// (Go's `rcxRuntime.ApplyMode`: an empty wish means the user's
/// mode, not an empty mode).
async fn apply_mode_wish(
    engine: &std::sync::Arc<crate::tunnel::Engine>,
    wish: Option<String>,
) {
    if let Some(wish) = wish {
        let mode = if wish.is_empty() {
            engine.config.mode.clone()
        } else {
            wish
        };
        *engine.mode.write().await = mode;
    }
}

/// Record what the running config was built with (set by the
/// config-load hook; the machine reads it at sync time).
pub(crate) fn set_applied_routes(applied: super::rcx_scenario::AppliedRoutes) {
    state().lock().unwrap().applied_routes = applied;
}

/// The routes of the scenario that runs for the current layer, with
/// the key the engine later compares the running config against
/// (Go's `ScenarioRoutes`, route.go:230-240). A scenario that cannot
/// compile contributes nothing here; the machine reports why.
pub(crate) fn scenario_routes_for_config() -> (Vec<super::rcx_scenario::Route>, String) {
    let layer = state().lock().unwrap().layer.clone();
    let user = parse_user_layer(&layer);
    let sub = super::rcx_machine::SubscriptionLayer::default();
    super::rcx_scenario::scenario_routes(&sub, &user)
}

/// The user layer the machine compiles from: per-group bindings plus the
/// user's own profiles and scenarios (the layer's `profiles` /
/// `scenarios` maps, name → YAML text). Provider profiles do not exist in
/// this kernel yet — a binding that names one falls back to the default
/// profile with a `profile.missing` problem until the subscription layer
/// is wired.
fn parse_user_layer(layer: &Value) -> super::rcx_machine::UserLayer {
    use super::rcx_machine::UserLayer;
    use super::rcx_policy::Binding;
    let mut user = UserLayer::default();
    if let Some(groups) = layer.get("groups").and_then(|v| v.as_object()) {
        for (name, b) in groups {
            user.groups.insert(name.clone(), Binding::from_json(b));
        }
    }
    let text_map = |key: &str| -> std::collections::BTreeMap<String, String> {
        layer
            .get(key)
            .and_then(|v| v.as_object())
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|t| (k.clone(), t.to_string())))
                    .collect()
            })
            .unwrap_or_default()
    };
    user.profiles = text_map("profiles");
    user.scenarios = text_map("scenarios");
    user.strategies = text_map("strategies");
    // Mirror Go's UserLayer: keep the saved scenario id (so turning the
    // switch back on restores it) and carry scenarioOff as its own flag.
    // active_scenario()/scenario_routes() then disable the scenario exactly
    // like Go's activeScenario(), which returns "" when ScenarioOff is set.
    // Setting scenario = None here would lose the saved id on re-enable.
    user.scenario_off = layer
        .get("scenarioOff")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    user.scenario = layer
        .get("scenario")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    user.manual_mode = layer
        .get("manualMode")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let (provider_hosts, trusted) = layer_trust();
    user.provider_hosts = provider_hosts;
    user.trusted = trusted;
    user
}

/// Topology from the live engine: every outbound group, its current
/// selection and its members as machine nodes. Member identity is by name
/// here — the engine keeps no per-proxy server/endpoint data on the group,
/// so identity falls back to the unique-name key, stable while names are
/// unique. Route groups are empty until step (e).
fn build_topology(
    engine: &crate::tunnel::Engine,
    layer: &Value,
) -> super::rcx_machine::Topology {
    use super::rcx_decide::Node;
    use super::rcx_machine::{TopoGroup, Topology};
    // Member identity needs the adapter type (so rank()/plan() can
    // refuse DIRECT/REJECT as unroutable, as Go does) and the server
    // (so discovery probes one node per distinct server, and identity
    // resolution can tell same-name nodes apart). The (d) wiring built
    // name-only nodes; both were empty for every member.
    let mut groups = std::collections::BTreeMap::new();
    for g in engine.outbounds.groups.values() {
        groups.insert(
            g.name.clone(),
            TopoGroup {
                now: g.selected().unwrap_or_default(),
                members: g
                    .members
                    .iter()
                    .map(|name| {
                        let type_ = engine
                            .outbounds
                            .outbounds
                            .get(name)
                            .map(|o| o.kind().to_string())
                            .or_else(|| {
                                engine
                                    .outbounds
                                    .groups
                                    .get(name)
                                    .map(|gr| gr.kind.clone())
                            })
                            .unwrap_or_default();
                        let server = engine
                            .config
                            .proxies
                            .iter()
                            .find(|d| &d.name == name)
                            .and_then(|d| d.server.clone())
                            .unwrap_or_default();
                        Node {
                            name: name.clone(),
                            type_,
                            server,
                            ..Default::default()
                        }
                    })
                    .collect(),
            },
        );
    }
    let strategies = layer
        .get("strategies")
        .and_then(|v| v.as_object())
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    // The select group the final MATCH rule routes to (Go's
    // `rcxMainGroup`): the last rule, when it is a MATCH/FINAL rule
    // whose target is a select group.
    let main = engine
        .config
        .rules
        .last()
        .and_then(|rule| {
            let rule = rule.trim();
            rule.strip_prefix("MATCH,")
                .or_else(|| rule.strip_prefix("FINAL,"))
                .map(|t| t.split(',').next().unwrap_or("").trim().to_string())
        })
        .filter(|t| {
            engine
                .outbounds
                .groups
                .get(t)
                .map(|g| g.kind == "select")
                .unwrap_or(false)
        })
        .unwrap_or_default();
    Topology {
        groups,
        strategies,
        subscription: super::rcx_machine::SubscriptionLayer::default(),
        main,
        routes: state().lock().unwrap().applied_routes.clone(),
    }
}

/// What `sync_machine` compares: group membership + selection + the
/// layer's bindings/strategies + the tunnel mode. A change means the
/// machine's picture is stale and it must rebuild.
fn topology_fingerprint(engine: &crate::tunnel::Engine, layer: &Value) -> String {
    let mut parts = Vec::new();
    let mut names: Vec<&String> = engine.outbounds.groups.keys().collect();
    names.sort();
    for name in names {
        let g = &engine.outbounds.groups[name];
        parts.push(format!(
            "{}:{}:[{}]",
            name,
            g.selected().unwrap_or_default(),
            g.members.join(",")
        ));
    }
    parts.push(format!(
        "layer:{}",
        layer.get("groups").map(|v| v.to_string()).unwrap_or_default()
    ));
    parts.push(format!(
        "scenarios:{}",
        layer
            .get("scenarios")
            .map(|v| v.to_string())
            .unwrap_or_default()
    ));
    parts.push(format!(
        "scenario:{}",
        layer
            .get("scenario")
            .map(|v| v.to_string())
            .unwrap_or_default()
    ));
    // Toggling "Use scenario" off only flips scenarioOff (the saved id stays
    // for re-enabling). Without it in the fingerprint the machine never
    // rebuilds and status keeps reporting the old scenario, so the switch
    // cannot be turned off. manualMode likewise changes the active scenario.
    parts.push(format!(
        "scenarioOff:{}",
        layer
            .get("scenarioOff")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    ));
    parts.push(format!(
        "manualMode:{}",
        layer
            .get("manualMode")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    ));
    parts.push(format!(
        "strategies:{}",
        layer
            .get("strategies")
            .map(|v| v.to_string())
            .unwrap_or_default()
    ));
    // The profile's mode, not the engine's effective mode: a scenario
    // wish may have overridden the latter, and fingerprinting it would
    // rebuild on every wish change.
    parts.push(format!("mode:{}", engine.config.mode));
    parts.join("|")
}

/// Bring the machine up to date with the live engine and layer: load the
/// snapshot once, rebuild when the topology/layer moved, follow the
/// engine's running state and tunnel mode. Returns whether a rebuild ran.
/// Called from status(), tick() and action() — every path that reads the
/// machine — so a config reload or a selection moved outside the machine
/// is picked up within one tick without a dedicated watcher.
async fn sync_machine(engine: std::sync::Arc<crate::tunnel::Engine>, now: i64) -> bool {
    let layer = state().lock().unwrap().layer.clone();
    // The user's mode is the profile's mode, not the engine's
    // effective mode: a scenario wish may have overridden the latter,
    // and reading it back would make the wish permanent (step e).
    let user_mode = engine.config.mode.clone();
    let fingerprint = topology_fingerprint(&engine, &layer);
    let need_load = {
        let mut s = state().lock().unwrap();
        let need = !s.snapshot_loaded;
        s.snapshot_loaded = true;
        need
    };
    let mut m = machine().lock().unwrap();
    // Load the snapshot once, before the first rebuild: identities feed
    // the rebuild's key resolution and controls must be in place first.
    if need_load {
        if let Some(path) = snapshot_path() {
            m.load_snapshot(&path);
        }
    }
    m.running = true;
    m.user_mode = user_mode;
    let mut rebuilt = false;
    let stale = fingerprint != state().lock().unwrap().topo_fingerprint;
    if stale {
        let topology = build_topology(&engine, &layer);
        let user = parse_user_layer(&layer);
        m.set_topology(topology);
        m.set_user_layer(user);
        m.rebuild(now);
        rebuilt = true;
    }
    drop(m);
    if stale {
        state().lock().unwrap().topo_fingerprint = fingerprint;
    }
    // Strategies resolve on a stale topology or a new engine (Go's
    // resolveGroupStrategies at config apply / engine swap), and
    // whenever the layer names strategies but the registry is empty
    // (a fresh engine after an identical-content reload). The provider
    // map is empty until the subscription layer is plumbed.
    let engine_changed = {
        let mut s = state().lock().unwrap();
        let changed = (std::sync::Arc::as_ptr(&engine) as usize) != s.strategy_engine;
        s.strategy_engine = std::sync::Arc::as_ptr(&engine) as usize;
        changed
    };
    let registry_empty = engine
        .outbounds
        .strategies
        .read()
        .map(|r| r.is_empty())
        .unwrap_or(true);
    let layer_has_strategies = layer
        .get("strategies")
        .and_then(|v| v.as_object())
        .map(|m| !m.is_empty())
        .unwrap_or(false);
    if stale || engine_changed || (registry_empty && layer_has_strategies) {
        let user_strategies = parse_user_layer(&layer).strategies;
        super::rcx_strategy_rt::update_live_strategies(
            &engine,
            &std::collections::BTreeMap::new(),
            &user_strategies,
        );
    }
    rebuilt
}

/// One watch tick (called from the 500 ms push loop): sync the machine,
/// run the settle step with the live engine as Runtime, apply a scenario
/// mode wish, and run the 5-minute save gate. Returns true when a status
/// publish is due.
pub async fn tick() -> bool {
    let now = now_millis() as i64;
    let Some(engine) = crate::runtime_state::engine().await else {
        // No engine: the machine is stopped; a running→stopped transition
        // persists once (Go's SetRunning(false)).
        let mut m = machine().lock().unwrap();
        if m.running {
            m.running = false;
            save_machine_snapshot(&mut m, now);
        }
        return take_dirty();
    };
    sync_machine(engine.clone(), now).await;
    let mut rt = EngineRuntime {
        engine: engine.clone(),
        mode_wish: None,
    };
    let jobs = {
        let mut m = machine().lock().unwrap();
        let mut budget = EnergyBudget;
        let jobs = m.step(now, &mut rt, &mut budget);
        if m.dirty && now - m.last_save >= super::rcx_machine::SAVE_INTERVAL_MS {
            save_machine_snapshot(&mut m, now);
        }
        jobs
    };
    apply_mode_wish(&engine, rt.mode_wish).await;
    // The strategy 1 s refresh (Go's refreshGroupStrategies ticker):
    // rebuild the pools, drive single-pick selections, and publish
    // when the pick or the emptiness changed.
    {
        let mut s = state().lock().unwrap();
        if now - s.last_strategy_refresh >= super::rcx_strategy_rt::REFRESH_INTERVAL_MS {
            s.last_strategy_refresh = now;
            if super::rcx_strategy_rt::refresh_all(&engine.outbounds, now) {
                mark_dirty();
            }
        }
    }
    if machine().lock().unwrap().status_dirty {
        mark_dirty();
    }
    spawn_probes(engine, jobs);
    take_dirty()
}

/// The machine's Budget over the D6 energy store.
struct EnergyBudget;

impl super::rcx_machine::Budget for EnergyBudget {
    fn spend(&mut self, bucket: &str, level: &str, _now: i64) -> bool {
        energy_take(bucket, level)
    }

    fn charge(&mut self, bucket: &str, requests: u64) {
        energy_charge(bucket, requests);
    }
}

/// Run probe jobs: each runs the prober, then locks the machine, records
/// the result, steps again, and spawns whatever the new step planned
/// (Go's `go e.probe(job)` + stepLocked after every result).
pub(crate) fn spawn_probes(
    engine: std::sync::Arc<crate::tunnel::Engine>,
    jobs: Vec<super::rcx_machine::ProbeJob>,
) {
    for job in jobs {
        let engine = engine.clone();
        tokio::spawn(async move {
            let res = super::rcx_probe::run_job(&engine, &job).await;
            let now = now_millis() as i64;
            let mut rt = EngineRuntime {
                engine: engine.clone(),
                mode_wish: None,
            };
            let next_jobs = {
                let mut m = machine().lock().unwrap();
                let mut budget = EnergyBudget;
                m.on_probe_result(&job, &res, now, &mut budget);
                let jobs = m.step(now, &mut rt, &mut budget);
                if m.dirty && now - m.last_save >= super::rcx_machine::SAVE_INTERVAL_MS {
                    save_machine_snapshot(&mut m, now);
                }
                jobs
            };
            apply_mode_wish(&engine, rt.mode_wish).await;
            if machine().lock().unwrap().status_dirty {
                mark_dirty();
            }
            spawn_probes(engine, next_jobs);
        });
    }
}

/// The default decision for a group with no stored one: hold on the
/// current node with no reason yet — the same zero-ish decision Go
/// reports before the first settle (engine.go:615-618).
fn default_decision(now: &str) -> Value {
    json!({
        "action": "hold",
        "target": now,
        "reason": { "code": "" },
    })
}

/// Build the rcxStatus object the App parses into RcxStatus. Auto-route is
/// reported as running whenever a profile is loaded, with one entry per
/// select/url-test group so the routing pages have real data to show.
/// Build the rcxStatus object the App parses into RcxStatus (Go
/// `status.go:145-259`). Machine groups report the machine's control,
/// decision (ranking nilled — ranking leaves only via explain), cooldowns
/// (expanded through the identity key names), switches/hour and the
/// policy's level/maxPerHour/improve/fixed/directSplit/network; engine
/// groups without a binding keep the old placeholder shape. `mode` is the
/// collapsed machine mode (Active/Idle → "normal"); `tunnelMode` is the
/// tunnel mode (`rule`/`global`/`direct`).
pub async fn status() -> Value {
    let now = now_millis() as i64;
    let engine = crate::runtime_state::engine().await;
    let layer = state().lock().unwrap().layer.clone();
    let running = engine.is_some();
    if let Some(engine) = &engine {
        sync_machine(engine.clone(), now).await;
    } else {
        let mut m = machine().lock().unwrap();
        if m.running {
            m.running = false;
            save_machine_snapshot(&mut m, now);
        }
    }
    // Machine view, cloned out from under the lock; the JSON build below
    // holds no locks.
    let mview = {
        let m = machine().lock().unwrap();
        let (scenario_title, scenario_source) = m
            .library
            .scenario_info(&m.scn.id)
            .unwrap_or_else(|| (m.scn.id.clone(), "user".to_string()));
        MachineView {
            mode: m.mode(now),
            tunnel_mode: m.tunnel_mode(),
            network: m.env_label.clone(),
            split: m.split.clone(),
            level: m.level_name().to_string(),
            save_failed: m.save_failed,
            groups: m.groups.clone(),
            key_names: m.key_names.clone(),
            scn: m.scn.clone(),
            routes: m.topology.routes.clone(),
            reload: m.reload_wanted(),
            manual_mode: m.user.manual_mode,
            scenario_off: m.user.scenario_off,
            route_status: m.route_status(),
            scenario_title,
            scenario_source,
        }
    };
    let mut groups = Vec::new();
    let mut strategies = serde_json::Map::new();
    if let Some(engine) = &engine {
        // Group snapshots. `members` is an int in the App's RcxGroupStatus
        // model -- sending the member array here made RcxStatus.fromJson
        // throw and dropped the whole status, which is why the auto-route
        // page appeared empty.
        for g in engine.outbounds.groups.values() {
            let name = &g.name;
            let now_name = g.selected().unwrap_or_default();
            let binding = layer
                .get("groups")
                .and_then(|v| v.get(name))
                .cloned()
                .unwrap_or_else(|| json!({}));
            match mview.groups.get(name) {
                Some(mg) => {
                    let (ctl, via, idle, split_state, paused) = {
                        let m = machine().lock().unwrap();
                        (
                            m.controls.get(name).cloned().unwrap_or_default(),
                            m.via(name, &mg.now),
                            m.idle(mg),
                            m.split_state_for(name, now),
                            m.paused(mg),
                        )
                    };
                    let now_name = mg.now.clone();
                    let active = mg
                        .policy
                        .as_ref()
                        .map(|p| p.for_kind(&mg.kind_state.kind).clone());
                    // The stored decision, ranking nilled: Go nils it in
                    // status (status.go:223) — ranking belongs to Explain
                    // only. Candidates/health are counted from the ranking
                    // before it is dropped.
                    let ranking = mg.decision.ranking.clone();
                    let candidates =
                        ranking.iter().filter(|r| r.excluded.is_none()).count();
                    let mut health = serde_json::Map::new();
                    for row in &ranking {
                        let key = serde_json::to_value(&row.health)
                            .ok()
                            .and_then(|v| v.as_str().map(|s| s.to_string()))
                            .unwrap_or_else(|| "unknown".to_string());
                        let n = health.get(&key).and_then(|v| v.as_u64()).unwrap_or(0);
                        health.insert(key, json!(n + 1));
                    }
                    let mut decision = mg.decision.clone();
                    decision.ranking = Vec::new();
                    let decision = serde_json::to_value(&decision)
                        .unwrap_or_else(|_| default_decision(&now_name));
                    let excluded_here: Vec<Value> = {
                        let mut pairs: Vec<(&String, &i64)> = ctl
                            .excluded
                            .iter()
                            .filter(|(_, until)| **until > now)
                            .collect();
                        pairs.sort_by(|a, b| a.0.cmp(b.0));
                        pairs
                            .iter()
                            .flat_map(|(key, until)| {
                                mview
                                    .key_names
                                    .get(*key)
                                    .cloned()
                                    .unwrap_or_default()
                                    .into_iter()
                                    .filter(|n| mg.by_name.contains_key(n))
                                    .map(|n| {
                                        json!({
                                            "name": n,
                                            "until": crate::tunnel::connection::iso8601(
                                                **until as u64
                                            ),
                                        })
                                    })
                                    .collect::<Vec<_>>()
                            })
                            .collect()
                    };
                    let profile = mg.binding.profile.clone();
                    let profile_title = mg
                        .policy
                        .as_ref()
                        .map(|p| p.title.clone())
                        .filter(|t| !t.is_empty())
                        .unwrap_or_else(|| {
                            profile.rsplit('/').next().unwrap_or("").to_string()
                        });
                    let mut obj = serde_json::Map::new();
                    obj.insert("name".to_string(), json!(name));
                    obj.insert(
                        "source".to_string(),
                        json!(if mg.source.is_empty() {
                            "profile".to_string()
                        } else {
                            mg.source.clone()
                        }),
                    );
                    obj.insert("profile".to_string(), json!(profile));
                    obj.insert("profileTitle".to_string(), json!(profile_title));
                    obj.insert(
                        "level".to_string(),
                        json!(mg
                            .policy
                            .as_ref()
                            .map(|p| p.level.clone())
                            .unwrap_or_else(|| "simple".to_string())),
                    );
                    obj.insert("offered".to_string(), json!(mg.offered));
                    obj.insert("binding".to_string(), binding);
                    obj.insert(
                        "control".to_string(),
                        json!({
                            "mode": ctl.control.mode.as_str(),
                            "pinName": ctl.control.pin_name,
                            "pinEnv": ctl.control.pin_env,
                        }),
                    );
                    obj.insert("now".to_string(), json!(now_name));
                    obj.insert("via".to_string(), json!(via));
                    obj.insert("decision".to_string(), decision);
                    if let Some(problem) = &mg.problem {
                        obj.insert(
                            "problem".to_string(),
                            serde_json::to_value(problem).unwrap_or(Value::Null),
                        );
                    }
                    obj.insert("program".to_string(), json!(mg.program));
                    obj.insert(
                        "route".to_string(),
                        json!(mview.routes.groups.contains(name)),
                    );
                    obj.insert("idle".to_string(), json!(idle));
                    obj.insert("excluded".to_string(), json!(excluded_here));
                    obj.insert(
                        "switchesHour".to_string(),
                        json!(ctl.switches_since(now - 3_600_000)),
                    );
                    obj.insert(
                        "maxPerHour".to_string(),
                        json!(active.as_ref().map(|p| p.max_per_hour).unwrap_or(4)),
                    );
                    obj.insert(
                        "improve".to_string(),
                        json!(active.as_ref().map(|p| p.improve).unwrap_or(false)),
                    );
                    obj.insert(
                        "fixed".to_string(),
                        json!(active
                            .as_ref()
                            .map(|p| p.fixed.clone())
                            .unwrap_or_default()),
                    );
                    obj.insert("directSplit".to_string(), json!(split_state));
                    if let Some(policy) = &mg.policy {
                        if !policy.kinds.is_empty() {
                            obj.insert(
                                "network".to_string(),
                                json!({
                                    "kind": mg.kind_state.kind,
                                    "next": mg.kind_state.kind_next,
                                    "paused": paused,
                                    "kinds": policy.kinds.iter().map(|k| k.kind.clone()).collect::<Vec<_>>(),
                                }),
                            );
                        }
                    }
                    obj.insert("members".to_string(), json!(mg.members.len()));
                    obj.insert("candidates".to_string(), json!(candidates));
                    obj.insert("health".to_string(), Value::Object(health));
                    groups.push(Value::Object(obj));
                }
                None => {
                    // No binding: the machine leaves this group alone, and
                    // status keeps the old placeholder shape.
                    groups.push(json!({
                        "name": name,
                        "source": "profile",
                        "profile": binding
                            .get("profile")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        "profileTitle": binding
                            .get("profile")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .rsplit('/')
                            .next()
                            .unwrap_or("")
                            .to_string(),
                        "level": "simple",
                        "offered": g.members.clone(),
                        "binding": binding,
                        "control": { "mode": "auto", "pinName": "", "pinEnv": "" },
                        "now": now_name,
                        "decision": default_decision(&now_name),
                        "excluded": [],
                        "switchesHour": 0,
                        "maxPerHour": 4,
                        "members": g.members.len(),
                        "candidates": g.members.len(),
                    }));
                }
            }
        }
        // One report per scripted group (Go's strategyReports):
        // stored resolve issues + live selected/empty from the
        // runtimes, plus the user strategies with no runtime.
        let user_strategies = parse_user_layer(&layer).strategies;
        strategies = super::rcx_strategy_rt::strategy_reports(&engine.outbounds, &user_strategies);
    }
    // Deterministic order: the engine groups iterate a HashMap.
    groups.sort_by(|a, b| {
        a.get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .cmp(b.get("name").and_then(|v| v.as_str()).unwrap_or(""))
    });
    // The auto control in force (Go's `ScenarioStatus`,
    // status.go:145-198). A scenario is active only when the machine
    // actually loaded one — the layer naming one is not enough.
    let scenario = if mview.scn.id.is_empty() {
        Value::Null
    } else {
        let mut obj = serde_json::Map::new();
        obj.insert("id".to_string(), json!(mview.scn.id));
        obj.insert("title".to_string(), json!(mview.scenario_title));
        obj.insert("source".to_string(), json!(mview.scenario_source));
        if let Some(problem) = &mview.scn.problem {
            obj.insert(
                "problem".to_string(),
                serde_json::to_value(problem).unwrap_or(Value::Null),
            );
        }
        if let Some(c) = &mview.scn.c {
            let mode = c.mode_for(&mview.scn.kind_state.kind);
            if !mode.is_empty() {
                obj.insert("mode".to_string(), json!(mode));
            }
            if mview.manual_mode {
                obj.insert("manual".to_string(), json!(true));
            }
            if c.holds_mode() {
                obj.insert("holdsMode".to_string(), json!(true));
            }
            if !mview.scn.groups.is_empty() {
                obj.insert("groups".to_string(), json!(mview.scn.groups));
            }
            if !mview.route_status.is_empty() {
                let routes_json: Vec<Value> = mview
                    .route_status
                    .iter()
                    .map(|r| {
                        let mut route_obj = serde_json::Map::new();
                        route_obj.insert("name".to_string(), json!(r.name));
                        if !r.to.is_empty() {
                            route_obj.insert("to".to_string(), json!(r.to));
                        }
                        if let Some(problem) = &r.problem {
                            route_obj.insert(
                                "problem".to_string(),
                                serde_json::to_value(problem).unwrap_or(Value::Null),
                            );
                        }
                        Value::Object(route_obj)
                    })
                    .collect();
                obj.insert("routes".to_string(), Value::Array(routes_json));
            }
            if !c.kinds().is_empty() {
                obj.insert(
                    "network".to_string(),
                    json!({
                        "kind": mview.scn.kind_state.kind,
                        "next": mview.scn.kind_state.kind_next,
                        "kinds": c.kinds(),
                    }),
                );
            }
        }
        Value::Object(obj)
    };
    let mode = match mview.mode {
        super::rcx_machine::Mode::Active | super::rcx_machine::Mode::Idle => {
            "normal".to_string()
        }
        other => other.as_str().to_string(),
    };
    let mut problems: Vec<Value> = Vec::new();
    if mview.save_failed {
        problems.push(json!({ "code": "store.failed" }));
    }
    // Routes only run in rule mode; anything else is reported, not
    // forced back (status.go:189-191).
    if let Some(c) = &mview.scn.c {
        if !c.routes.is_empty() && mview.tunnel_mode != "rule" {
            problems.push(json!({
                "code": "route.not-rule-mode",
                "args": { "mode": mview.tunnel_mode },
            }));
        }
    }
    // A status was just built (publish or pull on demand): the machine's
    // dirty flag is consumed, mirroring Go clearing statusDirty on
    // publish (engine.go:184-190).
    machine().lock().unwrap().status_dirty = false;
    // No active scenario means auto routing is off. Go's withStrategyReports
    // leaves strategySupport false when there is no live registry, and the
    // proxies page shows no "Auto" control prefix. Mirror that: with no
    // scenario, publish no rcx groups and no strategy support.
    let auto_routing_off = mview.scenario_off;
    let groups = if auto_routing_off { Vec::new() } else { groups };
    let strategies = if auto_routing_off {
        serde_json::Map::new()
    } else {
        strategies
    };
    json!({
        "running": running,
        "mode": mode,
        "strategySupport": !auto_routing_off,
        "strategies": strategies,
        "network": mview.network,
        "groups": groups,
        "energy": energy_json(&mview.level),
        "problems": problems,
        "split": mview.split,
        // A generation counter, not a count: the App refetches the library
        // whenever this moves (providers/routing.dart:181), and a count that
        // stays equal across an edit would suppress the refetch.
        "library": LIBRARY_GEN.load(Ordering::Relaxed),
        "scenario": scenario,
        "tunnelMode": mview.tunnel_mode,
        "reload": mview.reload,
    })
}

/// The machine fields one status build needs, cloned out from under the
/// machine lock.
struct MachineView {
    mode: super::rcx_machine::Mode,
    tunnel_mode: String,
    network: String,
    split: String,
    level: String,
    save_failed: bool,
    groups: std::collections::HashMap<String, super::rcx_machine::GroupState>,
    key_names: std::collections::HashMap<String, Vec<String>>,
    scn: super::rcx_machine::ScenarioState,
    routes: super::rcx_scenario::AppliedRoutes,
    reload: bool,
    manual_mode: bool,
    scenario_off: bool,
    route_status: Vec<super::rcx_scenario::RouteStatus>,
    scenario_title: String,
    scenario_source: String,
}
/// Receive the user layer from the App, then return the full live status --
/// the App applies this response directly to rcxStatusState, so it must carry
/// the groups/scenario, not a placeholder.
pub async fn set_policy(args: Value) -> Value {
    set_layer(args);
    status().await
}

/// Store the user layer that the App attaches to setupConfig (`rcx` key).
/// This is the primary path: the App sends the whole routing layer when it
/// applies a profile, before any rcxSetPolicy call.
pub fn set_layer(args: Value) {
    {
        let mut s = state().lock().unwrap();
        if library_part(&s.layer) != library_part(&args) {
            LIBRARY_GEN.fetch_add(1, Ordering::Relaxed);
        }
        s.layer = args;
    }
    mark_dirty();
}


// ================= Energy budget (D6) =================

/// Estimated probe spend for the current UTC day — NOT measured user
/// traffic. Every bought probe charges 1 request and 6 KiB (Go's
/// `probeCostBytes`, plan.go:11); the daily cap is 20 MiB for every level
/// (plan.go:12). Persisted like the journal so the day survives restarts.
struct EnergyDay {
    day: String,
    requests: u64,
    bytes: u64,
    by_bucket: std::collections::HashMap<String, u64>,
    /// Token-bucket state per bucket for `take()`: (tokens, last refill).
    tokens: std::collections::HashMap<String, (f64, std::time::Instant)>,
    path: Option<std::path::PathBuf>,
    loaded: bool,
}

impl Default for EnergyDay {
    fn default() -> Self {
        EnergyDay {
            day: utc_today(),
            requests: 0,
            bytes: 0,
            by_bucket: std::collections::HashMap::new(),
            tokens: std::collections::HashMap::new(),
            path: None,
            loaded: false,
        }
    }
}

const PROBE_COST_BYTES: u64 = 6 * 1024;
const DAILY_CAP_BYTES: u64 = 20 * 1024 * 1024;

static ENERGY: OnceLock<Mutex<EnergyDay>> = OnceLock::new();

fn energy_store() -> &'static Mutex<EnergyDay> {
    ENERGY.get_or_init(|| Mutex::new(EnergyDay::default()))
}

/// Today's date in UTC (`YYYY-MM-DD`). The device's local day would be
/// exact, but this kernel has no timezone data; UTC can roll over up to 8
/// hours early for a CST device — a known, documented skew.
fn utc_today() -> String {
    let secs = now_millis() / 1000;
    let days = (secs / 86400) as i64;
    let (year, month, day) = civil_from_days(days);
    format!("{:04}-{:02}-{:02}", year, month, day)
}

/// Days since epoch -> civil date (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn energy_path() -> Option<std::path::PathBuf> {
    super::home_dir().map(|h| h.join("rcx-energy.json"))
}

fn energy_load(store: &mut EnergyDay) {
    if store.loaded {
        return;
    }
    store.loaded = true;
    // A new day zeroes the counters (Go's `spend()` day rollover,
    // plan.go:200-203); the stored day is only kept when it is today.
    let today = utc_today();
    let Some(path) = energy_path() else {
        store.day = today;
        return;
    };
    store.path = Some(path.clone());
    let Ok(text) = std::fs::read_to_string(&path) else {
        store.day = today;
        return;
    };
    let Ok(doc) = serde_json::from_str::<Value>(&text) else {
        store.day = today;
        return;
    };
    if doc.get("day").and_then(|v| v.as_str()) == Some(today.as_str()) {
        store.day = today;
        store.requests = doc.get("requests").and_then(|v| v.as_u64()).unwrap_or(0);
        store.bytes = doc.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
        if let Some(buckets) = doc.get("byBucket").and_then(|v| v.as_object()) {
            for (k, v) in buckets {
                if let Some(n) = v.as_u64() {
                    store.by_bucket.insert(k.clone(), n);
                }
            }
        }
    } else {
        store.day = today;
    }
}

fn energy_save(store: &EnergyDay) {
    let Some(path) = &store.path else { return };
    let doc = json!({
        "day": store.day,
        "requests": store.requests,
        "bytes": store.bytes,
        "byBucket": store.by_bucket,
    });
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, doc.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

fn energy_rollover(store: &mut EnergyDay) {
    energy_load(store);
    let today = utc_today();
    if store.day != today {
        store.day = today;
        store.requests = 0;
        store.bytes = 0;
        store.by_bucket.clear();
        store.tokens.clear();
        energy_save(store);
    }
}

/// Charge `n` bought probes to a bucket. Called by the diagnostics
/// (network bucket) and user `check` probes (user bucket) once those
/// paths land; until then the counters stay at zero and the footer stays
/// hidden, exactly like Go before its first probe.
#[allow(dead_code)]
pub(crate) fn energy_charge(bucket: &str, n: u64) {
    let mut store = energy_store().lock().unwrap();
    energy_rollover(&mut store);
    store.requests += n;
    store.bytes += n * PROBE_COST_BYTES;
    *store.by_bucket.entry(bucket.to_string()).or_insert(0) += n;
    energy_save(&store);
}

/// Hourly token rate for a bucket at a level (Go's `energyLevels`,
/// plan.go:52-56). The user bucket is never rationed.
fn hourly_rate(level: &str, bucket: &str) -> u64 {
    match (level, bucket) {
        ("precise", "maintain") => 20,
        ("precise", "discover") => 40,
        ("precise", "recover") => 40,
        ("precise", "network") => 20,
        ("balanced", "maintain") => 10,
        ("balanced", "discover") => 12,
        ("balanced", "recover") => 24,
        ("balanced", "network") => 12,
        (_, "maintain") => 4,
        (_, "discover") => 0,
        (_, "recover") => 12,
        (_, "network") => 8,
        _ => 0,
    }
}

/// Spend one token from a bucket's hourly allowance, refilling at the
/// hourly rate up to one hour's worth. Returns false when the bucket is
/// empty (the caller must not buy the probe). Past the daily cap only
/// `user` and `recover` may still spend (plan.go:204-206).
#[allow(dead_code)]
pub(crate) fn energy_take(bucket: &str, level: &str) -> bool {
    if bucket == "user" {
        return true;
    }
    let mut store = energy_store().lock().unwrap();
    energy_rollover(&mut store);
    if store.bytes >= DAILY_CAP_BYTES && bucket != "recover" {
        return false;
    }
    let rate = hourly_rate(level, bucket) as f64;
    if rate <= 0.0 {
        return false;
    }
    let now = std::time::Instant::now();
    let (tokens, last) = store
        .tokens
        .entry(bucket.to_string())
        .or_insert((rate, now));
    let elapsed_h = now.duration_since(*last).as_secs_f64() / 3600.0;
    *tokens = (*tokens + elapsed_h * rate).min(rate);
    *last = now;
    if *tokens >= 1.0 {
        *tokens -= 1.0;
        true
    } else {
        false
    }
}

fn energy_json(level: &str) -> Value {
    let mut store = energy_store().lock().unwrap();
    energy_rollover(&mut store);
    let mut obj = serde_json::Map::new();
    obj.insert("level".to_string(), json!(level));
    obj.insert("day".to_string(), json!(store.day));
    obj.insert("requests".to_string(), json!(store.requests));
    obj.insert("bytes".to_string(), json!(store.bytes));
    obj.insert("capBytes".to_string(), json!(DAILY_CAP_BYTES));
    if !store.by_bucket.is_empty() {
        obj.insert("byBucket".to_string(), json!(store.by_bucket));
    }
    obj.insert(
        "hourlyLimits".to_string(),
        json!({
            "maintain": hourly_rate(level, "maintain"),
            "discover": hourly_rate(level, "discover"),
            "recover": hourly_rate(level, "recover"),
            "network": hourly_rate(level, "network"),
        }),
    );
    Value::Object(obj)
}

/// Receive host hints (Go's `Hints`, plan.go:58-77). Every field is
/// optional and only moves when the hint carries it — the App today sends
/// just `{'foreground': visible}`, so transport/power stay at their
/// defaults until the App is taught to send them. The machine's onHints
/// journals `network.changed` on an environment change and marks the
/// status dirty unconditionally (Go machine.go:921-966); going to the
/// background persists the snapshot at once (Go engine.go:368-378).
pub fn hints(args: &Value) -> Value {
    use super::rcx_machine::{Hints, NetworkHint};
    let set = |key: &str| args.get(key).and_then(|v| v.as_bool());
    let network = args
        .get("network")
        .and_then(|v| v.as_object())
        .map(|net| NetworkHint {
            transport: net
                .get("transport")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            id: net
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            portal: net.get("portal").and_then(|v| v.as_bool()),
        });
    let screen = set("screen");
    let hints = Hints {
        screen,
        foreground: set("foreground"),
        doze: set("doze"),
        resumed: args
            .get("resumed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        power_save: set("powerSave"),
        metered: set("metered"),
        battery_low: set("batteryLow"),
        on_battery: set("onBattery"),
        network,
    };
    let now = now_millis() as i64;
    {
        let mut m = machine().lock().unwrap();
        m.on_hints(hints, now);
        if screen == Some(false) {
            save_machine_snapshot(&mut m, now);
        }
        if m.status_dirty {
            mark_dirty();
        }
    }
    Value::Bool(true)
}
// ================= Journal (D5) =================

/// One journal entry, mirroring Go's `JournalEntry` (journal.go:9-17).
/// `group`/`from`/`to` are omitted from the JSON when empty; `reason` is
/// always present. `at_ms` is wall-clock epoch milliseconds, rendered as
/// RFC3339 (`iso8601`) because the App parses `at` as a DateTime.
struct JournalEntry {
    seq: u64,
    at_ms: u64,
    group: String,
    kind: String,
    from: String,
    to: String,
    reason_code: String,
    reason_args: serde_json::Map<String, Value>,
}

impl JournalEntry {
    fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("seq".to_string(), json!(self.seq));
        obj.insert(
            "at".to_string(),
            json!(crate::tunnel::connection::iso8601(self.at_ms)),
        );
        if !self.group.is_empty() {
            obj.insert("group".to_string(), json!(self.group));
        }
        obj.insert("kind".to_string(), json!(self.kind));
        if !self.from.is_empty() {
            obj.insert("from".to_string(), json!(self.from));
        }
        if !self.to.is_empty() {
            obj.insert("to".to_string(), json!(self.to));
        }
        let mut reason = serde_json::Map::new();
        reason.insert("code".to_string(), json!(self.reason_code));
        if !self.reason_args.is_empty() {
            reason.insert("args".to_string(), Value::Object(self.reason_args.clone()));
        }
        obj.insert("reason".to_string(), Value::Object(reason));
        Value::Object(obj)
    }
}

struct JournalStore {
    seq: u64,
    entries: std::collections::VecDeque<JournalEntry>,
    path: Option<std::path::PathBuf>,
    loaded: bool,
}

impl Default for JournalStore {
    fn default() -> Self {
        JournalStore {
            seq: 0,
            entries: std::collections::VecDeque::new(),
            path: None,
            loaded: false,
        }
    }
}

/// Capped at 200 entries like Go's `journalSize` (journal.go:5); `seq` is
/// monotonic and survives restarts via the persisted file.
const JOURNAL_CAP: usize = 200;

static JOURNAL: OnceLock<Mutex<JournalStore>> = OnceLock::new();

fn journal_store() -> &'static Mutex<JournalStore> {
    JOURNAL.get_or_init(|| Mutex::new(JournalStore::default()))
}

fn journal_path() -> Option<std::path::PathBuf> {
    super::home_dir().map(|h| h.join("rcx-journal.json"))
}

fn journal_load(store: &mut JournalStore) {
    if store.loaded {
        return;
    }
    store.loaded = true;
    let Some(path) = journal_path() else { return };
    store.path = Some(path.clone());
    let Ok(text) = std::fs::read_to_string(&path) else {
        return;
    };
    let Ok(doc) = serde_json::from_str::<Value>(&text) else {
        return;
    };
    store.seq = doc.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
    if let Some(entries) = doc.get("entries").and_then(|v| v.as_array()) {
        for e in entries {
            let Some(seq) = e.get("seq").and_then(|v| v.as_u64()) else {
                continue;
            };
            let Some(kind) = e.get("kind").and_then(|v| v.as_str()) else {
                continue;
            };
            let at = e
                .get("at")
                .and_then(|v| v.as_str())
                .and_then(parse_iso8601_millis)
                .unwrap_or(0);
            let reason = e.get("reason").cloned().unwrap_or(json!({}));
            store.entries.push_back(JournalEntry {
                seq,
                at_ms: at,
                group: e.get("group").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                kind: kind.to_string(),
                from: e.get("from").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                to: e.get("to").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                reason_code: reason
                    .get("code")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                reason_args: reason
                    .get("args")
                    .and_then(|v| v.as_object())
                    .cloned()
                    .unwrap_or_default(),
            });
        }
    }
}

/// Parse the `iso8601` format this kernel writes (`YYYY-MM-DDTHH:MM:SS.mmmZ`)
/// back to epoch milliseconds. Only used to restore journal timestamps.
fn parse_iso8601_millis(text: &str) -> Option<u64> {
    let (date, rest) = text.split_once('T')?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    let time = rest.trim_end_matches('Z');
    let (hms, ms) = match time.split_once('.') {
        Some((h, m)) => (h, m.parse::<u64>().ok()?),
        None => (time, 0),
    };
    let mut hms_parts = hms.split(':');
    let hour: i64 = hms_parts.next()?.parse().ok()?;
    let min: i64 = hms_parts.next()?.parse().ok()?;
    let sec: i64 = hms_parts.next()?.parse().ok()?;
    // Days since epoch (Howard Hinnant's civil-from-days inverse).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days * 86400 + hour * 3600 + min * 60 + sec;
    if secs < 0 {
        return None;
    }
    Some(secs as u64 * 1000 + ms)
}

fn journal_save(store: &JournalStore) {
    let Some(path) = &store.path else { return };
    let doc = json!({
        "seq": store.seq,
        "entries": store.entries.iter().map(|e| e.to_json()).collect::<Vec<_>>(),
    });
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, doc.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

/// Append an entry. Used by `action()` now; the engine-side writers
/// (switch/stranded/network/failure/mode/split/pin.manual) call the same
/// function when D2/D3/D6 land.
pub(crate) fn journal_add(
    kind: &str,
    group: &str,
    from: &str,
    to: &str,
    reason_code: &str,
    reason_args: serde_json::Map<String, Value>,
) {
    let mut store = journal_store().lock().unwrap();
    journal_load(&mut store);
    store.seq += 1;
    let seq = store.seq;
    store.entries.push_back(JournalEntry {
        seq,
        at_ms: now_millis(),
        group: group.to_string(),
        kind: kind.to_string(),
        from: from.to_string(),
        to: to.to_string(),
        reason_code: reason_code.to_string(),
        reason_args,
    });
    while store.entries.len() > JOURNAL_CAP {
        store.entries.pop_front();
    }
    journal_save(&store);
}

/// Explain why a group is on its current node. Stage 1 (no D2 decision
/// engine yet): returns the stored decision for the group with the real
/// profile id and the base environment freshness (2700 s — Go's
/// `baseFreshness`, evidence.go:17; 10800 only once D6 measures a stable
/// network). Unknown group is an error, not a placeholder: the App turns
/// it into a null explanation. Stage 2 (with D2) re-runs the pure
/// `Decide()` here and returns the full decision including `ranking`.
/// Explain a group's decision (Go `Engine.Explain`, engine.go:606-625):
/// re-decides live when the group has a policy and members, and returns
/// the full decision **including `ranking`** — ranking leaves the engine
/// only via explain, never via status. A group with no policy or no
/// members reports the stored decision instead. `freshnessSeconds` is the
/// current network environment's knowledge lifetime
/// (Go `Environment.Freshness`, evidence.go:296-301).
pub fn explain(group: &str) -> Result<Value, String> {
    let engine = super::block_on(crate::runtime_state::engine()).map_err(|e| e)?;
    let Some(engine) = engine else {
        return Err("routing engine is not initialized".to_string());
    };
    let Some(eg) = engine.outbounds.groups.get(group) else {
        return Err("not a smart group".to_string());
    };
    let now_name = eg.selected().unwrap_or_default();
    let layer_profile = state()
        .lock()
        .unwrap()
        .layer
        .get("groups")
        .and_then(|m| m.get(group))
        .and_then(|b| b.get("profile"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let now = now_millis() as i64;
    super::block_on(sync_machine(engine.clone(), now)).map_err(|e| e)?;
    let mut m = machine().lock().unwrap();
    let freshness = {
        let env_key = m.env_key.clone();
        m.evidence.env(&env_key, now).freshness(now) / 1000
    };
    // Clone the stored decision first so the live re-decision below can
    // borrow the machine mutably.
    let (profile, stored) = match m.groups.get(group) {
        Some(g) => (Some(g.binding.profile.clone()), Some(g.decision.clone())),
        None => (None, None),
    };
    let (profile, decision) = match (profile, stored) {
        (Some(profile), Some(stored)) => {
            let d = m.decide_group(group, now).unwrap_or(stored);
            let d = serde_json::to_value(&d).map_err(|e| e.to_string())?;
            (profile, d)
        }
        _ => (layer_profile, default_decision(&now_name)),
    };
    Ok(json!({
        "group": group,
        "profile": profile,
        "decision": decision,
        "freshnessSeconds": freshness,
        "at": crate::tunnel::connection::iso8601(now_millis()),
    }))
}
/// Return journal entries newer than `cursor` for `group` (empty group
/// matches everything, including global entries), keeping the last `limit`
/// matches when `limit > 0`. Always an array, never null — mirroring Go's
/// `journal.after` (journal.go:33-44). The App pages with cursor 0 and
/// limit 100.
pub fn journal(args: &Value) -> Value {
    let cursor = args.get("cursor").and_then(|v| v.as_u64()).unwrap_or(0);
    let group = args.get("group").and_then(|v| v.as_str()).unwrap_or("");
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let mut store = journal_store().lock().unwrap();
    journal_load(&mut store);
    let mut out: Vec<Value> = store
        .entries
        .iter()
        .filter(|e| {
            e.seq > cursor && (group.is_empty() || e.group == group || e.group.is_empty())
        })
        .map(|e| e.to_json())
        .collect();
    if limit > 0 && out.len() > limit {
        out = out.split_off(out.len() - limit);
    }
    Value::Array(out)
}

#[cfg(test)]
fn reset_energy_for_test() {
    let mut store = energy_store().lock().unwrap();
    *store = EnergyDay::default();
    store.loaded = true;
    store.path = None;
}

#[cfg(test)]
fn reset_journal_for_test() {
    let mut store = journal_store().lock().unwrap();
    store.seq = 0;
    store.entries.clear();
    store.path = None;
    store.loaded = true;
}

/// One built-in entry: (filename without extension, is_scenario, YAML text).
const BUILTIN_PROFILES: &[(&str, &str)] = &[
    ("bypass-cn", include_str!("rcx_builtin/bypass-cn.yaml")),
    ("bypass-ir", include_str!("rcx_builtin/bypass-ir.yaml")),
    ("bypass-ru", include_str!("rcx_builtin/bypass-ru.yaml")),
    ("fastest", include_str!("rcx_builtin/fastest.yaml")),
    ("from-list", include_str!("rcx_builtin/from-list.yaml")),
    ("simple", include_str!("rcx_builtin/simple.yaml")),
    ("stable", include_str!("rcx_builtin/stable.yaml")),
    ("whitelist-ru", include_str!("rcx_builtin/whitelist-ru.yaml")),
];
const BUILTIN_SCENARIOS: &[(&str, &str)] = &[
    ("every-group", include_str!("rcx_builtin/scenarios/every-group.yaml")),
    ("whitelist-ru", include_str!("rcx_builtin/scenarios/whitelist-ru.yaml")),
];

/// Build a ProfileInfo from its YAML document. The App localizes `title`
/// and `description` through `l10n[locale][englishText]`; without the l10n
/// map every built-in profile/scenario shows its English source text.
/// `extends` is the raw string from the document; `error` is the document's
/// own parse/validate failure (Go's `Library.add`: profiles only carry
/// parse errors here — compile errors surface at `Compile` as
/// `profile.invalid`; scenarios also carry compile failures, which land
/// with D2); `consent` is the provider-chain hosts needing the user's
/// allow-list (empty until subscription profiles exist).
fn profile_info(
    id: &str,
    kind: &str,
    source: &str,
    text: &str,
    library: &std::collections::HashMap<String, String>,
    provider_hosts: &[String],
    trusted: &[String],
) -> Value {
    let doc: serde_yaml::Value = serde_yaml::from_str(text).unwrap_or(serde_yaml::Value::Null);
    let scalar = |key: &str| -> String {
        doc.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string()
    };
    let mut l10n = serde_json::Map::new();
    if let Some(languages) = doc.get("l10n").and_then(|v| v.as_mapping()) {
        for (language, entries) in languages {
            let Some(language) = language.as_str() else { continue };
            let mut phrases = serde_json::Map::new();
            if let Some(entries) = entries.as_mapping() {
                for (phrase, translation) in entries {
                    if let (Some(phrase), Some(translation)) =
                        (phrase.as_str(), translation.as_str())
                    {
                        phrases.insert(phrase.to_string(), json!(translation));
                    }
                }
            }
            l10n.insert(language.to_string(), Value::Object(phrases));
        }
    }
    let extends = super::rcx_profile::doc_extends(&doc);
    let error = if kind == "scenario" {
        match super::rcx_profile::parse_scenario(text) {
            Ok(_) => String::new(),
            Err(issues) => issues
                .first()
                .map(|i| i.message.clone())
                .unwrap_or_default(),
        }
    } else {
        match super::rcx_profile::parse_profile(text) {
            Ok(_) => String::new(),
            Err(issues) => issues
                .first()
                .map(|i| i.message.clone())
                .unwrap_or_default(),
        }
    };
    let consent = match super::rcx_profile::extends_chain(library, id) {
        Ok(chain) => super::rcx_profile::consent_hosts(&chain, library, provider_hosts, trusted),
        Err(_) => Vec::new(),
    };
    json!({
        "id": id,
        "kind": kind,
        "title": scalar("title"),
        "description": scalar("description"),
        "level": scalar("level"),
        "source": source,
        "text": text,
        "extends": extends,
        "error": error,
        "consent": consent,
        "l10n": Value::Object(l10n),
    })
}

/// The whole library as id -> document text, for extends chains and
/// consent. Builtins first, then the layer's user entries.
fn library_map() -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for (name, text) in BUILTIN_PROFILES {
        map.insert(format!("builtin/{}", name), text.to_string());
    }
    for (name, text) in BUILTIN_SCENARIOS {
        map.insert(format!("builtin/{}", name), text.to_string());
    }
    let layer = state().lock().unwrap().layer.clone();
    for key in ["profiles", "scenarios"] {
        if let Some(entries) = layer.get(key).and_then(|v| v.as_object()) {
            for (id, v) in entries {
                if let Some(text) = v.as_str() {
                    map.insert(id.clone(), text.to_string());
                }
            }
        }
    }
    map
}

/// The layer's provider hosts and user-trusted hosts (Go's
/// `UserLayer.ProviderHosts` / `Trusted`), for consent gating.
fn layer_trust() -> (Vec<String>, Vec<String>) {
    let layer = state().lock().unwrap().layer.clone();
    let hosts = |key: &str| {
        layer
            .get(key)
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default()
    };
    (hosts("providerHosts"), hosts("trusted"))
}

pub fn profiles() -> Value {
    let layer = state().lock().unwrap().layer.clone();
    let mut out = Vec::new();

    let library = library_map();
    let (provider_hosts, trusted) = layer_trust();

    // Built-in library, mirroring the Go kernel's embedded builtin/*.yaml and
    // builtin/scenarios/*.yaml. These give the App a non-empty library so the
    // "use scenario" toggle is enabled and route profiles resolve by id.
    for (name, text) in BUILTIN_PROFILES {
        out.push(profile_info(
            &format!("builtin/{}", name),
            "",
            "builtin",
            text,
            &library,
            &provider_hosts,
            &trusted,
        ));
    }
    for (name, text) in BUILTIN_SCENARIOS {
        out.push(profile_info(
            &format!("builtin/{}", name),
            "scenario",
            "builtin",
            text,
            &library,
            &provider_hosts,
            &trusted,
        ));
    }

    // User/subscription entries sent in the routing layer.
    for (key, kind) in [("scenarios", "scenario"), ("profiles", "")] {
        let Some(map) = layer.get(key).and_then(|v| v.as_object()) else {
            continue;
        };
        for (id, v) in map {
            let text = v.as_str().unwrap_or("");
            out.push(profile_info(
                id,
                kind,
                "user",
                text,
                &library,
                &provider_hosts,
                &trusted,
            ));
        }
    }
    Value::Array(out)
}

/// Apply a manual action to a group, mirroring Go's `Engine.Act`
/// (engine.go:645-712). Returns `{decision, now}` — the decision after the
/// action — or an error: unknown group is `"not a smart group"`, unknown
/// action is `"unknown action ..."`, no engine is `"routing engine is not
/// initialized"` (Go's `rcx_error` wrapping; the App tolerates these and
/// refreshes status after). Stage 1 applies the switch immediately, since
/// there is no D2 settle yet to re-run: `change` excludes the current node
/// for 15 minutes and jumps to the first eligible member; `pin` validates
/// membership and holds on the node. The `force` flag is left set so D2's
/// settle can honor a `change` that found no eligible member.
/// Apply a manual action to a group (Go `Engine.Act`, engine.go:661-713):
/// change (exclude the current node for 15 minutes, unpin, force the next
/// settle to switch), pin, auto, manual, check. The switch goes through
/// `settle`/`Decide` with `force`, never the stage-1 direct
/// `set_selection`; the returned decision is the stored one, not a freshly
/// computed one. A group the engine knows but the machine does not (no
/// binding) errors, as Go's `ErrUnknownGroup` does.
pub async fn action(args: Value) -> Result<Value, String> {
    let group = args
        .get("group")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let act = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("hold")
        .to_string();
    let node = args
        .get("node")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let here = args.get("here").and_then(|v| v.as_bool()).unwrap_or(false);
    if !matches!(
        act.as_str(),
        "change" | "pin" | "auto" | "manual" | "check"
    ) {
        return Err(format!("unknown action {:?}", act));
    }
    let Some(engine) = crate::runtime_state::engine().await else {
        return Err("routing engine is not initialized".to_string());
    };
    if !engine.outbounds.groups.contains_key(&group) {
        return Err("not a smart group".to_string());
    }
    let now = now_millis() as i64;
    sync_machine(engine.clone(), now).await;
    let node = if node.is_empty() {
        None
    } else {
        Some(node.as_str())
    };
    let mut rt = EngineRuntime {
        engine: engine.clone(),
        mode_wish: None,
    };
    let (decision, now_name, jobs) = {
        let mut m = machine().lock().unwrap();
        let mut budget = EnergyBudget;
        m.act(&group, &act, node, here, now, &mut rt, &mut budget)?
    };
    apply_mode_wish(&engine, rt.mode_wish).await;
    spawn_probes(engine.clone(), jobs);
    // Go's Act ends every path with dirty/statusDirty set.
    mark_dirty();
    let now_after = engine
        .outbounds
        .groups
        .get(&group)
        .and_then(|g| g.selected())
        .unwrap_or(now_name);
    let decision = serde_json::to_value(&decision).map_err(|e| e.to_string())?;
    Ok(json!({ "decision": decision, "now": now_after }))
}
/// One profile-editor operation. The App dispatches on `op` *and* `kind`;
/// the Go core intercepts `kind:'strategy'` before the generic studio.
pub async fn studio(args: Value) -> Value {
    let op = args.get("op").and_then(|v| v.as_str()).unwrap_or("");
    let kind = args.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let group = args.get("group").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let text = args.get("text").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let layer = state().lock().unwrap().layer.clone();

    if kind == "strategy" {
        match op {
            "source" => {
                let source = layer
                    .get("strategies")
                    .and_then(|m| m.get(&group))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                return json!({ "text": source });
            }
            "lint" => {
                let source = if text.is_empty() {
                    layer
                        .get("strategies")
                        .and_then(|m| m.get(&group))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string()
                } else {
                    text.clone()
                };
                let members = if let Some(spec) = args.get("localGroup") {
                    spec.get("members")
                        .and_then(|v| v.as_array())
                        .map(|names| {
                            names
                                .iter()
                                .filter_map(|n| n.as_str())
                                .map(|n| (n.to_string(), false))
                                .collect()
                        })
                        .unwrap_or_default()
                } else if let Some(engine) = crate::runtime_state::engine().await {
                    group_members(&engine, &group)
                } else {
                    Vec::new()
                };
                return match super::strategy::strategy_levels(&source, &group, &members) {
                    Ok(levels) => json!({ "strategyLevels": levels, "errors": [] }),
                    Err(e) => json!({ "errors": [{ "message": e }] }),
                };
            }
            _ => {
                return json!({ "errors": [{ "message": "unknown strategy operation" }] });
            }
        }
    }

    // Generic profile/scenario studio operations.
    match op {
        "source" => {
            let source = layer
                .get("profiles")
                .and_then(|m| m.get(&id))
                .or_else(|| layer.get("scenarios").and_then(|m| m.get(&id)))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            json!({ "text": source })
        }
        "format" => {
            // The editor edits the profile object and asks us to serialize it
            // back to YAML; echoing the old text would discard every edit.
            let formatted = match args.get("profile") {
                Some(profile) => serde_yaml::to_string(profile).unwrap_or(text.clone()),
                None => text.clone(),
            };
            json!({ "text": formatted })
        }
        "lint" => {
            // Parse + validate the document and hand the editor a profile /
            // scenario object plus info, endpoints and warnings. Without
            // `profile` the whole editor body is skipped by the App.
            // A parse/validate failure is a single `errors[]` entry via
            // `issueOf` (Go studio.go:142-157, 460-475) and stops there.
            let library = library_map();
            let (provider_hosts, trusted) = layer_trust();
            let doc_id = if id.is_empty() { "user/draft" } else { &id };
            if kind == "scenario" {
                match super::rcx_profile::parse_scenario(&text) {
                    Ok(doc) => {
                        let info = profile_info(
                            doc_id,
                            "scenario",
                            "user",
                            &text,
                            &library,
                            &provider_hosts,
                            &trusted,
                        );
                        let warnings: Vec<Value> = super::rcx_profile::lint_warnings(&doc)
                            .iter()
                            .map(|i| i.to_json())
                            .collect();
                        json!({
                            "scenario": scenario_document(&text),
                            "info": info,
                            "endpoints": super::rcx_profile::endpoints_json(&doc),
                            "warnings": warnings,
                            "errors": [],
                            "text": text,
                        })
                    }
                    Err(issues) => {
                        let errors: Vec<Value> =
                            issues.iter().map(|i| i.to_json()).collect();
                        json!({ "errors": errors })
                    }
                }
            } else {
                match super::rcx_profile::parse_profile(&text) {
                    Ok(doc) => {
                        let info = profile_info(
                            doc_id,
                            "",
                            "user",
                            &text,
                            &library,
                            &provider_hosts,
                            &trusted,
                        );
                        let warnings: Vec<Value> = super::rcx_profile::lint_warnings(&doc)
                            .iter()
                            .map(|i| i.to_json())
                            .collect();
                        json!({
                            "profile": profile_document(&text),
                            "info": info,
                            "endpoints": super::rcx_profile::endpoints_json(&doc),
                            "warnings": warnings,
                            "errors": [],
                            "text": text,
                        })
                    }
                    Err(issues) => {
                        let errors: Vec<Value> =
                            issues.iter().map(|i| i.to_json()).collect();
                        json!({ "errors": errors })
                    }
                }
            }
        }
        _ => json!({}),
    }
}

/// Fallback status when the async `status()` errors: the real running
/// state (an engine is installed or not) with no groups, never a hardcoded
/// `running: true` — Go has no such call at all, and claiming to run while
/// down would make the App show an auto-route page over nothing.
pub fn status_sync() -> Value {
    let running = super::block_on(crate::runtime_state::engine())
        .map(|e| e.is_some())
        .unwrap_or(false);
    json!({
        "running": running,
        "mode": if running { "rule" } else { "stopped" },
        "groups": [],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // These tests share the process-global rcx state; keep them from
    // stomping on each other when cargo runs them in parallel.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn dirty_flag_round_trips() {
        let _guard = TEST_LOCK.lock().unwrap();
        // Drain any flag left by another test first; the flag is global.
        take_dirty();
        assert!(!take_dirty());
        mark_dirty();
        assert!(take_dirty());
        assert!(!take_dirty());
    }

    #[test]
    fn library_gen_moves_only_when_the_library_moves() {
        let _guard = TEST_LOCK.lock().unwrap();
        let before = LIBRARY_GEN.load(Ordering::Relaxed);
        set_layer(json!({ "profiles": { "a": "title: A" }, "scenarios": {} }));
        assert_eq!(LIBRARY_GEN.load(Ordering::Relaxed), before + 1);
        // Same library again (different bindings only) must not bump it.
        set_layer(json!({
            "profiles": { "a": "title: A" },
            "scenarios": {},
            "groups": { "PROXY": { "profile": "a" } },
        }));
        assert_eq!(LIBRARY_GEN.load(Ordering::Relaxed), before + 1);
        set_layer(json!({ "profiles": { "b": "title: B" }, "scenarios": {} }));
        assert_eq!(LIBRARY_GEN.load(Ordering::Relaxed), before + 2);
    }

    #[test]
    fn status_sync_reports_the_real_running_state() {
        // Whether an engine is installed depends on which other tests ran
        // first (the setupConfig test installs a default engine), so assert
        // the shape, not a fixed value: `running` is never hardcoded, and
        // `mode` follows it.
        let status = status_sync();
        let running = status["running"].as_bool().unwrap();
        assert_eq!(
            status["mode"],
            json!(if running { "rule" } else { "stopped" })
        );
        assert_eq!(status["groups"], json!([]));
    }

    #[test]
    fn journal_filters_by_cursor_group_and_limit() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_journal_for_test();
        let empty = serde_json::Map::new();
        journal_add("change", "G1", "A", "", "change.requested", empty.clone());
        journal_add("pin", "G1", "", "B", "pin.requested", empty.clone());
        journal_add("auto", "G2", "", "", "auto.requested", empty.clone());
        let all = journal(&json!({ "cursor": 0 }));
        assert_eq!(all.as_array().unwrap().len(), 3);
        assert_eq!(all[0]["seq"], json!(1));
        let after_first = journal(&json!({ "cursor": 1 }));
        assert_eq!(after_first.as_array().unwrap().len(), 2);
        let g1 = journal(&json!({ "cursor": 0, "group": "G1" }));
        assert_eq!(g1.as_array().unwrap().len(), 2);
        // limit keeps the LAST matches, not the first.
        let last_one = journal(&json!({ "cursor": 0, "limit": 1 }));
        assert_eq!(last_one.as_array().unwrap().len(), 1);
        assert_eq!(last_one[0]["seq"], json!(3));
        assert_eq!(last_one[0]["kind"], json!("auto"));
        // Empty fields are omitted; reason is always present.
        assert!(all[0].get("to").is_none());
        assert_eq!(all[0]["reason"]["code"], json!("change.requested"));
        assert_eq!(all[0]["from"], json!("A"));
    }

    #[test]
    fn journal_caps_at_two_hundred_entries() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_journal_for_test();
        let empty = serde_json::Map::new();
        for i in 0..210 {
            journal_add("change", "G", "", "", "change.requested", empty.clone());
            let _ = i;
        }
        let all = journal(&json!({ "cursor": 0 }));
        let entries = all.as_array().unwrap();
        assert_eq!(entries.len(), 200);
        assert_eq!(entries[0]["seq"], json!(11));
        assert_eq!(entries[199]["seq"], json!(210));
    }

    #[test]
    fn iso8601_round_trips_through_the_journal_parser() {
        let ms = 1_764_326_400_123u64;
        let text = crate::tunnel::connection::iso8601(ms);
        assert_eq!(parse_iso8601_millis(&text), Some(ms));
    }

    #[tokio::test]
    async fn action_rejects_unknown_actions_before_touching_the_engine() {
        let err = action(json!({ "group": "G", "action": "explode" }))
            .await
            .unwrap_err();
        assert!(err.contains("unknown action"), "{err}");
    }

    #[tokio::test]
    async fn action_on_an_unknown_group_fails_honestly() {
        // Either there is no engine at all, or there is one but it has no
        // group "G" (the setupConfig test installs a default engine) —
        // both are honest implemented errors, never a fake decision.
        let err = action(json!({ "group": "G", "action": "auto" }))
            .await
            .unwrap_err();
        assert!(
            err == "routing engine is not initialized" || err == "not a smart group",
            "{err}"
        );
    }

    #[test]
    fn explain_on_an_unknown_group_fails_honestly() {
        let err = explain("G").unwrap_err();
        assert!(
            err == "routing engine is not initialized" || err == "not a smart group",
            "{err}"
        );
    }

    #[test]
    fn network_hint_sets_env_key_and_journals_the_change_once() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_journal_for_test();
        take_dirty();
        let first = hints(&json!({
            "network": { "transport": "wifi", "id": "HomeWifi" },
        }));
        assert_eq!(first, json!(true));
        assert!(take_dirty(), "a network change must mark the status dirty");
        let entries = journal(&json!({ "cursor": 0 }));
        let entries = entries.as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["kind"], json!("network"));
        // Go's entry carries no from/to, only the reason arg.
        assert!(entries[0].get("from").is_none());
        assert!(entries[0].get("to").is_none());
        assert_eq!(entries[0]["reason"]["code"], json!("network.changed"));
        assert_eq!(
            entries[0]["reason"]["args"]["transport"],
            json!("wifi")
        );
        let key_after_first = machine().lock().unwrap().env_key.clone();
        // The same network again is not a change: same env key, no journal
        // — but Go still marks the status dirty on every hint.
        take_dirty();
        let _ = hints(&json!({
            "network": { "transport": "wifi", "id": "HomeWifi" },
        }));
        assert!(take_dirty(), "Go dirties the status on every hint");
        assert_eq!(journal(&json!({ "cursor": 0 })).as_array().unwrap().len(), 1);
        assert_eq!(machine().lock().unwrap().env_key, key_after_first);
        // A different transport is a change.
        let _ = hints(&json!({
            "network": { "transport": "cellular", "id": "carrier" },
        }));
        let entries = journal(&json!({ "cursor": 0 })).as_array().unwrap().clone();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[1]["reason"]["args"]["transport"],
            json!("cellular")
        );
        assert_ne!(machine().lock().unwrap().env_key, key_after_first);
    }

    #[test]
    fn energy_level_comes_from_the_machine() {
        use crate::mobile::rcx_machine::{Machine, TopoGroup, Topology, UserLayer};
        use crate::mobile::rcx_policy::Binding;
        let _guard = TEST_LOCK.lock().unwrap();
        let mut m = Machine::new();
        // No groups: eco.
        assert_eq!(m.level_name(), "eco");
        m.set_topology(Topology {
            groups: std::collections::BTreeMap::from([(
                "g".to_string(),
                TopoGroup {
                    now: "n1".to_string(),
                    members: vec![crate::mobile::rcx_decide::Node {
                        name: "n1".to_string(),
                        ..Default::default()
                    }],
                },
            )]),
            strategies: vec![],
            subscription: crate::mobile::rcx_machine::SubscriptionLayer::default(),
            main: String::new(),
            routes: Default::default(),
        });
        m.set_user_layer(UserLayer {
            groups: std::collections::BTreeMap::from([(
                "g".to_string(),
                Binding {
                    profile: "builtin/simple".to_string(),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        });
        m.rebuild(1_000_000);
        // builtin/simple defaults to balanced.
        assert_eq!(m.level_name(), "balanced");
        // A precise policy raises the level; a metered network forces eco.
        m.groups
            .get_mut("g")
            .unwrap()
            .policy
            .as_mut()
            .unwrap()
            .energy = "precise".to_string();
        assert_eq!(m.level_name(), "precise");
        m.power.metered = true;
        assert_eq!(m.level_name(), "eco");
    }

    /// End-to-end wiring proof: install a real engine, send a layer with a
    /// binding, and check that status() reports the machine's group,
    /// action("change") switches through settle/Decide to the other
    /// member, and explain() re-decides live with a ranking.
    #[tokio::test]
    async fn wiring_status_action_explain_round_trip() {
        let _engine_guard = crate::runtime_state::TEST_LOCK.lock().unwrap();
        let _guard = TEST_LOCK.lock().unwrap();
        // Routable proxy types: Go's rank() excludes Direct/REJECT
        // members as unroutable, so direct proxies would never switch.
        let applied = crate::mobile::block_on(crate::runtime_state::apply_config(
            crate::config::Config::from_str(
                "proxies:\n  - {name: n1, type: vless, server: 127.0.0.1, port: 1234, uuid: 00000000-0000-0000-0000-000000000000}\n  - {name: n2, type: vless, server: 127.0.0.1, port: 1234, uuid: 00000000-0000-0000-0000-000000000000}\nproxy-groups:\n  - {name: g1, type: select, proxies: [n1, n2]}\n",
            )
            .unwrap(),
            std::path::PathBuf::from("c.yaml"),
            std::path::PathBuf::from("."),
        ));
        assert!(applied.is_ok(), "test engine install failed: {:?}", applied.err());
        set_layer(json!({
            "groups": { "g1": { "profile": "builtin/simple" } },
        }));
        let st = status().await;
        assert_eq!(st["running"], json!(true));
        let groups = st["groups"].as_array().unwrap();
        let g1 = groups
            .iter()
            .find(|g| g["name"] == "g1")
            .expect("g1 in status");
        assert_eq!(g1["profile"], json!("builtin/simple"));
        assert_eq!(g1["control"]["mode"], json!("auto"));
        assert_eq!(g1["now"], json!("n1"));
        // change excludes n1 and forces the next settle to switch.
        let r = action(json!({ "group": "g1", "action": "change" }))
            .await
            .unwrap();
        assert_eq!(r["now"], json!("n2"));
        assert_eq!(r["decision"]["action"], json!("switch"));
        assert_eq!(r["decision"]["target"], json!("n2"));
        // The switch is visible in the next status, with a cooldown entry.
        let st = status().await;
        let g1 = st["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["name"] == "g1")
            .unwrap();
        assert_eq!(g1["now"], json!("n2"));
        assert_eq!(g1["excluded"].as_array().unwrap().len(), 1);
        assert_eq!(g1["excluded"][0]["name"], json!("n1"));
        // Explain re-decides live and carries the ranking status nils.
        let ex = explain("g1").unwrap();
        assert!(ex["decision"]["ranking"].is_array());
        assert_eq!(ex["decision"]["target"], json!("n2"));
    }

    #[test]
    fn energy_day_charges_and_reports_the_full_object() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_energy_for_test();
        energy_charge("network", 2);
        let obj = energy_json("balanced");
        assert_eq!(obj["level"], json!("balanced"));
        assert_eq!(obj["requests"], json!(2));
        assert_eq!(obj["bytes"], json!(2 * 6144));
        assert_eq!(obj["capBytes"], json!(20 * 1024 * 1024));
        assert_eq!(obj["byBucket"]["network"], json!(2));
        assert_eq!(obj["hourlyLimits"]["network"], json!(12));
        assert_eq!(obj["hourlyLimits"]["maintain"], json!(10));
        assert_eq!(obj["day"], json!(utc_today()));
    }

    #[test]
    fn energy_take_rationing() {
        let _guard = TEST_LOCK.lock().unwrap();
        reset_energy_for_test();
        // The user bucket is never rationed.
        assert!(energy_take("user", "eco"));
        // Eco discover has a zero hourly rate: nothing to spend.
        assert!(!energy_take("discover", "eco"));
        // Balanced network has 12/hour: the first 12 takes pass.
        for _ in 0..12 {
            assert!(energy_take("network", "balanced"));
        }
        assert!(!energy_take("network", "balanced"));
    }

    #[test]
    fn civil_dates_round_trip() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20000), (2024, 10, 4));
        let today = utc_today();
        assert_eq!(today.len(), 10);
        assert_eq!(&today[4..5], "-");
    }
}
