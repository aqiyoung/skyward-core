//! Auto-route (RCX) core methods. The App sends a "user layer" (saved
//! scenarios + profiles + per-group bindings); this module reports a live
//! status and applies manual actions to the engine's selections. It mirrors
//! the shape of the Go kernel's rcx protocol so the App's routing pages work.

use serde_json::{json, Map, Value};
use std::sync::{Mutex, OnceLock};

#[derive(Default)]
struct RcxState {
    /// Latest user layer received from the App (raw JSON, preserved so the
    /// App can read back profiles/scenarios it owns).
    layer: Value,
    /// Group name -> chosen node set by a manual pin/change action.
    pinned: std::collections::HashMap<String, String>,
    /// Group name -> control mode ("auto" / "manual" / "pinned").
    modes: std::collections::HashMap<String, String>,
    /// Foreground hint from the App.
    foreground: bool,
}

static STATE: OnceLock<Mutex<RcxState>> = OnceLock::new();
fn state() -> &'static Mutex<RcxState> {
    STATE.get_or_init(|| Mutex::new(RcxState::default()))
}

fn as_obj(v: &Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap_or_default()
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

/// Build the rcxStatus object the App parses into RcxStatus. Auto-route is
/// reported as running whenever a profile is loaded, with one entry per
/// select/url-test group so the routing pages have real data to show.
pub async fn status() -> Value {
    let engine = crate::runtime_state::engine().await;
    let (layer, pinned, modes) = {
        let s = state().lock().unwrap();
        (s.layer.clone(), s.pinned.clone(), s.modes.clone())
    };
    let running = engine.is_some();
    let mut groups = Vec::new();
    let mut strategies = serde_json::Map::new();
    if let Some(engine) = &engine {
        // Group snapshots: name, current node, members, and control mode.
        // `members` is an int in the App's RcxGroupStatus model -- sending the
        // member array here made RcxStatus.fromJson throw and dropped the
        // whole status, which is why the auto-route page appeared empty.
        for g in engine.outbounds.groups.values() {
            let name = &g.name;
            let now = g.selected().unwrap_or_default();
            let mode = modes
                .get(name)
                .cloned()
                .unwrap_or_else(|| "auto".to_string());
            let binding = layer
                .get("groups")
                .and_then(|v| v.get(name))
                .cloned()
                .unwrap_or_else(|| json!({}));
            // The App renders the group's header from this id; an empty value
            // makes rcxProfileTitle() fall back to "Auto" (自动) even when the
            // user picked a behavior. binding.profile is what setScenario /
            // the choice editor writes into the layer.
            let profile = binding
                .get("profile")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let profile_title = profile
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();
            groups.push(json!({
                "name": name,
                "source": "profile",
                "profile": profile,
                "profileTitle": profile_title,
                "level": "simple",
                "offered": g.members.clone(),
                "binding": binding,
                "control": { "mode": mode },
                "now": now,
                "members": g.members.len(),
                "candidates": g.members.len(),
            }));
        }
        // One report per scripted group. The main page builds its list from
        // `strategies.keys` plus `groups`, so without this it shows
        // "此订阅没有运行中的脚本组" even with groups loaded.
        if let Some(map) = layer.get("strategies").and_then(|v| v.as_object()) {
            for (name, value) in map {
                let source = value.as_str().unwrap_or("");
                let (issue, empty) = match super::strategy::parse(source) {
                    Err(e) => (e, true),
                    Ok(_) => {
                        let members = group_members(&engine, name);
                        let empty = super::strategy::strategy_levels(source, name, &members)
                            .map(|levels| levels.iter().all(|l| l.is_empty()))
                            .unwrap_or(true);
                        (String::new(), empty)
                    }
                };
                let selected = engine.outbounds.groups.get(name).and_then(|g| g.selected())
                    .unwrap_or_default();
                strategies.insert(name.clone(), json!({
                    "source": "user",
                    "offered": engine.outbounds.groups.contains_key(name),
                    "issue": issue,
                    "empty": empty,
                    "selected": selected,
                }));
            }
        }
    }
    // A scenario is active only when the layer actually names one.
    let scenario_name = layer
        .get("scenario")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let scenario = scenario_name.map(|id| {
        let title = layer
            .get("scenarios")
            .and_then(|v| v.get(&id))
            .and_then(|v| v.get("title"))
            .and_then(|v| v.as_str())
            .unwrap_or(&id)
            .to_string();
        json!({ "id": id, "title": title, "source": "user", "groups": {} })
    });
    json!({
        "running": running,
        "mode": if running { "rule" } else { "stopped" },
        // The App gates every strategy editor behind this flag
        // (providers/routing.dart:131 canScriptGroupsProvider).
        "strategySupport": true,
        "strategies": strategies,
        "network": "",
        "groups": groups,
        "energy": { "level": "balanced" },
        "problems": [],
        "split": "",
        "library": layer
            .get("profiles")
            .and_then(|v| v.as_object())
            .map(|m| m.len() as u64)
            .unwrap_or(0)
            + layer
                .get("scenarios")
                .and_then(|v| v.as_object())
                .map(|m| m.len() as u64)
                .unwrap_or(0),
        "scenario": scenario,
        "tunnelMode": "rule",
        "reload": false,
    })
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
    let mut s = state().lock().unwrap();
    s.layer = args;
}

pub fn hints(args: &Value) -> Value {
    if let Some(v) = args.get("foreground").and_then(|v| v.as_bool()) {
        state().lock().unwrap().foreground = v;
    }
    Value::Bool(true)
}

pub fn explain(group: &str) -> Value {
    json!({
        "group": group,
        "profile": "",
        "decision": { "action": "hold", "target": "", "reason": { "code": "" } },
        "freshnessSeconds": 0,
    })
}

pub fn journal(_args: &Value) -> Value {
    Value::Array(Vec::new())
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
fn profile_info(id: &str, kind: &str, source: &str, text: &str) -> Value {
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
    json!({
        "id": id,
        "kind": kind,
        "title": scalar("title"),
        "description": scalar("description"),
        "level": scalar("level"),
        "source": source,
        "text": text,
        "l10n": Value::Object(l10n),
    })
}

pub fn profiles() -> Value {
    let layer = state().lock().unwrap().layer.clone();
    let mut out = Vec::new();

    // Built-in library, mirroring the Go kernel's embedded builtin/*.yaml and
    // builtin/scenarios/*.yaml. These give the App a non-empty library so the
    // "use scenario" toggle is enabled and route profiles resolve by id.
    for (name, text) in BUILTIN_PROFILES {
        out.push(profile_info(&format!("builtin/{}", name), "", "builtin", text));
    }
    for (name, text) in BUILTIN_SCENARIOS {
        out.push(profile_info(
            &format!("builtin/{}", name),
            "scenario",
            "builtin",
            text,
        ));
    }

    // User/subscription entries sent in the routing layer.
    for (key, kind) in [("scenarios", "scenario"), ("profiles", "")] {
        let Some(map) = layer.get(key).and_then(|v| v.as_object()) else {
            continue;
        };
        for (id, v) in map {
            let text = v.as_str().unwrap_or("");
            out.push(profile_info(id, kind, "user", text));
        }
    }
    Value::Array(out)
}

/// Apply a manual action to a group's selection. change/pin set the node and
/// switch the group to manual/pinned; auto/manual clear the override so the
/// engine falls back to its normal selection.
pub async fn action(args: Value) -> Value {
    let group = args.get("group").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let act = args.get("action").and_then(|v| v.as_str()).unwrap_or("hold").to_string();
    let node = args.get("node").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut target = String::new();
    match act.as_str() {
        "change" | "pin" => {
            if !node.is_empty() {
                state().lock().unwrap().pinned.insert(group.clone(), node.clone());
                state().lock().unwrap().modes.insert(group.clone(), act.clone());
                target = node.clone();
            }
        }
        "auto" | "manual" | "check" => {
            state().lock().unwrap().pinned.remove(&group);
            state().lock().unwrap().modes.insert(group.clone(), act.clone());
        }
        _ => {}
    }
    if let Some(engine) = crate::runtime_state::engine().await {
        if !target.is_empty() {
            engine.outbounds.set_selection(&group, &target);
        }
    }
    json!({
        "decision": {
            "action": if target.is_empty() { "hold" } else { "change" },
            "target": target,
            "reason": { "code": "" },
        }
    })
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
            // Parse the document and hand the editor a profile object. Without
            // `profile` the whole editor body is skipped by the App.
            match serde_yaml::from_str::<serde_yaml::Value>(&text) {
                Ok(_) => json!({
                    "profile": profile_document(&text),
                    "text": text,
                }),
                Err(e) => json!({ "errors": [{ "message": e.to_string() }] }),
            }
        }
        _ => json!({}),
    }
}

/// A cheap status for set_policy's immediate response; the full status is
/// fetched by the App's following rcxStatus call.
pub fn status_sync() -> Value {
    json!({ "running": true, "mode": "rule", "groups": [] })
}
