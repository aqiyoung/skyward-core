//! Scenario route injection at config-load time (D2 step e): a port
//! of Go `core/rcx_routes.go` — `parseRouted` / `injectRoutes` /
//! `routeMatches`.
//!
//! The scenario's routes go into the config's own rules, ahead of the
//! profile's rules, and a route with no fixed target gains a select
//! group holding every server. The parse is retried with the offending
//! route dropped whenever the injected config fails to parse; a
//! config that fails for its own reasons fails as it would without
//! routes.
//!
//! Differences from Go, all forced by this kernel's parser:
//! - The trial parse is `Config::from_str`, whose errors carry no
//!   `rules[N]` / `proxy group[N]` index, so the owner lookup almost
//!   never fires; the plain-config fallback still applies.
//! - The YAML tree is `serde_yaml::Value`, re-serialised for the trial
//!   parse (comments and anchors do not survive; the data does).

use std::collections::{BTreeMap, HashSet};

use super::rcx_decide::Reason;
use super::rcx_scenario::{parse_route_match, AppliedRoutes, Route, RouteMatch};

type Y = serde_yaml::Value;

/// Built-in targets mihomo adds to every config (rcx_routes.go:10).
const BUILTIN_TARGETS: &[&str] = &["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"];

fn route_invalid(route: &str, message: &str) -> Reason {
    Reason::new("route.invalid")
        .with("route", super::rcx_decide::ArgValue::Str(route.to_string()))
        .with("error", super::rcx_decide::ArgValue::Str(message.to_string()))
}

/// One parse attempt: the raw config with the routes that are still
/// in, and which route owns each injected rule and group.
struct RoutedConfig {
    text: String,
    rule_owners: Vec<String>,
    groups: Vec<String>,
}

/// Parse the config with the scenario's routes in front of its
/// rules. Returns the parsed config and what was applied; on failure
/// the applied routes are still recorded (Applied, with the offered
/// key) so the engine does not retry a config that cannot be built
/// (Go's `parseRouted` + the `loadSetupConfig` error branch).
pub fn parse_routed<F>(
    text: &str,
    routes: &[Route],
    key: &str,
    parse: F,
) -> Result<(crate::config::Config, AppliedRoutes), String>
where
    F: Fn(&str) -> Result<crate::config::Config, String>,
{
    let mut applied = AppliedRoutes {
        applied: true,
        key: key.to_string(),
        groups: Vec::new(),
        problems: BTreeMap::new(),
    };
    let mut dropped: HashSet<String> = HashSet::new();
    loop {
        let trial = inject_routes(text, routes, &dropped, &mut applied.problems);
        match parse(&trial.text) {
            Ok(cfg) => {
                applied.groups = trial.groups;
                return Ok((cfg, applied));
            }
            Err(e) => {
                let owner = trial.owner(&e);
                if owner.is_empty() {
                    if trial.groups.is_empty() && trial.rule_owners.is_empty() {
                        return Err(e);
                    }
                    for route in routes {
                        if !applied.problems.contains_key(&route.name) {
                            applied
                                .problems
                                .insert(route.name.clone(), route_invalid(&route.name, &e));
                        }
                    }
                    return match parse(text) {
                        Ok(cfg) => Ok((cfg, applied)),
                        Err(plain_err) => Err(plain_err),
                    };
                }
                dropped.insert(owner.clone());
                applied
                    .problems
                    .insert(owner.clone(), route_invalid(&owner, &e));
            }
        }
    }
}

impl RoutedConfig {
    /// Which injected route owns this parse error, if either error
    /// shape names one (rcx_routes.go:68-82).
    fn owner(&self, message: &str) -> String {
        if let Some(i) = parse_index(message, "rules[") {
            if let Some(name) = self.rule_owners.get(i) {
                return name.clone();
            }
        }
        if let Some(i) = parse_index(message, "proxy group[") {
            if let Ok(doc) = serde_yaml::from_str::<Y>(&self.text) {
                if let Some(groups) = doc
                    .get("proxy-groups")
                    .and_then(|v| v.as_sequence())
                    .map(|s| s.to_vec())
                {
                    if let Some(name) = groups
                        .get(i)
                        .and_then(|g| g.get("name"))
                        .and_then(|v| v.as_str())
                    {
                        if self.groups.iter().any(|g| g == name) {
                            return name.to_string();
                        }
                    }
                }
            }
        }
        String::new()
    }
}

/// The index in a `prefix[N]...` error, or None.
fn parse_index(message: &str, prefix: &str) -> Option<usize> {
    let rest = message.strip_prefix(prefix)?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() || !rest[digits.len()..].starts_with(']') {
        return None;
    }
    digits.parse().ok()
}

/// Inject the routes that are still in into a copy of the raw config
/// tree: route rules prepended, route select groups appended.
fn inject_routes(
    text: &str,
    routes: &[Route],
    dropped: &HashSet<String>,
    problems: &mut BTreeMap<String, Reason>,
) -> RoutedConfig {
    let mut out = RoutedConfig {
        text: text.to_string(),
        rule_owners: Vec::new(),
        groups: Vec::new(),
    };
    if routes.is_empty() {
        return out;
    }
    let Ok(mut doc) = serde_yaml::from_str::<Y>(text) else {
        return out;
    };
    let Some(map) = doc.as_mapping_mut() else {
        return out;
    };
    let mut taken: HashSet<String> = BUILTIN_TARGETS.iter().map(|s| s.to_string()).collect();
    for key in ["proxies", "proxy-groups"] {
        if let Some(seq) = map
            .get(&Y::String(key.to_string()))
            .and_then(|v| v.as_sequence())
        {
            for item in seq {
                if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                    taken.insert(name.to_string());
                }
            }
        }
    }
    let rule_providers: HashSet<String> = map
        .get(&Y::String("rule-providers".to_string()))
        .and_then(|v| v.as_mapping())
        .map(|m| {
            m.keys()
                .filter_map(|k| k.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let mut targets: HashSet<String> = taken.clone();
    for route in routes {
        if route.program.to.is_empty() && !dropped.contains(&route.name) && !taken.contains(&route.name) {
            targets.insert(route.name.clone());
        }
    }
    let mut rules: Vec<String> = Vec::new();
    let mut new_groups: Vec<Y> = Vec::new();
    for route in routes {
        if dropped.contains(&route.name) {
            continue;
        }
        let mut target = route.program.to.clone();
        if target.is_empty() && taken.contains(&route.name) {
            problems.insert(
                route.name.clone(),
                Reason::new("route.name-taken").with(
                    "route",
                    super::rcx_decide::ArgValue::Str(route.name.clone()),
                ),
            );
            continue;
        }
        if !target.is_empty() && !targets.contains(&target) {
            problems.insert(
                route.name.clone(),
                Reason::new("route.to-missing")
                    .with(
                        "route",
                        super::rcx_decide::ArgValue::Str(route.name.clone()),
                    )
                    .with(
                        "to",
                        super::rcx_decide::ArgValue::Str(target.clone()),
                    ),
            );
            continue;
        }
        let (matches, missing) = route_matches(route, &rule_providers);
        if let Some(missing) = missing {
            problems.insert(
                route.name.clone(),
                route_invalid(
                    &route.name,
                    &format!("rule set {} is not in the config", missing),
                ),
            );
            continue;
        }
        if target.is_empty() {
            target = route.name.clone();
            out.groups.push(route.name.clone());
            let mut group = serde_yaml::Mapping::new();
            group.insert(Y::String("name".to_string()), Y::String(route.name.clone()));
            group.insert(Y::String("type".to_string()), Y::String("select".to_string()));
            group.insert(Y::String("include-all".to_string()), Y::Bool(true));
            new_groups.push(Y::Mapping(group));
        }
        for m in matches {
            rules.push(m.rule(&target));
            out.rule_owners.push(route.name.clone());
        }
    }
    // Prepend the route rules; append the route groups.
    let rules_key = Y::String("rules".to_string());
    let mut old_rules: Vec<Y> = map
        .get(&rules_key)
        .and_then(|v| v.as_sequence())
        .map(|s| s.to_vec())
        .unwrap_or_default();
    let mut new_rules: Vec<Y> = rules.into_iter().map(Y::String).collect();
    new_rules.append(&mut old_rules);
    map.insert(rules_key, Y::Sequence(new_rules));
    if !new_groups.is_empty() {
        let groups_key = Y::String("proxy-groups".to_string());
        let mut old_groups: Vec<Y> = map
            .get(&groups_key)
            .and_then(|v| v.as_sequence())
            .map(|s| s.to_vec())
            .unwrap_or_default();
        old_groups.append(&mut new_groups);
        map.insert(groups_key, Y::Sequence(old_groups));
    }
    out.text = serde_yaml::to_string(&doc).unwrap_or_else(|_| text.to_string());
    out
}

/// The route's matches, re-parsed; a RULE-SET naming a provider the
/// config does not have drops the whole route (rcx_routes.go:155-165).
/// A match that fails to parse is skipped — validation already ran.
fn route_matches(route: &Route, providers: &HashSet<String>) -> (Vec<RouteMatch>, Option<String>) {
    let mut matches = Vec::new();
    for entry in &route.match_ {
        let Ok(m) = parse_route_match(entry) else {
            continue;
        };
        if m.type_ == "RULE-SET" && !providers.contains(&m.payload) {
            return (Vec::new(), Some(m.payload.clone()));
        }
        matches.push(m);
    }
    (matches, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mobile::rcx_scenario::Program;

    fn route(name: &str, match_: &[&str], to: &str) -> Route {
        Route {
            name: name.to_string(),
            description: String::new(),
            match_: match_.iter().map(|s| s.to_string()).collect(),
            program: Program {
                to: to.to_string(),
                ..Default::default()
            },
        }
    }

    const BASE: &str = r#"mode: rule
proxies:
  - name: n1
    type: vless
    server: 127.0.0.1
    port: 1234
    uuid: 00000000-0000-0000-0000-000000000000
proxy-groups:
  - name: Proxy
    type: select
    proxies: [n1, DIRECT]
rules:
  - MATCH,Proxy
"#;

    #[test]
    fn inject_prepends_rules_and_appends_group() {
        let routes = vec![route("yt", &["DOMAIN-SUFFIX,youtube.com"], "")];
        let mut problems = BTreeMap::new();
        let trial = inject_routes(BASE, &routes, &HashSet::new(), &mut problems);
        assert!(problems.is_empty());
        assert_eq!(trial.groups, vec!["yt".to_string()]);
        assert_eq!(trial.rule_owners, vec!["yt".to_string()]);
        let doc: Y = serde_yaml::from_str(&trial.text).unwrap();
        let rules: Vec<String> = doc["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(rules[0], "DOMAIN-SUFFIX,youtube.com,yt");
        assert_eq!(rules[1], "MATCH,Proxy");
        let groups = doc["proxy-groups"].as_sequence().unwrap();
        let last = groups.last().unwrap();
        assert_eq!(last["name"].as_str(), Some("yt"));
        assert_eq!(last["type"].as_str(), Some("select"));
        assert_eq!(last["include-all"].as_bool(), Some(true));
    }

    #[test]
    fn inject_reports_name_taken_and_to_missing() {
        let routes = vec![
            route("Proxy", &["DOMAIN,example.com"], ""),
            route("ghost", &["DOMAIN,example.com"], "NoSuchGroup"),
        ];
        let mut problems = BTreeMap::new();
        let trial = inject_routes(BASE, &routes, &HashSet::new(), &mut problems);
        assert!(trial.groups.is_empty());
        assert_eq!(
            problems.get("Proxy").map(|r| r.code.as_str()),
            Some("route.name-taken")
        );
        assert_eq!(
            problems.get("ghost").map(|r| r.code.as_str()),
            Some("route.to-missing")
        );
    }

    #[test]
    fn inject_reports_missing_rule_set() {
        let routes = vec![route("rs", &["RULE-SET,geoip-private"], "")];
        let mut problems = BTreeMap::new();
        let trial = inject_routes(BASE, &routes, &HashSet::new(), &mut problems);
        assert!(trial.groups.is_empty());
        assert_eq!(
            problems.get("rs").map(|r| r.code.as_str()),
            Some("route.invalid")
        );
    }

    #[test]
    fn parse_routed_returns_plain_error_when_nothing_injected() {
        let routes = vec![route("yt", &["DOMAIN-SUFFIX,youtube.com"], "")];
        let err = parse_routed("mode: rule\nproxies: [", &routes, "abc", |t| {
            crate::config::Config::from_str(t).map_err(|e| e.to_string())
        })
        .unwrap_err();
        assert!(!err.is_empty());
    }

    #[test]
    fn parse_routed_applies_routes_to_a_good_config() {
        let routes = vec![route("yt", &["DOMAIN-SUFFIX,youtube.com"], "")];
        let (cfg, applied) = parse_routed(BASE, &routes, "abc", |t| {
            crate::config::Config::from_str(t).map_err(|e| e.to_string())
        })
        .unwrap();
        assert!(applied.applied);
        assert_eq!(applied.key, "abc");
        assert_eq!(applied.groups, vec!["yt".to_string()]);
        assert_eq!(cfg.rules[0], "DOMAIN-SUFFIX,youtube.com,yt");
        assert!(cfg.proxy_groups.iter().any(|g| g.name == "yt"));
        assert!(cfg.proxy_groups.iter().find(|g| g.name == "yt").unwrap().include_all);
    }
}
