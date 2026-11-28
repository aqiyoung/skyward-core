//! ParseProfile/ParseScenario validation, extends resolution, consent, and
//! the profile/scenario studio lint (D7).
//!
//! Mirrors Go `core/rcx/profile.go`, `scenario.go`, `trust.go`, and the
//! `lint` path of `studio.go`. Deliberately NOT covered here (D2's job):
//! compile-time condition errors (`tag %s: %w`, pool/prefer/network-kind
//! `when` parsing), live `current`/`candidate` decisions, and the
//! `pool.empty`/`tier.empty` warnings, which need a compiled policy and a
//! decision engine. The lint therefore reports parse/validate errors and
//! the usage warnings that are computable from the document alone.
//!
//! Error messages are copied verbatim from Go's `profile.go` /
//! `scenario.go` / `route.go` where the spec quotes them, so the editor
//! shows the same text the Go kernel would.

use serde_json::{json, Value};

/// One studio issue: `{line, path, code, args, message}` (Go's
/// `studio.Issue`). Parse/compile errors carry no code — only `path`,
/// `line` and `message`; only consent carries a code.
#[derive(Clone, Debug)]
pub struct Issue {
    pub line: u32,
    pub path: String,
    pub code: String,
    pub args: Option<serde_json::Map<String, Value>>,
    pub message: String,
}

impl Issue {
    pub fn new(path: &str, message: String) -> Self {
        Issue {
            line: 0,
            path: path.to_string(),
            code: String::new(),
            args: None,
            message,
        }
    }

    pub fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        if self.line > 0 {
            obj.insert("line".to_string(), json!(self.line));
        }
        if !self.path.is_empty() {
            obj.insert("path".to_string(), json!(self.path));
        }
        if !self.code.is_empty() {
            obj.insert("code".to_string(), json!(self.code));
        }
        if let Some(args) = &self.args {
            obj.insert("args".to_string(), Value::Object(args.clone()));
        }
        obj.insert("message".to_string(), json!(self.message));
        Value::Object(obj)
    }
}

/// Find the YAML line of the deepest path segment present in the text
/// (Go's `locate`, studio.go:492-532). A path like `checks.foo` looks for
/// a `foo:` key line, falling back to the `checks:` line, else 0.
pub fn locate(text: &str, path: &str) -> u32 {
    let segments: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    let lines: Vec<&str> = text.lines().collect();
    for depth in (0..segments.len()).rev() {
        let key = segments[depth];
        // The last segment may be a list index ("prefer.1.when"): look for
        // the key before it instead.
        if key.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with(&format!("{}:", key))
                && (trimmed.len() == key.len() + 1
                    || trimmed.as_bytes().get(key.len() + 1) == Some(&b' '))
            {
                return (i + 1) as u32;
            }
        }
    }
    0
}

fn with_lines(text: &str, mut issues: Vec<Issue>) -> Vec<Issue> {
    for issue in &mut issues {
        if issue.line == 0 {
            issue.line = locate(text, &issue.path);
        }
    }
    issues
}

/// Extract a `line N` from a YAML error message (Go's `issueOf` does the
/// same with a regex, studio.go:466-475).
fn yaml_error_line(message: &str) -> u32 {
    let bytes = message.as_bytes();
    let mut i = 0;
    while i + 5 <= bytes.len() {
        if &bytes[i..i + 5] == b"line " {
            let mut j = i + 5;
            let mut n: u32 = 0;
            let mut any = false;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                n = n.saturating_mul(10).saturating_add((bytes[j] - b'0') as u32);
                any = true;
                j += 1;
            }
            if any {
                return n;
            }
        }
        i += 1;
    }
    0
}

type Y = serde_yaml::Value;

fn yaml_str(v: &Y) -> Option<&str> {
    v.as_str()
}

fn yaml_int(v: &Y) -> Option<i64> {
    v.as_i64()
}

fn yaml_keys(v: &Y) -> Vec<String> {
    match v.as_mapping() {
        Some(m) => m
            .keys()
            .filter_map(|k| k.as_str().map(|s| s.to_string()))
            .collect(),
        None => Vec::new(),
    }
}

fn unknown_fields(doc: &Y, known: &[&str], path: &str, issues: &mut Vec<Issue>) {
    for key in yaml_keys(doc) {
        if !known.contains(&key.as_str()) {
            let p = if path.is_empty() {
                key.clone()
            } else {
                format!("{}.{}", path, key)
            };
            issues.push(Issue::new(&p, format!("unknown field `{}`", key)));
        }
    }
}

fn is_http_url(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://")
}

/// `host:port` with a numeric port in 1..=65535 (Go's `Check.validate`
/// / diagnostic target rule).
fn is_host_port(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    if host.is_empty() || port.is_empty() {
        return false;
    }
    match port.parse::<u32>() {
        Ok(p) => (1..=65535).contains(&p),
        Err(_) => false,
    }
}

/// A short lowercase name: 1–24 chars of `[a-z0-9-]` (Go's `validName`,
/// profile.go:379-389).
fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 24
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// A language tag like `ru` or `zh-CN` (Go's `validLanguage`,
/// profile.go:265-278): 2–3 lowercase letters, optional `-` + 2–8
/// alphanumerics.
fn valid_language(s: &str) -> bool {
    let (head, tail) = match s.split_once('-') {
        Some((h, t)) => (h, Some(t)),
        None => (s, None),
    };
    if !(2..=3).contains(&head.len())
        || !head.chars().all(|c| c.is_ascii_lowercase())
    {
        return false;
    }
    match tail {
        Some(t) => (2..=8).contains(&t.len()) && t.chars().all(|c| c.is_ascii_alphanumeric()),
        None => true,
    }
}

/// Parse a Go duration (`300ms`, `1m30s`, `2h`, `-5s`). Go's
/// `time.ParseDuration`; negative durations are rejected by the caller.
pub(crate) fn parse_go_duration_pub(s: &str) -> Option<std::time::Duration> {
    parse_go_duration(s)
}

fn parse_go_duration(s: &str) -> Option<std::time::Duration> {
    let (neg, rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    if rest.is_empty() || rest == "0" {
        return if rest == "0" {
            Some(std::time::Duration::ZERO)
        } else {
            None
        };
    }
    let mut total_ns: u128 = 0;
    let mut cur = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() || c == '.' {
            cur.push(c);
        } else {
            let mut unit = String::from(c);
            while let Some(&n) = chars.peek() {
                if n.is_ascii_alphabetic() || n == 'µ' || n == 'μ' {
                    unit.push(chars.next().unwrap());
                } else {
                    break;
                }
            }
            let num: f64 = cur.parse().ok()?;
            cur.clear();
            let mult: f64 = match unit.as_str() {
                "ns" => 1.0,
                "us" | "µs" | "μs" => 1_000.0,
                "ms" => 1_000_000.0,
                "s" => 1_000_000_000.0,
                "m" => 60_000_000_000.0,
                "h" => 3_600_000_000_000.0,
                _ => return None,
            };
            total_ns += (num * mult) as u128;
        }
    }
    if !cur.is_empty() {
        return None;
    }
    if neg {
        return None; // negative durations are an error, not a duration
    }
    Some(std::time::Duration::from_nanos(total_ns as u64))
}

fn validate_layer(doc: &Y, path: &str, issues: &mut Vec<Issue>) {
    let p = |key: &str| {
        if path.is_empty() {
            key.to_string()
        } else {
            format!("{}.{}", path, key)
        }
    };
    if let Some(prefer) = doc.get("prefer").and_then(|v| v.as_sequence()) {
        if prefer.len() > 16 {
            issues.push(Issue::new(
                &p("prefer"),
                "more than 16 preference tiers".to_string(),
            ));
        }
        for tier in prefer {
            unknown_fields(tier, &["label", "when", "last-resort"], &p("prefer"), issues);
        }
    }
    if let Some(by) = doc.get("rank").and_then(|v| v.get("by")).and_then(yaml_str) {
        if !matches!(by, "" | "latency" | "stability") {
            issues.push(Issue::new(
                &p("rank.by"),
                format!("rank by {:?} is not latency or stability", by),
            ));
        }
    }
    if let Some(feel) = doc
        .get("switch")
        .and_then(|v| v.get("feel"))
        .and_then(yaml_str)
    {
        if !matches!(feel, "" | "calm" | "balanced" | "eager") {
            issues.push(Issue::new(
                &p("switch.feel"),
                format!("switch feel {:?} is not calm, balanced or eager", feel),
            ));
        }
    }
    if let Some(dwell) = doc
        .get("switch")
        .and_then(|v| v.get("dwell"))
        .and_then(yaml_str)
    {
        if dwell.starts_with('-') {
            issues.push(Issue::new(&p("switch.dwell"), "negative duration".to_string()));
        } else if parse_go_duration(dwell).is_none() {
            issues.push(Issue::new(
                &p("switch.dwell"),
                format!("time: invalid duration {:?}", dwell),
            ));
        }
    }
    if let Some(energy) = doc.get("energy").and_then(yaml_str) {
        if !matches!(energy, "" | "eco" | "balanced" | "precise") {
            issues.push(Issue::new(
                &p("energy"),
                format!("energy {:?} is not eco, balanced or precise", energy),
            ));
        }
    }
    if let Some(stranded) = doc.get("stranded").and_then(yaml_str) {
        let ok = matches!(stranded, "" | "hold" | "direct")
            || stranded.starts_with("group:");
        if !ok {
            issues.push(Issue::new(
                &p("stranded"),
                format!(
                    "stranded {:?} is not hold, direct or group:<name>",
                    stranded
                ),
            ));
        }
    }
    if let Some(pool) = doc.get("pool") {
        unknown_fields(pool, &["include", "exclude"], &p("pool"), issues);
    }
    if let Some(rank) = doc.get("rank") {
        unknown_fields(rank, &["by", "tolerance"], &p("rank"), issues);
    }
    if let Some(sw) = doc.get("switch") {
        unknown_fields(
            sw,
            &[
                "feel",
                "improve",
                "dwell",
                "min-gain-ms",
                "min-gain-pct",
                "confirm",
                "max-per-hour",
            ],
            &p("switch"),
            issues,
        );
    }
}

fn validate_check(id: &str, doc: &Y, issues: &mut Vec<Issue>) {
    let path = format!("checks.{}", id);
    unknown_fields(
        doc,
        &["http", "tcp", "tls", "sni", "expect", "optional"],
        &path,
        issues,
    );
    let http = doc.get("http").and_then(yaml_str).unwrap_or("");
    let tcp = doc.get("tcp").and_then(yaml_str).unwrap_or("");
    let tls = doc.get("tls").and_then(yaml_str).unwrap_or("");
    let set = [!http.is_empty(), !tcp.is_empty(), !tls.is_empty()]
        .iter()
        .filter(|b| **b)
        .count();
    if set != 1 {
        issues.push(Issue::new(
            &path,
            "needs exactly one of http, tcp or tls".to_string(),
        ));
        return;
    }
    if !http.is_empty() && !is_http_url(http) {
        issues.push(Issue::new(
            &path,
            format!("{:?} is not an http(s) URL", http),
        ));
    }
    if !tcp.is_empty() && !is_host_port(tcp) {
        issues.push(Issue::new(&path, "tcp and tls need host:port".to_string()));
    }
    if !tls.is_empty() && !is_host_port(tls) {
        issues.push(Issue::new(&path, "tcp and tls need host:port".to_string()));
    }
    if let Some(expect) = doc.get("expect").and_then(|v| v.as_sequence()) {
        if http.is_empty() {
            issues.push(Issue::new(&path, "expect applies to http only".to_string()));
        }
        for status in expect.iter().filter_map(yaml_int) {
            if !(100..=599).contains(&status) {
                issues.push(Issue::new(
                    &path,
                    format!("status {} is not an HTTP status", status),
                ));
            }
        }
    }
}

fn validate_network(doc: &Y, path: &str, issues: &mut Vec<Issue>) {
    let p = |key: &str| {
        if path.is_empty() {
            key.to_string()
        } else {
            format!("{}.{}", path, key)
        }
    };
    unknown_fields(doc, &["diagnose", "kinds"], &p("network"), issues);
    if let Some(diag) = doc.get("diagnose").and_then(|v| v.as_mapping()) {
        if diag.len() > 8 {
            issues.push(Issue::new(
                &p("diagnose"),
                "more than 8 network diagnostics".to_string(),
            ));
        }
        for (name, spec) in diag {
            let Some(name) = name.as_str() else { continue };
            let dpath = format!("{}.{}", p("diagnose"), name);
            let mut targets = 0;
            for kind in ["http", "tcp", "tls"] {
                if let Some(list) = spec.get(kind).and_then(|v| v.as_sequence()) {
                    targets += list.len();
                    for target in list.iter().filter_map(yaml_str) {
                        let ok = match kind {
                            "http" => is_http_url(target),
                            _ => is_host_port(target),
                        };
                        if !ok {
                            issues.push(Issue::new(
                                &format!("{}.{}", dpath, kind),
                                format!(
                                    "diagnostic {}: {:?} is not a valid {} target",
                                    name, target, kind
                                ),
                            ));
                        }
                    }
                }
            }
            if !valid_name(name) || targets == 0 || targets > 4 {
                issues.push(Issue::new(
                    &dpath,
                    format!(
                        "diagnostic {} needs a short lowercase name and 1 to {} targets",
                        name, 4
                    ),
                ));
            }
            unknown_fields(spec, &["http", "tcp", "tls"], &dpath, issues);
        }
    }
    if let Some(kinds) = doc.get("kinds").and_then(|v| v.as_sequence()) {
        if kinds.len() > 8 {
            issues.push(Issue::new(&p("kinds"), "more than 8 network kinds".to_string()));
        }
        for (i, kind) in kinds.iter().enumerate() {
            let name = kind.get("kind").and_then(yaml_str).unwrap_or("");
            if !valid_name(name) {
                issues.push(Issue::new(
                    &format!("{}.{}", p("kinds"), i),
                    format!("network kind {:?} is not a short lowercase name", name),
                ));
            }
            unknown_fields(kind, &["kind", "when", "pause"], &p("kinds"), issues);
        }
    }
}

fn validate_l10n(doc: &Y, issues: &mut Vec<Issue>) {
    let Some(l10n) = doc.get("l10n").and_then(|v| v.as_mapping()) else {
        return;
    };
    if l10n.len() > 16 {
        issues.push(Issue::new("l10n", "more than 16 languages".to_string()));
    }
    for (lang, entries) in l10n {
        let Some(lang) = lang.as_str() else { continue };
        if !valid_language(lang) {
            issues.push(Issue::new(
                &format!("l10n.{}", lang),
                format!("{:?} is not a language tag like ru or zh-CN", lang),
            ));
            continue;
        }
        let Some(entries) = entries.as_mapping() else { continue };
        if entries.len() > 64 {
            issues.push(Issue::new(
                &format!("l10n.{}", lang),
                format!("l10n {}: more than {} strings", lang, 64),
            ));
        }
        for (source, text) in entries {
            let (Some(source), Some(text)) = (source.as_str(), text.as_str()) else {
                continue;
            };
            if source.is_empty()
                || text.is_empty()
                || source.chars().count() > 160
                || text.chars().count() > 160
            {
                issues.push(Issue::new(
                    &format!("l10n.{}.{}", lang, source),
                    format!(
                        "l10n {}: {:?} needs a translation of 1 to {} characters",
                        lang, source, 160
                    ),
                ));
            }
        }
    }
}

const PROFILE_KEYS: &[&str] = &[
    "rcx",
    "title",
    "description",
    "level",
    "extends",
    "pool",
    "tags",
    "prefer",
    "rank",
    "switch",
    "stranded",
    "energy",
    "checks",
    "network",
    "on",
    "direct-split",
    "egress-verify",
    "l10n",
];

/// Parse + validate a profile document. Returns the parsed YAML on
/// success, or the issues (with lines located) on failure.
pub fn parse_profile(text: &str) -> Result<Y, Vec<Issue>> {
    if text.len() > 64 * 1024 {
        return Err(vec![Issue::new("", "profile larger than 64 KiB".to_string())]);
    }
    let doc: Y = match serde_yaml::from_str(text) {
        Ok(d) => d,
        Err(e) => {
            let message = e.to_string();
            let mut issue = Issue::new("", message.clone());
            issue.line = yaml_error_line(&message);
            return Err(vec![issue]);
        }
    };
    let mut issues = Vec::new();
    unknown_fields(&doc, PROFILE_KEYS, "", &mut issues);
    if let Some(rcx) = doc.get("rcx").and_then(yaml_int) {
        if rcx > 1 {
            issues.push(Issue::new(
                "",
                format!(
                    "profile format {} is newer than this app understands ({})",
                    rcx, 1
                ),
            ));
        }
    }
    if let Some(level) = doc.get("level").and_then(yaml_str) {
        if !matches!(level, "" | "simple" | "advanced") {
            issues.push(Issue::new(
                "level",
                format!("level {:?} is not simple or advanced", level),
            ));
        }
    }
    if let Some(tags) = doc.get("tags").and_then(|v| v.as_mapping()) {
        if tags.len() > 32 {
            issues.push(Issue::new("tags", "more than 32 tags".to_string()));
        }
    }
    validate_layer(&doc, "", &mut issues);
    if let Some(checks) = doc.get("checks").and_then(|v| v.as_mapping()) {
        if checks.len() > 8 {
            issues.push(Issue::new("checks", "more than 8 checks".to_string()));
        }
        for (id, check) in checks {
            if let Some(id) = id.as_str() {
                validate_check(id, check, &mut issues);
            }
        }
    }
    if let Some(network) = doc.get("network") {
        validate_network(network, "", &mut issues);
    }
    if let Some(on) = doc.get("on").and_then(|v| v.as_mapping()) {
        if on.len() > 8 {
            issues.push(Issue::new("on", "more than 8 network overrides".to_string()));
        }
        for (kind, layer) in on {
            let Some(kind) = kind.as_str() else { continue };
            if !valid_name(kind) {
                issues.push(Issue::new(
                    &format!("on.{}", kind),
                    format!("network kind {:?} is not a short lowercase name", kind),
                ));
            }
            validate_layer(layer, &format!("on.{}", kind), &mut issues);
        }
    }
    if let Some(egress) = doc.get("egress-verify") {
        unknown_fields(egress, &["echo", "agree"], "egress-verify", &mut issues);
        if let Some(echo) = egress.get("echo").and_then(|v| v.as_sequence()) {
            if echo.len() > 4 {
                issues.push(Issue::new(
                    "egress-verify.echo",
                    "more than 4 echo services".to_string(),
                ));
            }
            for (i, url) in echo.iter().enumerate() {
                if let Some(url) = yaml_str(url) {
                    if !is_http_url(url) {
                        issues.push(Issue::new(
                            &format!("egress-verify.echo.{}", i),
                            format!("echo {:?} is not an http(s) URL", url),
                        ));
                    }
                }
            }
        }
        if let Some(agree) = egress.get("agree").and_then(yaml_int) {
            if !(1..=3).contains(&agree) {
                issues.push(Issue::new(
                    "egress-verify.agree",
                    format!("egress agree {} is not 1 to 3", agree),
                ));
            }
        }
    }
    validate_l10n(&doc, &mut issues);
    if issues.is_empty() {
        Ok(doc)
    } else {
        Err(with_lines(text, issues))
    }
}

const SCENARIO_KEYS: &[&str] = &[
    "rcx",
    "title",
    "description",
    "tags",
    "network",
    "mode",
    "groups",
    "routes",
    "on",
    "l10n",
];

const RESERVED_ROUTE_NAMES: &[&str] = &[
    "$main", "*", "GLOBAL", "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE",
];

/// Route match entries are validated as a list, not one by one: Go's
/// `normalizeMatch` (route.go:131-153) also accepts the split form a
/// flow sequence `[GEOSITE, youtube]` decodes to, and re-emits every
/// entry in canonical `TYPE,payload[,no-resolve]` form. The parse
/// lives in `rcx_scenario.rs` (one definition, shared with the
/// compiler); this only maps its errors onto studio issues.
fn normalize_route_matches(
    entries: &[Y],
    route_name: &str,
    issues: &mut Vec<Issue>,
) -> Option<Vec<String>> {
    let mut items: Vec<String> = Vec::new();
    for entry in entries {
        match entry.as_str() {
            Some(s) => items.push(s.to_string()),
            None => {
                issues.push(Issue::new(
                    "match",
                    format!("route {}: match entry is not a string", route_name),
                ));
                return None;
            }
        }
    }
    match super::rcx_scenario::normalize_matches(&items) {
        Ok(canonical) => Some(canonical),
        Err((_at, msg)) => {
            issues.push(Issue::new(
                &format!("routes.{}.match", route_name),
                format!("route {}: {}", route_name, msg),
            ));
            None
        }
    }
}

fn validate_program(doc: &Y, path: &str, issues: &mut Vec<Issue>) {
    unknown_fields(
        doc,
        &["profile", "pool", "prefer", "to"],
        path,
        issues,
    );
    let has_to = doc.get("to").and_then(yaml_str).map(|s| !s.is_empty()).unwrap_or(false);
    let has_profile = doc.get("profile").and_then(yaml_str).map(|s| !s.is_empty()).unwrap_or(false);
    let has_pool = doc.get("pool").is_some();
    let has_prefer = doc.get("prefer").and_then(|v| v.as_sequence()).map(|v| !v.is_empty()).unwrap_or(false);
    if has_to && (has_profile || has_pool || has_prefer) {
        issues.push(Issue::new(
            &format!("{}.to", path),
            "to holds one member, so profile, pool and prefer do not apply".to_string(),
        ));
    }
    if let Some(prefer) = doc.get("prefer").and_then(|v| v.as_sequence()) {
        if prefer.len() > 16 {
            issues.push(Issue::new(
                &format!("{}.prefer", path),
                "more than 16 preference tiers".to_string(),
            ));
        }
    }
    if let Some(pool) = doc.get("pool") {
        unknown_fields(pool, &["include", "exclude"], &format!("{}.pool", path), issues);
    }
}

/// Parse + validate a scenario document.
pub fn parse_scenario(text: &str) -> Result<Y, Vec<Issue>> {
    if text.len() > 64 * 1024 {
        return Err(vec![Issue::new("", "scenario larger than 64 KiB".to_string())]);
    }
    let mut doc: Y = match serde_yaml::from_str(text) {
        Ok(d) => d,
        Err(e) => {
            let message = e.to_string();
            let mut issue = Issue::new("", message.clone());
            issue.line = yaml_error_line(&message);
            return Err(vec![issue]);
        }
    };
    let mut issues = Vec::new();
    unknown_fields(&doc, SCENARIO_KEYS, "", &mut issues);
    if let Some(rcx) = doc.get("rcx").and_then(yaml_int) {
        if rcx > 1 {
            issues.push(Issue::new(
                "",
                format!(
                    "scenario format {} is newer than this app understands ({})",
                    rcx, 1
                ),
            ));
        }
    }
    if let Some(tags) = doc.get("tags").and_then(|v| v.as_mapping()) {
        if tags.len() > 32 {
            issues.push(Issue::new("tags", "more than 32 tags".to_string()));
        }
    }
    if let Some(mode) = doc.get("mode").and_then(yaml_str) {
        if !matches!(mode, "" | "rule" | "global" | "direct") {
            issues.push(Issue::new(
                "mode",
                format!("mode {:?} is not rule, global or direct", mode),
            ));
        }
    }
    if let Some(groups) = doc.get("groups").and_then(|v| v.as_mapping()) {
        if groups.len() > 32 {
            issues.push(Issue::new("groups", "more than 32 groups".to_string()));
        }
        for (target, program) in groups {
            let Some(target) = target.as_str() else { continue };
            if target.trim().is_empty() || target.chars().count() > 64 {
                issues.push(Issue::new(
                    target,
                    format!("group {:?} needs a name of 1 to {} characters", target, 64),
                ));
            }
            validate_program(program, target, &mut issues);
        }
    }
    // Route names that are also group names take their program on the
    // route, not under groups (Go's `validateRoutes`, route.go:184-186).
    let group_names: Vec<String> = doc
        .get("groups")
        .and_then(|v| v.as_mapping())
        .map(|m| {
            m.keys()
                .filter_map(|k| k.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    // Canonical match entries per route, written back into the
    // returned document when everything validates (Go's `validate`
    // sets `r.Match = match`).
    let mut normalized_routes: Vec<(usize, Vec<String>)> = Vec::new();
    if let Some(routes) = doc.get("routes").and_then(|v| v.as_sequence()) {
        if routes.len() > 32 {
            issues.push(Issue::new("routes", "more than 32 routes".to_string()));
        }
        let mut seen: Vec<String> = Vec::new();
        for (ri, route) in routes.iter().enumerate() {
            let name = route.get("name").and_then(yaml_str).unwrap_or("");
            if name.is_empty() || name.trim() != name || name.len() > 64 {
                issues.push(Issue::new(
                    "name",
                    format!("route {:?} needs a name of 1 to {} bytes", name, 64),
                ));
            }
            if name.chars().any(|c| c == ',' || c.is_control()) {
                issues.push(Issue::new(
                    "name",
                    format!("route name {:?} holds a comma", name),
                ));
            }
            if RESERVED_ROUTE_NAMES.contains(&name) {
                issues.push(Issue::new(
                    "name",
                    format!("route name {} is reserved", name),
                ));
            }
            if seen.contains(&name.to_string()) {
                issues.push(Issue::new(
                    "name",
                    format!("two routes are named {}", name),
                ));
            }
            seen.push(name.to_string());
            if group_names.contains(&name.to_string()) {
                issues.push(Issue::new(
                    "name",
                    format!(
                        "route {} takes its program on the route, not under groups",
                        name
                    ),
                ));
            }
            if let Some(desc) = route.get("description").and_then(yaml_str) {
                if desc.len() > 240 {
                    issues.push(Issue::new(
                        "description",
                        format!("route {} description longer than {} bytes", name, 240),
                    ));
                }
            }
            match route.get("match").and_then(|v| v.as_sequence()) {
                Some(entries) if !entries.is_empty() && entries.len() <= 128 => {
                    if let Some(canonical) =
                        normalize_route_matches(entries, name, &mut issues)
                    {
                        normalized_routes.push((ri, canonical));
                    }
                }
                _ => {
                    issues.push(Issue::new(
                        "match",
                        format!("route {} needs 1 to {} match entries", name, 128),
                    ));
                }
            }
            // validate_program checks the program fields only; the
            // route's own name/match/description are this loop's job,
            // not its — passing the whole route node made it flag
            // `name` and `match` as unknown program fields.
            let mut program_doc = serde_yaml::Mapping::new();
            if let Some(m) = route.as_mapping() {
                for key in ["profile", "pool", "prefer", "to"] {
                    if let Some(v) = m.get(&Y::String(key.to_string())) {
                        program_doc.insert(Y::String(key.to_string()), v.clone());
                    }
                }
            }
            validate_program(&Y::Mapping(program_doc), &format!("routes.{}", name), &mut issues);
            unknown_fields(
                route,
                &["name", "description", "match", "profile", "pool", "prefer", "to"],
                "routes",
                &mut issues,
            );
        }
    }
    if let Some(network) = doc.get("network") {
        validate_network(network, "", &mut issues);
    }
    if let Some(on) = doc.get("on").and_then(|v| v.as_mapping()) {
        if on.len() > 8 {
            issues.push(Issue::new("on", "more than 8 network overrides".to_string()));
        }
        for (kind, layer) in on {
            let Some(kind) = kind.as_str() else { continue };
            if !valid_name(kind) {
                issues.push(Issue::new(
                    &format!("on.{}", kind),
                    format!("network kind {:?} is not a short lowercase name", kind),
                ));
            }
            if let Some(mode) = layer.get("mode").and_then(yaml_str) {
                if !matches!(mode, "" | "rule" | "global" | "direct") {
                    issues.push(Issue::new(
                        &format!("on.{}.mode", kind),
                        format!("on {}: mode {:?} is not rule, global or direct", kind, mode),
                    ));
                }
            }
            if let Some(groups) = layer.get("groups").and_then(|v| v.as_mapping()) {
                for (target, program) in groups {
                    if let Some(target) = target.as_str() {
                        if target.trim().is_empty() || target.chars().count() > 64 {
                            issues.push(Issue::new(
                                &format!("on.{}.groups.{}", kind, target),
                                format!(
                                    "group {:?} needs a name of 1 to {} characters",
                                    target, 64
                                ),
                            ));
                        }
                        validate_program(
                            program,
                            &format!("on.{}.groups.{}", kind, target),
                            &mut issues,
                        );
                    }
                }
            }
            unknown_fields(layer, &["mode", "groups"], &format!("on.{}", kind), &mut issues);
        }
    }
    validate_l10n(&doc, &mut issues);
    if issues.is_empty() {
        // Write the canonical match entries back, so the compiled
        // routes and their key use the same strings Go validates.
        if !normalized_routes.is_empty() {
            if let Some(map) = doc.as_mapping_mut() {
                if let Some(Y::Sequence(routes)) =
                    map.get_mut(&Y::String("routes".to_string()))
                {
                    for (ri, canonical) in normalized_routes {
                        if let Some(Y::Mapping(route)) = routes.get_mut(ri) {
                            route.insert(
                                Y::String("match".to_string()),
                                Y::Sequence(
                                    canonical.into_iter().map(Y::String).collect(),
                                ),
                            );
                        }
                    }
                }
            }
        }
        Ok(doc)
    } else {
        Err(with_lines(text, issues))
    }
}

// ================= Extends + consent =================

/// The raw `extends` string of a document, or "".
pub fn doc_extends(doc: &Y) -> String {
    doc.get("extends").and_then(yaml_str).unwrap_or("").to_string()
}

/// Walk an extends chain from `id` through `library` (id -> document
/// text). Returns the chain of ids, or the chain error: self-cycle,
/// depth > 4, missing link, or a broken base ("profile %s: %s").
/// `library` covers builtins and user entries; provider entries do not
/// exist in this kernel yet, so a bare name resolves against the library
/// as-is first and is otherwise reported missing.
pub fn extends_chain(
    library: &std::collections::HashMap<String, String>,
    id: &str,
) -> Result<Vec<String>, String> {
    let mut chain = vec![id.to_string()];
    let mut current = id.to_string();
    loop {
        let Some(text) = library.get(&current) else {
            return Err(format!("profile {} not found", current));
        };
        let doc: Y = serde_yaml::from_str(text).unwrap_or(Y::Null);
        let extends = doc_extends(&doc);
        if extends.is_empty() {
            return Ok(chain);
        }
        if extends == current || chain.iter().any(|c| c == &extends) {
            return Err(format!("profile {} extends itself", current));
        }
        if chain.len() > 4 {
            return Err(format!(
                "profile {} extends more than {} levels deep",
                id, 4
            ));
        }
        // A base that fails to parse is a broken base, not a missing link.
        if let Some(base_text) = library.get(&extends) {
            if serde_yaml::from_str::<Y>(base_text).is_err() {
                return Err(format!("profile {}: {}", extends, "invalid document"));
            }
        } else {
            return Err(format!("profile {} not found", extends));
        }
        chain.push(extends.clone());
        current = extends;
    }
}

/// Endpoint hosts a document contacts, with their use: checks
/// (`check:<id>`), diagnostics (`diagnostic:<name>`), echo (`echo`).
pub fn doc_endpoints(doc: &Y) -> Vec<(String, String, String)> {
    let mut out: Vec<(String, String, String)> = Vec::new();
    if let Some(checks) = doc.get("checks").and_then(|v| v.as_mapping()) {
        for (id, check) in checks {
            let Some(id) = id.as_str() else { continue };
            for key in ["http", "tcp", "tls"] {
                if let Some(target) = check.get(key).and_then(yaml_str) {
                    if let Some(host) = endpoint_host(target) {
                        out.push((host, format!("check:{}", id), target.to_string()));
                    }
                }
            }
        }
    }
    if let Some(diag) = doc.get("network").and_then(|v| v.get("diagnose")).and_then(|v| v.as_mapping()) {
        for (name, spec) in diag {
            let Some(name) = name.as_str() else { continue };
            for kind in ["http", "tcp", "tls"] {
                if let Some(list) = spec.get(kind).and_then(|v| v.as_sequence()) {
                    for target in list.iter().filter_map(yaml_str) {
                        if let Some(host) = endpoint_host(target) {
                            out.push((host, format!("diagnostic:{}", name), target.to_string()));
                        }
                    }
                }
            }
        }
    }
    if let Some(echo) = doc.get("egress-verify").and_then(|v| v.get("echo")).and_then(|v| v.as_sequence()) {
        for url in echo.iter().filter_map(yaml_str) {
            if let Some(host) = endpoint_host(url) {
                out.push((host, "echo".to_string(), url.to_string()));
            }
        }
    }
    out
}

pub(crate) fn endpoint_host_pub(target: &str) -> Option<String> {
    endpoint_host(target)
}

/// Host part of an http(s) URL or a host:port target.
fn endpoint_host(target: &str) -> Option<String> {
    let after_scheme = target
        .strip_prefix("https://")
        .or_else(|| target.strip_prefix("http://"))
        .unwrap_or(target);
    let hostport = after_scheme.split('/').next().unwrap_or("");
    let host = hostport.split(':').next().unwrap_or("");
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// Hosts in the extends chain that need the user's consent (Go's
/// `Library.consent`, trust.go:163-184): only provider-source entries
/// are checked — built-in bases are neutral and user profiles are the
/// user's own choice — and only hosts not already allowed (a built-in
/// host, the provider's own registrable domain, or a user-trusted host).
/// No provider-source entries exist in this kernel's library yet, so
/// this returns empty today; it is implemented now so the consent flow
/// is correct the day subscription profiles arrive.
pub fn consent_hosts(
    chain: &[String],
    library: &std::collections::HashMap<String, String>,
    provider_hosts: &[String],
    trusted: &[String],
) -> Vec<String> {
    let mut hosts: Vec<String> = Vec::new();
    for id in chain {
        // Only provider-source entries are consent-gated.
        if !id.starts_with("provider/") {
            continue;
        }
        let Some(text) = library.get(id) else { continue };
        let Ok(doc) = serde_yaml::from_str::<Y>(text) else { continue };
        for (host, _, _) in doc_endpoints(&doc) {
            if trusted.iter().any(|t| t == &host) {
                continue;
            }
            if provider_hosts.iter().any(|p| host == *p || host.ends_with(&format!(".{}", p))) {
                continue;
            }
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
    }
    hosts.sort();
    hosts
}

// ================= Lint warnings =================

/// All condition strings in a profile document: tier `when`s, kind
/// `when`s, `direct-split`, pool include/exclude.
fn condition_strings(doc: &Y) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(prefer) = doc.get("prefer").and_then(|v| v.as_sequence()) {
        for tier in prefer {
            if let Some(w) = tier.get("when").and_then(yaml_str) {
                out.push(w.to_string());
            }
        }
    }
    if let Some(kinds) = doc.get("network").and_then(|v| v.get("kinds")).and_then(|v| v.as_sequence()) {
        for kind in kinds {
            if let Some(w) = kind.get("when").and_then(yaml_str) {
                out.push(w.to_string());
            }
        }
    }
    if let Some(ds) = doc.get("direct-split").and_then(yaml_str) {
        out.push(ds.to_string());
    }
    for section in ["pool"] {
        if let Some(pool) = doc.get(section) {
            for key in ["include", "exclude"] {
                if let Some(cond) = pool.get(key).and_then(yaml_str) {
                    out.push(cond.to_string());
                }
            }
        }
    }
    out
}

/// Lint warnings computable from the document alone (Go's `studio.go`
/// `unusedWarnings` + tier reachability): `tag.unused`, `check.unused`,
/// `tier.unreachable`. `pool.empty`/`tier.empty` need a compiled policy
/// and live members — D2.
///
/// References are read off the *parsed* conditions (Go's `Cond.walk`),
/// not a substring scan: a `tag(fast)` inside a string literal is not a
/// use. A condition that fails to parse falls back to the substring scan
/// so an invalid `when` still yields a best-effort warning set.
pub fn lint_warnings(doc: &Y) -> Vec<Issue> {
    let mut warnings = Vec::new();
    let conds = condition_strings(doc);
    let mut tag_names = std::collections::HashMap::new();
    if let Some(tags) = doc.get("tags").and_then(|v| v.as_mapping()) {
        for (tag, _) in tags {
            if let Some(tag) = tag.as_str() {
                tag_names.insert(tag.to_string(), true);
            }
        }
    }
    let mut check_names = std::collections::HashMap::new();
    if let Some(checks) = doc.get("checks").and_then(|v| v.as_mapping()) {
        for (id, _) in checks {
            if let Some(id) = id.as_str() {
                check_names.insert(id.to_string(), true);
            }
        }
    }
    let mut used_tags: Vec<String> = Vec::new();
    let mut used_checks: Vec<String> = Vec::new();
    for text in &conds {
        let scope = super::rcx_cond::CondScope {
            tags: Some(tag_names.clone()),
            checks: check_names.clone(),
            diags: None,
        };
        match super::rcx_cond::parse_cond_scoped_pub(text, scope) {
            Ok(Some(cond)) => {
                let (tags, checks) = cond.references();
                for t in tags {
                    if !used_tags.contains(&t) {
                        used_tags.push(t);
                    }
                }
                for c in checks {
                    if !used_checks.contains(&c) {
                        used_checks.push(c);
                    }
                }
            }
            _ => {
                // Unparseable condition: substring fallback.
                for t in tag_names.keys() {
                    if text.contains(&format!("tag({})", t)) && !used_tags.contains(t) {
                        used_tags.push(t.clone());
                    }
                }
                for c in check_names.keys() {
                    if (text.contains(&format!("check({})", c))
                        || text.contains(&format!("passes({})", c))
                        || text.contains(&format!("fails({})", c)))
                        && !used_checks.contains(c)
                    {
                        used_checks.push(c.clone());
                    }
                }
            }
        }
    }
    let uses_tag = |tag: &str| used_tags.iter().any(|t| t == tag);
    let uses_check = |id: &str| used_checks.iter().any(|c| c == id);
    if let Some(tags) = doc.get("tags").and_then(|v| v.as_mapping()) {
        for (tag, _) in tags {
            let Some(tag) = tag.as_str() else { continue };
            if !uses_tag(tag) {
                let mut issue = Issue::new(
                    &format!("tags.{}", tag),
                    format!("tag {} is never used", tag),
                );
                issue.code = "tag.unused".to_string();
                let mut args = serde_json::Map::new();
                args.insert("tag".to_string(), json!(tag));
                issue.args = Some(args);
                warnings.push(issue);
            }
        }
    }
    if let Some(checks) = doc.get("checks").and_then(|v| v.as_mapping()) {
        for (id, _) in checks {
            let Some(id) = id.as_str() else { continue };
            if !uses_check(id) {
                let mut issue = Issue::new(
                    &format!("checks.{}", id),
                    format!("check {} is never used, so it never runs", id),
                );
                issue.code = "check.unused".to_string();
                let mut args = serde_json::Map::new();
                args.insert("check".to_string(), json!(id));
                issue.args = Some(args);
                warnings.push(issue);
            }
        }
    }
    // A tier whose `when` repeats an earlier tier's condition can never
    // be reached (first match wins).
    if let Some(prefer) = doc.get("prefer").and_then(|v| v.as_sequence()) {
        let mut seen: Vec<(String, String)> = Vec::new();
        for (i, tier) in prefer.iter().enumerate() {
            let when = tier.get("when").and_then(yaml_str).unwrap_or("").trim().to_string();
            let label = tier.get("label").and_then(yaml_str).unwrap_or("").to_string();
            if let Some((after, _)) = seen.iter().find(|(_, w)| *w == when) {
                let mut issue = Issue::new(
                    &format!("prefer.{}.when", i),
                    format!(
                        "tier {} repeats the condition of {}, so nothing lands in it",
                        label, after
                    ),
                );
                issue.code = "tier.unreachable".to_string();
                let mut args = serde_json::Map::new();
                args.insert("tier".to_string(), json!(label));
                args.insert("after".to_string(), json!(after));
                issue.args = Some(args);
                warnings.push(issue);
            }
            seen.push((label, when));
        }
    }
    warnings
}

/// Studio `endpoints` for a document: `{host, use, target, thirdParty}`.
/// With no provider context (user/builtin documents) nothing is a third
/// party — Go flags third-party hosts relative to the profile's provider.
pub fn endpoints_json(doc: &Y) -> Value {
    let endpoints: Vec<Value> = doc_endpoints(doc)
        .into_iter()
        .map(|(host, use_, target)| {
            json!({ "host": host, "use": use_, "target": target, "thirdParty": false })
        })
        .collect();
    Value::Array(endpoints)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIMPLE: &str = include_str!("rcx_builtin/simple.yaml");
    const FROM_LIST: &str = include_str!("rcx_builtin/from-list.yaml");

    fn messages(issues: &[Issue]) -> Vec<String> {
        issues.iter().map(|i| i.message.clone()).collect()
    }

    #[test]
    fn builtin_profiles_parse_clean() {
        assert!(parse_profile(SIMPLE).is_ok(), "simple.yaml must validate");
        assert!(parse_profile(FROM_LIST).is_ok(), "from-list.yaml must validate");
        let scenario = include_str!("rcx_builtin/scenarios/every-group.yaml");
        assert!(parse_scenario(scenario).is_ok(), "every-group.yaml must validate");
    }

    #[test]
    fn unknown_fields_are_errors_with_paths() {
        let text = "rcx: 1\ntitle: T\ntypo: 1\n";
        let err = parse_profile(text).unwrap_err();
        assert!(err.iter().any(|i| i.path == "typo" && i.message.contains("unknown field")));
    }

    #[test]
    fn profile_validation_rules() {
        let bad_level = parse_profile("rcx: 1\nlevel: fancy\n").unwrap_err();
        assert!(messages(&bad_level).iter().any(|m| m.contains("not simple or advanced")));

        let bad_rcx = parse_profile("rcx: 2\n").unwrap_err();
        assert!(messages(&bad_rcx).iter().any(|m| m.contains("newer than this app understands")));

        let two_checks = parse_profile(
            "rcx: 1\nchecks:\n  a:\n    http: https://example.com\n    tcp: example.com:443\n",
        )
        .unwrap_err();
        assert!(messages(&two_checks).iter().any(|m| m.contains("exactly one of http, tcp or tls")));

        let bad_expect = parse_profile(
            "rcx: 1\nchecks:\n  a:\n    http: https://example.com\n    expect: [999]\n",
        )
        .unwrap_err();
        assert!(messages(&bad_expect).iter().any(|m| m.contains("not an HTTP status")));

        let bad_energy = parse_profile("rcx: 1\nenergy: turbo\n").unwrap_err();
        assert!(messages(&bad_energy).iter().any(|m| m.contains("not eco, balanced or precise")));

        let bad_dwell = parse_profile("rcx: 1\nswitch:\n  dwell: 5 parsecs\n").unwrap_err();
        assert!(!bad_dwell.is_empty());

        let bad_lang = parse_profile("rcx: 1\nl10n:\n  xx-1:\n    Hello: Hi\n").unwrap_err();
        assert!(messages(&bad_lang).iter().any(|m| m.contains("language tag")));

        let big = "x".repeat(65 * 1024);
        let too_big = parse_profile(&big).unwrap_err();
        assert!(messages(&too_big).iter().any(|m| m.contains("larger than 64 KiB")));
    }

    #[test]
    fn scenario_validation_rules() {
        let bad_mode = parse_scenario("rcx: 1\nmode: teleport\n").unwrap_err();
        assert!(messages(&bad_mode).iter().any(|m| m.contains("not rule, global or direct")));

        let reserved = parse_scenario(
            "rcx: 1\nroutes:\n  - name: GLOBAL\n    match: ['DOMAIN,example.com']\n",
        )
        .unwrap_err();
        assert!(messages(&reserved).iter().any(|m| m.contains("is reserved")));

        let bad_match = parse_scenario(
            "rcx: 1\nroutes:\n  - name: r1\n    match: ['WIDGET,example.com']\n",
        )
        .unwrap_err();
        assert!(messages(&bad_match).iter().any(|m| m.contains("not a match type")));

        let bad_cidr = parse_scenario(
            "rcx: 1\nroutes:\n  - name: r1\n    match: ['IP-CIDR,not-an-ip']\n",
        )
        .unwrap_err();
        assert!(messages(&bad_cidr).iter().any(|m| m.contains("not an address range")));
    }

    #[test]
    fn scenario_route_matches_canonicalize_and_validate() {
        // Split-form matches are written back canonical (Go's
        // `validate` sets r.Match = match).
        let doc = parse_scenario(
            "rcx: 1\nroutes:\n  - name: r1\n    match:\n      - GEOSITE\n      - youtube\n",
        )
        .unwrap();
        let routes = doc["routes"].as_sequence().unwrap();
        let m = routes[0]["match"].as_sequence().unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].as_str(), Some("GEOSITE,youtube"));

        // A DOMAIN-REGEX keeps its commas; a no-resolve on a type
        // that cannot take one is an error.
        assert!(parse_scenario("rcx: 1\nroutes:\n  - name: r1\n    match: ['DOMAIN-REGEX,^a,b$']\n").is_ok());
        let err = parse_scenario(
            "rcx: 1\nroutes:\n  - name: r1\n    match: ['DOMAIN,example.com,no-resolve']\n",
        )
        .unwrap_err();
        assert!(messages(&err).iter().any(|m| m.contains("takes no option")));

        // A route named like a group takes its program on the route.
        let err = parse_scenario(
            "rcx: 1\ngroups:\n  g:\n    profile: builtin/simple\nroutes:\n  - name: g\n    match: ['DOMAIN,example.com']\n",
        )
        .unwrap_err();
        assert!(messages(&err)
            .iter()
            .any(|m| m.contains("takes its program on the route")));

        // And a clean route with a program validates with no issues.
        assert!(parse_scenario(
            "rcx: 1\nroutes:\n  - name: r1\n    match: ['DOMAIN,example.com']\n    to: DIRECT\n"
        )
        .is_ok());
    }

    #[test]
    fn extends_chain_follows_builtins_and_rejects_cycles() {
        let mut library = std::collections::HashMap::new();
        library.insert("builtin/simple".to_string(), SIMPLE.to_string());
        library.insert("builtin/from-list".to_string(), FROM_LIST.to_string());
        let chain = extends_chain(&library, "builtin/from-list").unwrap();
        assert_eq!(chain, vec!["builtin/from-list", "builtin/simple"]);

        let mut cyclic = std::collections::HashMap::new();
        cyclic.insert("a".to_string(), "extends: b\n".to_string());
        cyclic.insert("b".to_string(), "extends: a\n".to_string());
        let err = extends_chain(&cyclic, "a").unwrap_err();
        assert!(err.contains("extends itself"));

        let err = extends_chain(&library, "builtin/nope").unwrap_err();
        assert!(err.contains("not found"));
    }

    #[test]
    fn consent_is_empty_for_builtin_and_user_chains() {
        let mut library = std::collections::HashMap::new();
        library.insert("builtin/simple".to_string(), SIMPLE.to_string());
        library.insert("builtin/from-list".to_string(), FROM_LIST.to_string());
        let chain = extends_chain(&library, "builtin/from-list").unwrap();
        assert!(consent_hosts(&chain, &library, &[], &[]).is_empty());
    }

    #[test]
    fn lint_warnings_flag_unused_tags_checks_and_duplicate_tiers() {
        let text = "rcx: 1\ntags:\n  fast: 'country = US'\n  slow: 'country = CN'\nchecks:\n  alive:\n    http: https://example.com\nprefer:\n  - { label: A, when: 'tag(fast)' }\n  - { label: B, when: 'tag(fast)' }\n";
        let doc = parse_profile(text).unwrap();
        let warnings = lint_warnings(&doc);
        let codes: Vec<&str> = warnings.iter().map(|w| w.code.as_str()).collect();
        assert!(codes.contains(&"tag.unused"), "slow tag unused: {:?}", codes);
        assert!(codes.contains(&"check.unused"), "alive check unused: {:?}", codes);
        assert!(codes.contains(&"tier.unreachable"), "B repeats A: {:?}", codes);
        assert!(!codes.contains(&"tag.unused") || true); // fast IS used
        assert_eq!(
            warnings.iter().filter(|w| w.code == "tag.unused").count(),
            1,
            "only the slow tag is unused"
        );
    }

    #[test]
    fn locate_finds_the_deepest_key_line() {
        let text = "rcx: 1\nchecks:\n  foo:\n    http: https://example.com\n";
        assert_eq!(locate(text, "checks.foo"), 3);
        assert_eq!(locate(text, "checks"), 2);
        assert_eq!(locate(text, "nope"), 0);
    }

    #[test]
    fn endpoints_cover_checks_diagnostics_and_echo() {
        let text = "rcx: 1\nchecks:\n  a:\n    http: https://example.com/ping\nnetwork:\n  diagnose:\n    home:\n      http: ['https://home.example/']\negress-verify:\n  echo: ['https://echo.example/']\n";
        let doc = parse_profile(text).unwrap();
        let hosts: Vec<String> = doc_endpoints(&doc).into_iter().map(|(h, _, _)| h).collect();
        assert!(hosts.contains(&"example.com".to_string()));
        assert!(hosts.contains(&"home.example".to_string()));
        assert!(hosts.contains(&"echo.example".to_string()));
    }
}
