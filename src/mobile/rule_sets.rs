//! Rule-set file operations for the App's provider pages, mirroring
//! Go's `handleDumpRuleSet` (core/provider.go) and
//! `handleCompileRuleSet` (core/rule_set.go):
//!
//! - `dumpRuleSet(path)` reads a rule-set file and returns its entries
//!   as text (MRS is decoded first; a text source is returned as-is).
//! - `compileRuleSet(name, url)` downloads (or reads) a rule set,
//!   classifies it as domain / ipcidr / classical, and, for the first
//!   two, writes the compiled `.mrs` beside the source and returns
//!   `{behavior, format}`.
//!
//! Error codes match Go's (`rule_set_empty`, `rule_set_mixed`,
//! `rule_set_invalid`); the App localizes them.

use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::{json, Value};

use super::{err, ok, MethodCall};
use crate::rules::mrs::parse_mrs;
use crate::rules::mrs_encode::{encode_domain_mrs, encode_ipcidr_mrs};
use crate::rules::provider::{Behavior, DomainMode, Entry};

const ZSTD_MAGIC: &[u8; 4] = b"\x28\xb5\x2f\xfd";

fn invalid_arguments(id: &str, message: impl Into<String>) -> Vec<u8> {
    err(id, "invalid_arguments", message)
}

/// A name, never a path: the Core may run as root. The directory and the
/// `.mrs` beside the source match Go's `ruleSetCachePath`.
fn rule_set_cache_path(name: &str) -> Option<PathBuf> {
    if name.is_empty() || name.starts_with('.') {
        return None;
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return None;
    }
    let home = super::home_dir()?;
    Some(home.join("providers").join("rules").join(name))
}

/// Write via a temp file + rename, like Go's `writeRuleSetFile`: the
/// directory belongs to the user while the Core may run as root, so the
/// temp file is created afresh rather than opened through whatever is
/// there.
fn write_rule_set_file(path: &std::path::Path, buf: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&temp);
    std::fs::write(&temp, buf)?;
    std::fs::rename(&temp, path)?;
    Ok(())
}

fn info_json(behavior: &str, format: &str) -> Value {
    json!({"behavior": behavior, "format": format})
}

/// Dump a rule-set file to text. MRS input is decoded (domain first,
/// then ipcidr, as in Go); a text/YAML source is returned as-is.
pub fn handle_dump_rule_set(call: &MethodCall) -> Vec<u8> {
    let Some(path) = call.arguments.as_str() else {
        return invalid_arguments(&call.id, "dumpRuleSet needs a path");
    };
    let buf = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            return invalid_arguments(&call.id, format!("cannot read {}: {}", path, e));
        }
    };
    if buf.starts_with(ZSTD_MAGIC) {
        for behavior in [Behavior::Domain, Behavior::IpCidr] {
            if let Ok(entries) = parse_mrs(&buf, behavior) {
                return ok(&call.id, Value::String(entries_to_text(&entries)));
            }
        }
        return err(
            &call.id,
            "rule_set_invalid",
            "rule set is not a readable mrs file",
        );
    }
    match String::from_utf8(buf) {
        Ok(text) => ok(&call.id, Value::String(text)),
        Err(_) => err(
            &call.id,
            "rule_set_invalid",
            "rule set is neither mrs nor text",
        ),
    }
}

/// One decoded entry back to a text line the editor (and a later
/// compile) accepts.
fn entries_to_text(entries: &[Entry]) -> String {
    let mut lines: Vec<String> = Vec::new();
    for e in entries {
        match e {
            Entry::Domain { value, mode } => match mode {
                DomainMode::Suffix => lines.push(format!("+.{}", value)),
                DomainMode::Exact => lines.push(value.clone()),
                DomainMode::SubOnly => lines.push(format!(".{}", value)),
            },
            Entry::Cidr(net) => lines.push(net.to_string()),
            Entry::IpRange(from, to) => match range_to_cidr(*from, *to) {
                Some(cidr) => lines.push(cidr),
                None => lines.push(format!("{}-{}", from, to)),
            },
            Entry::Classical(_) => {}
        }
    }
    lines.join("\n")
}

/// A (from, to) range as CIDR notation when it is exactly one prefix,
/// else None (the caller falls back to `from-to`).
fn range_to_cidr(from: IpAddr, to: IpAddr) -> Option<String> {
    let (bits, f, t) = match (from, to) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (32u32, u32::from(a) as u128, u32::from(b) as u128),
        (IpAddr::V6(a), IpAddr::V6(b)) => (128u32, u128::from(a), u128::from(b)),
        _ => return None,
    };
    if t < f {
        return None;
    }
    let size = t - f + 1;
    if !size.is_power_of_two() {
        return None;
    }
    let prefix = bits - size.trailing_zeros();
    if f % size != 0 {
        return None;
    }
    let net = match from {
        IpAddr::V4(_) => IpAddr::V4((f as u32).into()),
        IpAddr::V6(_) => IpAddr::V6((f).into()),
    };
    Some(format!("{}/{}", net, prefix))
}

pub fn handle_compile_rule_set(call: &MethodCall) -> Vec<u8> {
    let name = call
        .arguments
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let url = call
        .arguments
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let Some(source) = rule_set_cache_path(name) else {
        return invalid_arguments(&call.id, "invalid rule set name");
    };
    // The dispatch runs on a plain thread; the shared block_on helper
    // runs the download on a fresh one-shot runtime.
    let id = call.id.clone();
    let url = url.to_string();
    match super::block_on(async move { compile_rule_set(&id, &source, &url).await }) {
        Ok(bytes) => bytes,
        Err(e) => err(&call.id, "internal_error", e),
    }
}

async fn compile_rule_set(id: &str, source: &std::path::Path, url: &str) -> Vec<u8> {
    let buf: Vec<u8> = if !url.is_empty() {
        match crate::fetch::fetch_url_timeout(url, Duration::from_secs(15), crate::fetch::MAX_BODY)
            .await
        {
            Ok(b) => b,
            Err(e) => {
                return err(id, "invalid_arguments", format!("download failed: {}", e));
            }
        }
    } else {
        match tokio::fs::read(source).await {
            Ok(b) => b,
            Err(e) => {
                return invalid_arguments(
                    id,
                    format!("cannot read {}: {}", source.display(), e),
                );
            }
        }
    };
    if buf.starts_with(ZSTD_MAGIC) {
        // Already compiled: validate it (domain or ipcidr) and report
        // the behavior. No .mrs is written.
        for (behavior, name) in [(Behavior::Domain, "domain"), (Behavior::IpCidr, "ipcidr")] {
            if parse_mrs(&buf, behavior).is_ok() {
                if !url.is_empty() {
                    if let Err(e) = write_rule_set_file(source, &buf) {
                        return invalid_arguments(id, format!("cannot save source: {}", e));
                    }
                }
                return ok(id, info_json(name, "mrs"));
            }
        }
        return err(
            id,
            "rule_set_invalid",
            "rule set is not a readable mrs file",
        );
    }
    let (format, entries) = rule_set_entries(&buf);
    if entries.is_empty() && url.is_empty() {
        return ok(id, info_json("classical", format));
    }
    let (behavior, keys) = match classify_rule_set(&entries) {
        Ok(v) => v,
        Err(code) => {
            return err(
                id,
                code,
                match code {
                    "rule_set_empty" => "rule set has no usable entries",
                    "rule_set_mixed" => "rule set mixes domains and IP ranges",
                    _ => "rule set cannot be classified",
                },
            );
        }
    };
    if behavior == "classical" {
        return ok(id, info_json("classical", format));
    }
    let mrs = if behavior == "domain" {
        encode_domain_mrs(&keys)
    } else {
        let mut ranges: Vec<(IpAddr, IpAddr)> = Vec::new();
        for key in &keys {
            if let Some((from, to)) = parse_cidr_range(key) {
                ranges.push((from, to));
            }
        }
        encode_ipcidr_mrs(&mut ranges)
    };
    let mrs = match mrs {
        Ok(m) => m,
        Err(_) => {
            return err(id, "rule_set_empty", "rule set has no usable entries");
        }
    };
    if !url.is_empty() {
        if let Err(e) = write_rule_set_file(source, &buf) {
            return invalid_arguments(id, format!("cannot save source: {}", e));
        }
    }
    let mrs_path = source.with_extension("mrs");
    if let Err(e) = write_rule_set_file(&mrs_path, &mrs) {
        return invalid_arguments(id, format!("cannot save compiled set: {}", e));
    }
    ok(id, info_json(behavior, format))
}

/// Split a rule-set buffer into (format, entries): YAML `payload`/`rules`
/// lists first, else one rule per non-comment line.
fn rule_set_entries(buf: &[u8]) -> (&'static str, Vec<String>) {
    if let Ok(text) = std::str::from_utf8(buf) {
        #[derive(serde::Deserialize)]
        struct Schema {
            payload: Option<Vec<String>>,
            rules: Option<Vec<String>>,
        }
        if let Ok(schema) = serde_yaml::from_str::<Schema>(text) {
            let mut entries = Vec::new();
            for list in [schema.payload, schema.rules] {
                if let Some(list) = list {
                    for e in list {
                        let e = e.trim().to_string();
                        if !e.is_empty() {
                            entries.push(e);
                        }
                    }
                }
            }
            if !entries.is_empty() || text.contains("payload") || text.contains("rules") {
                return ("yaml", entries);
            }
        }
    }
    let text = String::from_utf8_lossy(buf);
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        entries.push(line.to_string());
    }
    ("text", entries)
}

/// Classify entries into (behavior, keys), mirroring Go's
/// `classifyRuleSet` / `classifyClassical`. Classical lines carry a `,`
/// action and only DOMAIN / DOMAIN-SUFFIX / IP-CIDR forms can still
/// compile; anything else stays classical (no MRS form).
fn classify_rule_set(entries: &[String]) -> Result<(&'static str, Vec<String>), &'static str> {
    if entries.is_empty() {
        return Err("rule_set_empty");
    }
    if entries.iter().any(|e| e.contains(',')) {
        return Ok(classify_classical(entries));
    }
    let mut cidrs: Vec<String> = Vec::new();
    for e in entries {
        if parse_cidr_range(e).is_some() {
            cidrs.push(e.clone());
        }
    }
    if cidrs.is_empty() {
        return Ok(("domain", entries.to_vec()));
    }
    if cidrs.len() == entries.len() {
        return Ok(("ipcidr", cidrs));
    }
    Err("rule_set_mixed")
}

fn classify_classical(entries: &[String]) -> (&'static str, Vec<String>) {
    let mut domains: Vec<String> = Vec::new();
    let mut cidrs: Vec<String> = Vec::new();
    for e in entries {
        let Some((kind, value)) = e.split_once(',') else {
            return ("classical", Vec::new());
        };
        if value.contains(',') {
            return ("classical", Vec::new());
        }
        let value = value.trim();
        match kind.trim().to_ascii_uppercase().as_str() {
            "DOMAIN" => {
                if !plain_domain(value) {
                    return ("classical", Vec::new());
                }
                domains.push(value.to_string());
            }
            "DOMAIN-SUFFIX" => {
                if !plain_domain(value) {
                    return ("classical", Vec::new());
                }
                domains.push(format!("+.{}", value));
            }
            "IP-CIDR" | "IP-CIDR6" => {
                if parse_cidr_range(value).is_none() {
                    return ("classical", Vec::new());
                }
                cidrs.push(value.to_string());
            }
            _ => return ("classical", Vec::new()),
        }
    }
    if cidrs.is_empty() {
        ("domain", domains)
    } else if domains.is_empty() {
        ("ipcidr", cidrs)
    } else {
        ("classical", Vec::new())
    }
}

/// A plain domain: not empty, no leading dot, no `+`, `*` or `/`.
fn plain_domain(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('.')
        && !value.contains(['+', '*', '/'])
}

/// A CIDR prefix, or a bare address (which is its own /32 or /128).
/// Returns the (from, to) range.
fn parse_cidr_range(entry: &str) -> Option<(IpAddr, IpAddr)> {
    let entry = entry.trim();
    if let Ok(net) = entry.parse::<ipnet::IpNet>() {
        return Some((net.network(), net.broadcast()));
    }
    if let Ok(addr) = entry.parse::<IpAddr>() {
        return Some((addr, addr));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_text_domains_and_cidrs() {
        let (b, k) = classify_rule_set(&["example.com".into(), "foo.org".into()]).unwrap();
        assert_eq!((b, k.len()), ("domain", 2));
        let (b, _) =
            classify_rule_set(&["10.0.0.0/8".into(), "192.168.1.1".into()]).unwrap();
        assert_eq!(b, "ipcidr");
        assert!(classify_rule_set(&["example.com".into(), "10.0.0.0/8".into()]).is_err());
    }

    #[test]
    fn classify_classical_domain_suffix_compiles() {
        let (b, k) = classify_rule_set(&[
            "DOMAIN,example.com".into(),
            "DOMAIN-SUFFIX,foo.org".into(),
        ])
        .unwrap();
        assert_eq!(b, "domain");
        assert!(k.contains(&"+.foo.org".to_string()));
        assert!(k.contains(&"example.com".to_string()));
    }

    #[test]
    fn range_to_cidr_round_trips() {
        let from: IpAddr = "10.0.0.0".parse().unwrap();
        let to: IpAddr = "10.255.255.255".parse().unwrap();
        assert_eq!(range_to_cidr(from, to).unwrap(), "10.0.0.0/8");
        let to2: IpAddr = "10.0.0.5".parse().unwrap();
        assert!(range_to_cidr(from, to2).is_none());
    }

    #[test]
    fn cache_path_rejects_traversal() {
        // These reject before the home dir is consulted, so the test
        // needs no init. The accept case is exercised by the compile
        // handler with a real home dir.
        assert!(rule_set_cache_path("").is_none());
        assert!(rule_set_cache_path(".hidden").is_none());
        assert!(rule_set_cache_path("../escape").is_none());
        assert!(rule_set_cache_path("a/b").is_none());
        assert!(rule_set_cache_path("a b").is_none());
    }
}
