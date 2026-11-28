//! Condition language (D2 step a): a faithful port of Go `core/rcx/cond.go`.
//!
//! Kleene three-valued logic (`tri`): a condition over a fact nobody
//! measured yet is unknown, which the planner reads as "worth a check".
//! Error messages are Go's verbatim, so the editor shows the same text.
//! One deliberate divergence: Go compiles `~` patterns with RE2 and Rust
//! with the `regex` crate (also RE2-style, no backrefs); an invalid
//! pattern's error text therefore differs in wording, not in kind.

use std::collections::HashMap;

/// Kleene logic: `No`/`Yes`/`Unknown`, plus `Neither` — a soft check
/// failure that is neither a pass nor a fail.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tri {
    No,
    Yes,
    Unknown,
    Neither,
}

fn tri_of(b: bool) -> Tri {
    if b {
        Tri::Yes
    } else {
        Tri::No
    }
}

/// What a condition reads about one candidate. Empty strings and missing
/// checks are unknown, not false — except `country`, where empty is a
/// known "none" and never waits for a check.
#[derive(Clone, Default, Debug)]
pub struct Subject {
    pub name: String,
    pub provider: String,
    pub ty: String,
    pub server: String,
    pub udp: bool,
    pub alive: bool,
    pub dead: bool,
    pub measured: bool,
    pub current: bool,
    pub latency: i64,
    pub tags: HashMap<String, bool>,
    /// Verified exit country, else what the name declares; alpha-2.
    pub exit: String,
    pub entry: String,
    pub country: String,
    pub checks: HashMap<String, Tri>,
    pub net: Option<NetSubject>,
}

/// What a network condition reads: the network itself and the outcome of
/// each direct diagnostic.
#[derive(Clone, Default, Debug)]
pub struct NetSubject {
    pub kind: String,
    pub transport: String,
    pub portal: bool,
    pub metered: bool,
    pub diag: HashMap<String, Tri>,
}

#[derive(Clone, Debug)]
enum Node {
    And(Vec<Node>),
    Or(Vec<Node>),
    Not(Box<Node>),
    Bool(String),
    Tag(String),
    Check { check: String, pass: bool },
    Diag { diag: String, ok: bool },
    Str {
        field: String,
        op: String,
        values: Vec<String>,
        re: Option<regex::Regex>,
    },
    Num { op: String, value: i64 },
}

impl Node {
    fn eval(&self, s: &Subject) -> Tri {
        match self {
            Node::And(items) => {
                let mut out = Tri::Yes;
                for item in items {
                    match item.eval(s) {
                        Tri::No => return Tri::No,
                        Tri::Unknown => out = Tri::Unknown,
                        _ => {}
                    }
                }
                out
            }
            Node::Or(items) => {
                let mut out = Tri::No;
                for item in items {
                    match item.eval(s) {
                        Tri::Yes => return Tri::Yes,
                        Tri::Unknown => out = Tri::Unknown,
                        _ => {}
                    }
                }
                out
            }
            Node::Not(item) => match item.eval(s) {
                Tri::Unknown => Tri::Unknown,
                v => tri_of(v == Tri::No),
            },
            Node::Bool(field) => bool_of(s, field),
            Node::Tag(tag) => tri_of(s.tags.get(tag).copied().unwrap_or(false)),
            Node::Check { check, pass } => match s.checks.get(check) {
                None | Some(Tri::Unknown) => Tri::Unknown,
                Some(Tri::Neither) => Tri::No,
                Some(v) => tri_of((*v == Tri::Yes) == *pass),
            },
            Node::Diag { diag, ok } => {
                let Some(net) = &s.net else {
                    return Tri::Unknown;
                };
                match net.diag.get(diag) {
                    None | Some(Tri::Unknown) => Tri::Unknown,
                    Some(v) => tri_of((*v == Tri::Yes) == *ok),
                }
            }
            Node::Str {
                field,
                op,
                values,
                re,
            } => {
                // string_of returns None exactly when the field is unknown.
                let Some((value, known)) = string_of(s, field) else {
                    return Tri::Unknown;
                };
                if !known {
                    return Tri::Unknown;
                }
                match op.as_str() {
                    "~" => tri_of(re.as_ref().map(|r| r.is_match(&value)).unwrap_or(false)),
                    "!=" => tri_of(!eq_fold(&value, &values[0])),
                    "in" => tri_of(values.iter().any(|v| eq_fold(v, &value))),
                    _ => tri_of(eq_fold(&value, &values[0])),
                }
            }
            Node::Num { op, value } => {
                // An unmeasured node has no latency, so no bound holds.
                if !s.measured {
                    return Tri::No;
                }
                match op.as_str() {
                    "<" => tri_of(s.latency < *value),
                    "<=" => tri_of(s.latency <= *value),
                    ">" => tri_of(s.latency > *value),
                    ">=" => tri_of(s.latency >= *value),
                    "!=" => tri_of(s.latency != *value),
                    _ => tri_of(s.latency == *value),
                }
            }
        }
    }

    fn walk(&self, visit: &mut dyn FnMut(&Node)) {
        visit(self);
        match self {
            Node::And(items) | Node::Or(items) => {
                for item in items {
                    item.walk(visit);
                }
            }
            Node::Not(item) => item.walk(visit),
            _ => {}
        }
    }
}

/// Go's `strings.EqualFold`: Unicode case-insensitive equality.
fn eq_fold(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn string_of(s: &Subject, field: &str) -> Option<(String, bool)> {
    match field {
        "name" => Some((s.name.clone(), true)),
        "provider" => Some((s.provider.clone(), true)),
        "type" => Some((s.ty.clone(), true)),
        "server" => Some((s.server.clone(), true)),
        "country" => Some((s.country.clone(), true)),
        "exit.country" => Some((s.exit.clone(), !s.exit.is_empty())),
        "entry.country" => Some((s.entry.clone(), !s.entry.is_empty())),
        _ => {
            let net = s.net.as_ref()?;
            if field == "network.kind" {
                Some((net.kind.clone(), !net.kind.is_empty()))
            } else {
                Some((net.transport.clone(), !net.transport.is_empty()))
            }
        }
    }
}

fn bool_of(s: &Subject, field: &str) -> Tri {
    match field {
        "udp" => return tri_of(s.udp),
        "alive" => return tri_of(s.alive),
        "dead" => return tri_of(s.dead),
        "measured" => return tri_of(s.measured),
        "current" => return tri_of(s.current),
        _ => {}
    }
    let Some(net) = &s.net else {
        return Tri::Unknown;
    };
    if field == "metered" {
        tri_of(net.metered)
    } else {
        tri_of(net.portal)
    }
}

/// A compiled condition. The text it came from is kept for errors and
/// explanations, so the UI shows what the author wrote.
/// A node kind `walk_refs` can report: a referenced check, or a use of
/// `exit.country` (policy compile needs both).
#[derive(Clone, Copy, Debug)]
pub enum NodeRef<'a> {
    Check(&'a str),
    ExitCountry,
}

#[derive(Clone, Debug)]
pub struct Cond {
    pub text: String,
    root: Option<Node>,
}

impl Cond {
    pub fn eval(&self, s: &Subject) -> bool {
        self.test(s) == Tri::Yes
    }

    pub fn test(&self, s: &Subject) -> Tri {
        match &self.root {
            None => Tri::Yes,
            Some(root) => root.eval(s),
        }
    }

    /// Visit every node (Go's `Cond.walk`): policy compile uses it to find
    /// referenced checks and `exit.country` uses.
    fn walk(&self, mut visit: impl FnMut(&Node)) {
        if let Some(root) = &self.root {
            root.walk(&mut visit);
        }
    }

    /// What `walk_refs` reports about a node, without exposing the
    /// private `Node` type.
    pub fn walk_refs(&self, mut visit: impl FnMut(NodeRef)) {
        self.walk(|n| match n {
            Node::Check { check, .. } => visit(NodeRef::Check(check)),
            Node::Str { field, .. } if field == "exit.country" => {
                visit(NodeRef::ExitCountry)
            }
            _ => {}
        });
    }

    /// Tag and check names the condition references, via `walk`.
    pub fn references(&self) -> (Vec<String>, Vec<String>) {
        let mut tags = Vec::new();
        let mut checks = Vec::new();
        self.walk(|n| match n {
            Node::Tag(t) if !tags.contains(t) => tags.push(t.clone()),
            Node::Check { check, .. } if !checks.contains(check) => checks.push(check.clone()),
            _ => {}
        });
        (tags, checks)
    }
}

/// What a condition may reference. `tags: None` forbids `tag()` (tag
/// definitions must not refer to each other); `diags: Some` makes it a
/// network condition, which reads no node.
#[derive(Clone, Default)]
pub struct CondScope {
    pub tags: Option<HashMap<String, bool>>,
    pub checks: HashMap<String, bool>,
    pub diags: Option<HashMap<String, bool>>,
}

const MAX_CONDITION_LENGTH: usize = 2048;
const MAX_CONDITION_DEPTH: usize = 16;
const MAX_PATTERN_LENGTH: usize = 512;

/// Compile a node condition that may reference the given tags
/// (Go's `ParseCond`).
pub fn parse_cond(text: &str, tags: &HashMap<String, bool>) -> Result<Option<Cond>, String> {
    parse_cond_scoped(
        text,
        CondScope {
            tags: Some(tags.clone()),
            checks: HashMap::new(),
            diags: None,
        },
    )
}

/// Scoped parse for callers that compile network conditions or lint
/// warnings (Go's unexported `parseCond` with a full `condScope`).
pub fn parse_cond_scoped_pub(text: &str, scope: CondScope) -> Result<Option<Cond>, String> {
    parse_cond_scoped(text, scope)
}

fn parse_cond_scoped(text: &str, scope: CondScope) -> Result<Option<Cond>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if text.chars().count() > MAX_CONDITION_LENGTH {
        return Err(format!(
            "condition longer than {} characters",
            MAX_CONDITION_LENGTH
        ));
    }
    let tokens = lex_cond(text)?;
    let mut p = CondParser {
        tokens,
        pos: 0,
        scope,
    };
    let root = p.or(0)?;
    if !p.done() {
        return Err(format!("unexpected {:?}", p.peek().text));
    }
    Ok(Some(Cond {
        text: text.to_string(),
        root: Some(root),
    }))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TokenKind {
    Word,
    Str,
    Regex,
    Op,
    Punct,
}

#[derive(Clone, Debug)]
struct Token {
    kind: TokenKind,
    text: String,
}

fn lex_cond(text: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let runes: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < runes.len() {
        let r = runes[i];
        match r {
            _ if r.is_whitespace() => i += 1,
            '(' | ')' | '[' | ']' | ',' => {
                tokens.push(Token {
                    kind: TokenKind::Punct,
                    text: r.to_string(),
                });
                i += 1;
            }
            '=' | '~' => {
                tokens.push(Token {
                    kind: TokenKind::Op,
                    text: r.to_string(),
                });
                i += 1;
            }
            '!' | '<' | '>' => {
                let mut op = r.to_string();
                if i + 1 < runes.len() && runes[i + 1] == '=' {
                    op.push('=');
                    i += 1;
                }
                if op == "!" {
                    return Err("use 'not' instead of '!'".to_string());
                }
                tokens.push(Token {
                    kind: TokenKind::Op,
                    text: op,
                });
                i += 1;
            }
            '\'' | '"' => {
                let mut end = i + 1;
                while end < runes.len() && runes[end] != r {
                    end += 1;
                }
                if end == runes.len() {
                    return Err("unterminated string".to_string());
                }
                tokens.push(Token {
                    kind: TokenKind::Str,
                    text: runes[i + 1..end].iter().collect(),
                });
                i = end + 1;
            }
            '/' => {
                let mut pattern = String::new();
                let mut end = i + 1;
                while end < runes.len() && runes[end] != '/' {
                    if runes[end] == '\\' && end + 1 < runes.len() && runes[end + 1] == '/' {
                        end += 1;
                    }
                    pattern.push(runes[end]);
                    end += 1;
                }
                if end == runes.len() {
                    return Err("unterminated pattern".to_string());
                }
                end += 1;
                let mut flags = String::new();
                while end < runes.len() && runes[end].is_alphabetic() {
                    flags.push(runes[end]);
                    end += 1;
                }
                if !flags.is_empty() && flags != "i" {
                    return Err(format!("unsupported pattern flags {:?}", flags));
                }
                let text = if flags == "i" {
                    format!("(?i){}", pattern)
                } else {
                    pattern
                };
                tokens.push(Token {
                    kind: TokenKind::Regex,
                    text,
                });
                i = end;
            }
            _ if is_word_rune(r) => {
                let mut end = i;
                while end < runes.len() && is_word_rune(runes[end]) {
                    end += 1;
                }
                tokens.push(Token {
                    kind: TokenKind::Word,
                    text: runes[i..end].iter().collect(),
                });
                i = end;
            }
            _ => return Err(format!("unexpected character {:?}", r)),
        }
    }
    Ok(tokens)
}

fn is_word_rune(r: char) -> bool {
    r.is_alphanumeric() || r == '_' || r == '-' || r == '.' || r == ':'
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldKind {
    Str,
    Country,
    Bool,
    Num,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldScope {
    Node,
    Net,
}

fn cond_fields(field: &str) -> Option<(FieldKind, FieldScope)> {
    use FieldKind as K;
    use FieldScope as S;
    Some(match field {
        "name" | "provider" | "type" | "server" => (K::Str, S::Node),
        "country" | "exit.country" | "entry.country" => (K::Country, S::Node),
        "udp" | "alive" | "dead" | "measured" | "current" => (K::Bool, S::Node),
        "latency" => (K::Num, S::Node),
        "network.kind" | "network.transport" => (K::Str, S::Net),
        "network.portal" | "metered" => (K::Bool, S::Net),
        _ => return None,
    })
}

struct CondParser {
    tokens: Vec<Token>,
    pos: usize,
    scope: CondScope,
}

impl CondParser {
    fn done(&self) -> bool {
        self.pos >= self.tokens.len()
    }

    fn peek(&self) -> Token {
        if self.done() {
            Token {
                kind: TokenKind::Punct,
                text: "end".to_string(),
            }
        } else {
            self.tokens[self.pos].clone()
        }
    }

    fn next(&mut self) -> Token {
        let token = self.peek();
        self.pos += 1;
        token
    }

    fn keyword(&mut self, word: &str) -> bool {
        let token = self.peek();
        if token.kind == TokenKind::Word && token.text.eq_ignore_ascii_case(word) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, text: &str) -> Result<(), String> {
        let token = self.next();
        if token.text != text || token.kind == TokenKind::Str {
            return Err(format!("expected {:?}, found {:?}", text, token.text));
        }
        Ok(())
    }

    fn or(&mut self, depth: usize) -> Result<Node, String> {
        if depth > MAX_CONDITION_DEPTH {
            return Err(format!(
                "condition nested deeper than {}",
                MAX_CONDITION_DEPTH
            ));
        }
        let first = self.and(depth)?;
        let mut items = vec![first];
        while self.keyword("or") {
            items.push(self.and(depth)?);
        }
        if items.len() == 1 {
            Ok(items.into_iter().next().unwrap())
        } else {
            Ok(Node::Or(items))
        }
    }

    fn and(&mut self, depth: usize) -> Result<Node, String> {
        let first = self.unary(depth)?;
        let mut items = vec![first];
        while self.keyword("and") {
            items.push(self.unary(depth)?);
        }
        if items.len() == 1 {
            Ok(items.into_iter().next().unwrap())
        } else {
            Ok(Node::And(items))
        }
    }

    fn unary(&mut self, depth: usize) -> Result<Node, String> {
        if self.keyword("not") {
            let item = self.unary(depth + 1)?;
            return Ok(Node::Not(Box::new(item)));
        }
        if self.peek().kind == TokenKind::Punct && self.peek().text == "(" {
            self.pos += 1;
            let item = self.or(depth + 1)?;
            self.expect(")")?;
            return Ok(item);
        }
        self.predicate()
    }

    fn predicate(&mut self) -> Result<Node, String> {
        let token = self.next();
        if token.kind != TokenKind::Word {
            return Err(format!("expected a field, found {:?}", token.text));
        }
        let field = token.text.to_lowercase();
        let network = self.scope.diags.is_some();
        match field.as_str() {
            "tag" | "passes" | "fails" => {
                let name = self.call()?;
                if field == "tag" {
                    if self.scope.tags.is_none() || network {
                        return Err(format!("tag({}) is not allowed here", name));
                    }
                    let tags = self.scope.tags.as_ref().unwrap();
                    if !tags.contains_key(&name) {
                        return Err(format!("unknown tag {:?}", name));
                    }
                    return Ok(Node::Tag(name));
                }
                if !self.scope.checks.contains_key(&name) || network {
                    return Err(format!("unknown check {:?}", name));
                }
                return Ok(Node::Check {
                    check: name,
                    pass: field == "passes",
                });
            }
            _ => {}
        }
        if let Some(diags) = &self.scope.diags {
            if diags.contains_key(&token.text) {
                let state = self.next();
                if state.kind == TokenKind::Word && state.text.eq_ignore_ascii_case("ok") {
                    return Ok(Node::Diag {
                        diag: token.text.clone(),
                        ok: true,
                    });
                }
                if state.kind == TokenKind::Word && state.text.eq_ignore_ascii_case("fail") {
                    return Ok(Node::Diag {
                        diag: token.text.clone(),
                        ok: false,
                    });
                }
                return Err(format!(
                    "{} needs ok or fail, found {:?}",
                    token.text, state.text
                ));
            }
        }
        let Some((kind, scope)) = cond_fields(&field) else {
            return Err(format!("unknown field {:?}", token.text));
        };
        if network && scope != FieldScope::Net {
            return Err(format!(
                "{} is about a server, not the network",
                field
            ));
        }
        if kind == FieldKind::Bool {
            return Ok(Node::Bool(field));
        }
        let op = self.next();
        if op.kind != TokenKind::Op
            && !(op.kind == TokenKind::Word && op.text.eq_ignore_ascii_case("in"))
        {
            return Err(format!("{} needs an operator, found {:?}", field, op.text));
        }
        let operator = op.text.to_lowercase();
        if kind == FieldKind::Num {
            return self.number(&field, &operator);
        }
        self.text(&field, &operator)
    }

    fn call(&mut self) -> Result<String, String> {
        self.expect("(")?;
        let name = self.next();
        if name.kind != TokenKind::Word && name.kind != TokenKind::Str {
            return Err(format!("expected a name, found {:?}", name.text));
        }
        self.expect(")")?;
        Ok(name.text)
    }

    fn number(&mut self, field: &str, op: &str) -> Result<Node, String> {
        match op {
            "=" | "!=" | "<" | "<=" | ">" | ">=" => {}
            _ => return Err(format!("{} does not take {:?}", field, op)),
        }
        let token = self.next();
        if token.kind != TokenKind::Word {
            return Err(format!("{} needs a number, found {:?}", field, token.text));
        }
        let stripped = token.text.strip_suffix("ms").unwrap_or(&token.text);
        let value: i64 = match stripped.parse() {
            Ok(v) => v,
            Err(_) => {
                return Err(format!("{} needs a number, found {:?}", field, token.text));
            }
        };
        Ok(Node::Num {
            op: op.to_string(),
            value,
        })
    }

    fn text(&mut self, field: &str, op: &str) -> Result<Node, String> {
        match op {
            "~" => {
                let token = self.next();
                if token.kind != TokenKind::Regex && token.kind != TokenKind::Str {
                    return Err(format!("~ needs a /pattern/, found {:?}", token.text));
                }
                if token.text.chars().count() > MAX_PATTERN_LENGTH {
                    return Err(format!(
                        "pattern longer than {} characters",
                        MAX_PATTERN_LENGTH
                    ));
                }
                let re = regex::Regex::new(&token.text)
                    .map_err(|e| format!("pattern: {}", e))?;
                Ok(Node::Str {
                    field: field.to_string(),
                    op: op.to_string(),
                    values: Vec::new(),
                    re: Some(re),
                })
            }
            "in" => {
                self.expect("[")?;
                let mut values = Vec::new();
                loop {
                    values.push(self.value()?);
                    let peek = self.peek();
                    if peek.text == "]" && peek.kind == TokenKind::Punct {
                        self.pos += 1;
                        return Ok(Node::Str {
                            field: field.to_string(),
                            op: op.to_string(),
                            values,
                            re: None,
                        });
                    }
                    self.expect(",")?;
                }
            }
            "=" | "!=" => {
                let value = self.value()?;
                Ok(Node::Str {
                    field: field.to_string(),
                    op: op.to_string(),
                    values: vec![value],
                    re: None,
                })
            }
            _ => Err(format!("{} does not take {:?}", field, op)),
        }
    }

    fn value(&mut self) -> Result<String, String> {
        let token = self.next();
        if token.kind != TokenKind::Word && token.kind != TokenKind::Str {
            return Err(format!("expected a value, found {:?}", token.text));
        }
        Ok(token.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject() -> Subject {
        Subject {
            name: "US 01".to_string(),
            provider: "sub".to_string(),
            ty: "vmess".to_string(),
            server: "1.2.3.4".to_string(),
            udp: true,
            alive: true,
            dead: false,
            measured: true,
            current: false,
            latency: 120,
            country: "US".to_string(),
            exit: "US".to_string(),
            entry: "JP".to_string(),
            ..Default::default()
        }
    }

    fn cond(text: &str) -> Cond {
        parse_cond(text, &HashMap::new())
            .unwrap_or_else(|e| panic!("parse {:?}: {}", text, e))
            .expect("non-empty condition")
    }

    #[test]
    fn basic_fields_and_operators() {
        let s = subject();
        assert!(cond("alive").eval(&s));
        assert!(!cond("dead").eval(&s));
        assert!(cond("latency < 200").eval(&s));
        assert!(!cond("latency < 100").eval(&s));
        assert!(cond("country = US").eval(&s));
        assert!(cond("country in [US, JP]").eval(&s));
        assert!(!cond("country in [CN, HK]").eval(&s));
        assert!(cond("name ~ /US/").eval(&s));
        assert!(cond("name ~ /us/i").eval(&s));
        assert!(!cond("name ~ /^01/").eval(&s));
        assert!(cond("type = vmess and udp").eval(&s));
        assert!(cond("not dead and (latency <= 120 or country = CN)").eval(&s));
        assert!(!cond("not alive").eval(&s));
    }

    #[test]
    fn unknown_facts_are_unknown_not_false() {
        let mut s = subject();
        s.measured = false;
        // Unmeasured: no latency bound holds (the number node returns No,
        // not Unknown — "an unmeasured node has no latency").
        assert!(!cond("latency < 1000").eval(&s));
        assert_eq!(cond("latency < 1000").test(&s), Tri::No);
        // `latency < 1000 or alive` is Yes via alive.
        assert_eq!(cond("latency < 1000 or alive").test(&s), Tri::Yes);
        // A missing check is unknown, and it propagates through `and`.
        let mut scope = CondScope {
            tags: Some(HashMap::new()),
            ..Default::default()
        };
        scope.checks.insert("health".to_string(), true);
        let c = parse_cond_scoped("passes(health) and alive", scope)
            .unwrap()
            .unwrap();
        assert_eq!(c.test(&s), Tri::Unknown);
    }

    #[test]
    fn checks_and_diags() {
        let mut s = subject();
        s.checks.insert("health".to_string(), Tri::Yes);
        s.checks.insert("slow".to_string(), Tri::Neither);
        let mut scope = CondScope {
            tags: Some(HashMap::new()),
            ..Default::default()
        };
        scope.checks.insert("health".to_string(), true);
        scope.checks.insert("slow".to_string(), true);
        let check = |text: &str| {
            parse_cond_scoped(text, scope.clone())
                .unwrap_or_else(|e| panic!("parse {:?}: {}", text, e))
                .unwrap()
        };
        assert!(check("passes(health)").eval(&s));
        assert!(!check("fails(health)").eval(&s));
        assert!(!check("passes(slow)").eval(&s));
        assert!(!check("fails(slow)").eval(&s));
        // Neither is a soft failure: neither passes nor fails.
        assert_eq!(check("passes(slow)").test(&s), Tri::No);
        assert_eq!(check("fails(slow)").test(&s), Tri::No);

        let mut net = NetSubject::default();
        net.diag.insert("home".to_string(), Tri::Yes);
        s.net = Some(net);
        let mut scope = CondScope {
            tags: Some(HashMap::new()),
            checks: HashMap::new(),
            diags: Some([("home".to_string(), true)].into_iter().collect()),
        };
        scope.checks.insert("health".to_string(), true);
        let ok = parse_cond_scoped("home ok", scope.clone()).unwrap().unwrap();
        assert!(ok.eval(&s));
        // Network scope rejects node fields.
        assert!(parse_cond_scoped("alive", scope).is_err());
    }

    #[test]
    fn tags_and_scopes() {
        let mut tags = HashMap::new();
        tags.insert("fast".to_string(), true);
        let c = parse_cond("tag(fast)", &tags).unwrap().unwrap();
        let mut s = subject();
        s.tags.insert("fast".to_string(), true);
        assert!(c.eval(&s));
        assert!(!c.eval(&subject()));
        // Unknown tag is a parse error.
        assert!(parse_cond("tag(nope)", &tags).is_err());
        // Tags are forbidden inside tag definitions (nil scope).
        let err = parse_cond_scoped("tag(fast)", CondScope {
            tags: None,
            ..Default::default()
        })
        .unwrap_err();
        assert!(err.contains("not allowed here"));
    }

    #[test]
    fn lexer_and_parser_errors_match_go() {
        assert_eq!(
            parse_cond("alive!", &HashMap::new()).unwrap_err(),
            "use 'not' instead of '!'"
        );
        assert!(parse_cond("name = 'unterminated", &HashMap::new())
            .unwrap_err()
            .contains("unterminated string"));
        assert!(parse_cond("name ~ /unterminated", &HashMap::new())
            .unwrap_err()
            .contains("unterminated pattern"));
        assert!(parse_cond("name ~ /x/q", &HashMap::new())
            .unwrap_err()
            .contains("unsupported pattern flags"));
        assert!(parse_cond("bogus = 1", &HashMap::new())
            .unwrap_err()
            .contains("unknown field"));
        assert!(parse_cond("latency = fast", &HashMap::new())
            .unwrap_err()
            .contains("needs a number"));
        assert!(parse_cond("latency ~ /x/", &HashMap::new())
            .unwrap_err()
            .contains("does not take"));
        assert!(parse_cond("alive and", &HashMap::new())
            .unwrap_err()
            .contains("expected a field"));
        assert!(parse_cond("a".repeat(2049).as_str(), &HashMap::new())
            .unwrap_err()
            .contains("longer than 2048"));
        // 17 nested parens exceed the depth limit.
        let deep = "(".repeat(17) + "alive" + &")".repeat(17);
        assert!(parse_cond(&deep, &HashMap::new())
            .unwrap_err()
            .contains("nested deeper than 16"));
    }

    #[test]
    fn references_walk() {
        let mut tags = HashMap::new();
        tags.insert("fast".to_string(), true);
        let mut scope = CondScope {
            tags: Some(tags),
            ..Default::default()
        };
        scope.checks.insert("health".to_string(), true);
        let c = parse_cond_scoped("tag(fast) and passes(health)", scope)
            .unwrap()
            .unwrap();
        let (tags, checks) = c.references();
        assert_eq!(tags, vec!["fast"]);
        assert_eq!(checks, vec!["health"]);
    }
}
