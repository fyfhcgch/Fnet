//! Custom detection rules: regex lines, JSON rules and a YARA subset.
//!
//! Port of ``fnet/utils/rules.py`` (stdlib semantics: same parsing,
//! matching, snippets and Chinese summaries).

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use fancy_regex::{Regex as FancyRegex, RegexBuilder as FancyRegexBuilder};
use regex::{Regex, RegexBuilder};
use serde_json::Value;

use crate::context::CancelToken;
use crate::tshark::TShark;

pub const MAX_RULES: usize = 2000;
pub const MAX_MATCHES: usize = 2000;
pub const MAX_RULE_FILE: u64 = 8 * 1024 * 1024;
pub const MAX_SNIPPET: usize = 240;
/// Backtracking steps allowed for the fancy-regex fallback (ReDoS guard).
pub const MAX_BACKTRACKS: usize = 1_000_000;
/// Approximate compiled-size limit for both regex engines.
pub const MAX_REGEX_SIZE: usize = 8 * 1024 * 1024;
const MAX_EXPR_DEPTH: usize = 256;

/// tshark fields used to recover payload text from a capture.
pub const SCAN_FIELDS: &[&str] = &[
    "frame.number",
    "frame.time_relative",
    "_ws.col.protocol",
    "data.data",
    "tcp.payload",
    "udp.payload",
    "dns.qry.name",
    "http.request.full_uri",
    "http.host",
];

const LEVELS: &[&str] = &["debug", "info", "good", "warn", "error"];

/// One compiled rule pattern: the linear-time ``regex`` crate is tried first
/// and ``fancy-regex`` is used as a fallback for Python features the fast
/// engine cannot compile (lookaround, backreferences, conditionals).
#[derive(Debug, Clone)]
pub enum Pattern {
    Fast(Regex),
    Fancy(FancyRegex),
}

impl Pattern {
    pub fn is_match(&self, text: &str) -> bool {
        match self {
            Pattern::Fast(regex) => regex.is_match(text),
            Pattern::Fancy(regex) => regex.is_match(text).unwrap_or(false),
        }
    }

    /// Byte offsets of the first match, or ``None`` when unmatched/errored.
    pub fn find(&self, text: &str) -> Option<(usize, usize)> {
        match self {
            Pattern::Fast(regex) => regex
                .find(text)
                .map(|found| (found.start(), found.end())),
            Pattern::Fancy(regex) => regex
                .find(text)
                .ok()
                .flatten()
                .map(|found| (found.start(), found.end())),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Pattern::Fast(regex) => regex.as_str(),
            Pattern::Fancy(regex) => regex.as_str(),
        }
    }

    pub fn is_fancy(&self) -> bool {
        matches!(self, Pattern::Fancy(_))
    }
}

impl From<Regex> for Pattern {
    fn from(regex: Regex) -> Self {
        Pattern::Fast(regex)
    }
}

impl From<FancyRegex> for Pattern {
    fn from(regex: FancyRegex) -> Self {
        Pattern::Fancy(regex)
    }
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub name: String,
    pub patterns: Vec<Pattern>,
    pub mode: String,
    pub count: i64,
    pub expression: String,
    pub description: String,
    pub tags: Vec<String>,
    pub level: String,
}

impl Rule {
    pub fn new(name: &str, patterns: Vec<Regex>) -> Self {
        Rule::with_patterns(
            name,
            patterns.into_iter().map(Pattern::Fast).collect(),
        )
    }

    pub fn with_patterns(name: &str, patterns: Vec<Pattern>) -> Self {
        Rule {
            name: name.to_string(),
            patterns,
            mode: "any".to_string(),
            count: 1,
            expression: String::new(),
            description: String::new(),
            tags: Vec::new(),
            level: "warn".to_string(),
        }
    }

    /// Return ``(matched, hit_count)`` for one text blob.
    pub fn matches(&self, text: &str) -> (bool, usize) {
        if self.patterns.is_empty() {
            return (false, 0);
        }
        let hits = self
            .patterns
            .iter()
            .filter(|pattern| pattern.is_match(text))
            .count();
        match self.mode.as_str() {
            "all" => (hits == self.patterns.len(), hits),
            "count" => (hits as i64 >= self.count.max(1), hits),
            "expr" => (eval_expression(&self.expression, &self.patterns, text), hits),
            _ => (hits > 0, hits),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuleMatch {
    pub rule: String,
    pub tags: Vec<String>,
    pub level: String,
    pub frame: String,
    pub time: String,
    pub protocol: String,
    pub hits: usize,
    pub summary: String,
    pub detail: String,
}

fn push_codepoint_escape(out: &mut String, value: u32) {
    if value <= 0x7f {
        out.push_str(&format!("\\x{:02x}", value));
    } else {
        out.push_str(&format!("\\x{{{:x}}}", value));
    }
}

fn translate_python_regex(pattern: &str) -> Option<String> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len());
    let mut index = 0usize;
    let mut in_class = false;
    let mut class_first = false;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '\\' && index + 1 < chars.len() {
            let next = chars[index + 1];
            if in_class {
                class_first = false;
            }
            if next.is_ascii_digit() {
                // Python treats \0... and 3-digit octal escapes as characters;
                // shorter numbers stay backreferences for fancy-regex.
                let mut end = index + 2;
                while end < chars.len()
                    && end < index + 4
                    && ('0'..='7').contains(&chars[end])
                {
                    end += 1;
                }
                let digit_count = end - (index + 1);
                let is_octal = next == '0' || digit_count >= 3;
                if is_octal {
                    let digits: String = chars[index + 1..end].iter().collect();
                    if let Ok(value) = u32::from_str_radix(&digits, 8) {
                        if value <= 0o377 {
                            push_codepoint_escape(&mut out, value);
                            index = end;
                            continue;
                        }
                    }
                }
                out.push('\\');
                out.push(next);
                index += 2;
                continue;
            }
            if next.is_ascii_alphanumeric() {
                match next {
                    'Z' => out.push_str("\\z"),
                    'v' => out.push_str("\\x0b"),
                    'f' => out.push_str("\\x0c"),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            } else if "\\.+*?()|[]{}^$".contains(next) {
                out.push('\\');
                out.push(next);
            } else if next.is_ascii() {
                out.push_str(&format!("\\x{:02x}", next as u32));
            } else {
                out.push_str(&format!("\\x{{{:x}}}", next as u32));
            }
            index += 2;
            continue;
        }
        if !in_class && ch == '[' {
            in_class = true;
            class_first = true;
            out.push(ch);
            index += 1;
            continue;
        }
        if in_class {
            if ch == ']' && !class_first {
                in_class = false;
            } else if class_first && ch == '^' {
                // still at the first position of the class
            } else {
                class_first = false;
            }
            out.push(ch);
            index += 1;
            continue;
        }
        if ch == '('
            && index + 2 < chars.len()
            && chars[index + 1] == '?'
            && chars[index + 2] == '#'
        {
            // Python comment group (?#...): drop it. An unterminated
            // comment is invalid and must not compile as an empty pattern.
            index += 3;
            while index < chars.len() && chars[index] != ')' {
                index += 1;
            }
            if index >= chars.len() {
                return None;
            }
            index += 1;
            continue;
        }
        out.push(ch);
        index += 1;
    }
    Some(out)
}

enum NamedGroups {
    Absent,
    Invalid,
    Translated(String),
}

fn is_valid_group_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|ch| ch.is_alphanumeric() || ch == '_')
}

/// Rewrite Python named groups/backrefs/conditionals to numbered ones so
/// fancy-regex can handle them together with numeric backreferences.
fn translate_named_groups(pattern: &str) -> NamedGroups {
    if !pattern.contains("(?P<") && !pattern.contains("(?P=") && !pattern.contains("(?(") {
        return NamedGroups::Absent;
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len());
    let mut index = 0usize;
    let mut groups = 0usize;
    let mut names: HashMap<String, usize> = HashMap::new();
    let mut in_class = false;
    let mut class_first = false;
    let mut changed = false;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '\\' && index + 1 < chars.len() {
            if in_class {
                class_first = false;
            }
            out.push(ch);
            out.push(chars[index + 1]);
            index += 2;
            continue;
        }
        if !in_class && ch == '[' {
            in_class = true;
            class_first = true;
            out.push(ch);
            index += 1;
            continue;
        }
        if in_class {
            if ch == ']' && !class_first {
                in_class = false;
            } else if class_first && ch == '^' {
                // still at the first position of the class
            } else {
                class_first = false;
            }
            out.push(ch);
            index += 1;
            continue;
        }
        if ch == '(' {
            if index + 3 < chars.len()
                && chars[index + 1] == '?'
                && chars[index + 2] == 'P'
                && chars[index + 3] == '<'
            {
                let mut end = index + 4;
                while end < chars.len() && chars[end] != '>' {
                    end += 1;
                }
                if end >= chars.len() {
                    return NamedGroups::Invalid;
                }
                let name: String = chars[index + 4..end].iter().collect();
                if !is_valid_group_name(&name) || names.contains_key(&name) {
                    return NamedGroups::Invalid;
                }
                groups += 1;
                names.insert(name, groups);
                out.push('(');
                index = end + 1;
                changed = true;
                continue;
            }
            if index + 3 < chars.len()
                && chars[index + 1] == '?'
                && chars[index + 2] == 'P'
                && chars[index + 3] == '='
            {
                let mut end = index + 4;
                while end < chars.len() && chars[end] != ')' {
                    end += 1;
                }
                if end >= chars.len() {
                    return NamedGroups::Invalid;
                }
                let name: String = chars[index + 4..end].iter().collect();
                let Some(number) = names.get(&name) else {
                    return NamedGroups::Invalid;
                };
                out.push_str("(?:\\");
                out.push_str(&number.to_string());
                out.push(')');
                index = end + 1;
                changed = true;
                continue;
            }
            if index + 2 < chars.len()
                && chars[index + 1] == '?'
                && chars[index + 2] == '('
            {
                let cond_start = index + 3;
                let mut end = cond_start;
                while end < chars.len() && chars[end] != ')' {
                    end += 1;
                }
                if end >= chars.len() {
                    return NamedGroups::Invalid;
                }
                let cond: String = chars[cond_start..end].iter().collect();
                let trimmed = cond.trim();
                let numeric = !trimmed.is_empty()
                    && trimmed.chars().all(|ch| ch.is_ascii_digit());
                let oniguruma =
                    trimmed.starts_with('<') || trimmed.starts_with('\'');
                if numeric || oniguruma {
                    out.push_str("(?(");
                    out.push_str(&cond);
                    out.push(')');
                    index = end + 1;
                    continue;
                }
                let Some(number) = names.get(trimmed) else {
                    return NamedGroups::Invalid;
                };
                out.push_str(&format!("(?({number})"));
                index = end + 1;
                changed = true;
                continue;
            }
            if index + 1 < chars.len() && chars[index + 1] == '?' {
                // non-capturing or special group
            } else {
                groups += 1;
            }
            out.push('(');
            index += 1;
            continue;
        }
        out.push(ch);
        index += 1;
    }
    if changed {
        NamedGroups::Translated(out)
    } else {
        NamedGroups::Absent
    }
}

fn build_fast_pattern(source: &str, case_insensitive: bool) -> Option<Regex> {
    RegexBuilder::new(source)
        .multi_line(true)
        .case_insensitive(case_insensitive)
        .size_limit(MAX_REGEX_SIZE)
        .build()
        .ok()
}

fn build_fancy_pattern(source: &str, case_insensitive: bool) -> Option<FancyRegex> {
    // fancy-regex only exposes case_insensitive on its builder, so inject the
    // Python MULTILINE (and nocase) flags inline.
    let mut prefixed = String::with_capacity(source.len() + 5);
    prefixed.push_str(if case_insensitive { "(?mi)" } else { "(?m)" });
    prefixed.push_str(source);
    let mut builder = FancyRegexBuilder::new(&prefixed);
    builder
        .case_insensitive(case_insensitive)
        .backtrack_limit(MAX_BACKTRACKS)
        .delegate_size_limit(MAX_REGEX_SIZE);
    builder.build().ok()
}

fn compile_pattern(pattern: &str, case_insensitive: bool) -> Option<Pattern> {
    if let Some(regex) = build_fast_pattern(pattern, case_insensitive) {
        return Some(Pattern::Fast(regex));
    }
    let translated = match translate_python_regex(pattern) {
        Some(translated) => translated,
        None => return None,
    };
    if translated != pattern {
        if let Some(regex) = build_fast_pattern(&translated, case_insensitive) {
            return Some(Pattern::Fast(regex));
        }
    }
    let named = translate_named_groups(&translated);
    let named_source = match named {
        NamedGroups::Invalid => return None,
        NamedGroups::Translated(source) => Some(source),
        NamedGroups::Absent => None,
    };
    if let Some(source) = named_source.as_deref() {
        if let Some(regex) = build_fancy_pattern(source, case_insensitive) {
            return Some(Pattern::Fancy(regex));
        }
    }
    if let Some(regex) = build_fancy_pattern(&translated, case_insensitive) {
        return Some(Pattern::Fancy(regex));
    }
    if translated != pattern {
        if let Some(regex) = build_fancy_pattern(pattern, case_insensitive) {
            return Some(Pattern::Fancy(regex));
        }
    }
    None
}

fn token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\$[A-Za-z0-9_]+|and|or|not|\(|\)").unwrap())
}

fn eval_expression(expression: &str, patterns: &[Pattern], text: &str) -> bool {
    let mut names: HashMap<String, bool> = HashMap::new();
    for (index, pattern) in patterns.iter().enumerate() {
        let number = index + 1;
        let matched = pattern.is_match(text);
        names.insert(format!("$s{number}"), matched);
        if let Some(ch) = char::from_u32('a' as u32 + (number as u32) - 1) {
            names.insert(format!("${ch}"), matched);
        }
    }
    let fallback = || names.values().any(|value| *value);
    let lowered = expression.to_lowercase();
    let tokens: Vec<String> = token_re()
        .find_iter(&lowered)
        .map(|mat| mat.as_str().to_string())
        .collect();
    if tokens.is_empty() {
        return fallback();
    }
    let converted: Vec<Token> = tokens
        .iter()
        .map(|token| match token.as_str() {
            "and" => Token::And,
            "or" => Token::Or,
            "not" => Token::Not,
            "(" => Token::LParen,
            ")" => Token::RParen,
            other => Token::Bool(*names.get(other).unwrap_or(&false)),
        })
        .collect();
    let mut parser = ExprParser {
        tokens: converted,
        pos: 0,
        failed: false,
        depth: 0,
    };
    let value = parser.parse_or();
    if parser.failed || parser.pos != parser.tokens.len() {
        return fallback();
    }
    value
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    And,
    Or,
    Not,
    LParen,
    RParen,
    Bool(bool),
}

struct ExprParser {
    tokens: Vec<Token>,
    pos: usize,
    failed: bool,
    depth: usize,
}

impl ExprParser {
    fn peek(&self) -> Option<Token> {
        self.tokens.get(self.pos).copied()
    }

    fn parse_or(&mut self) -> bool {
        let mut left = self.parse_and();
        while self.peek() == Some(Token::Or) {
            self.pos += 1;
            let right = self.parse_and();
            left = left || right;
        }
        left
    }

    fn parse_and(&mut self) -> bool {
        let mut left = self.parse_not();
        while self.peek() == Some(Token::And) {
            self.pos += 1;
            let right = self.parse_not();
            left = left && right;
        }
        left
    }

    fn parse_not(&mut self) -> bool {
        let mut negate = false;
        while self.peek() == Some(Token::Not) {
            self.pos += 1;
            negate = !negate;
        }
        let value = self.parse_primary();
        if negate {
            !value
        } else {
            value
        }
    }

    fn parse_primary(&mut self) -> bool {
        match self.peek() {
            Some(Token::Bool(value)) => {
                self.pos += 1;
                value
            }
            Some(Token::LParen) => {
                self.pos += 1;
                if self.depth >= MAX_EXPR_DEPTH {
                    self.failed = true;
                    return false;
                }
                self.depth += 1;
                let value = self.parse_or();
                self.depth -= 1;
                if self.peek() == Some(Token::RParen) {
                    self.pos += 1;
                    value
                } else {
                    self.failed = true;
                    false
                }
            }
            _ => {
                self.failed = true;
                false
            }
        }
    }
}

fn truthy(value: Option<&Value>) -> Option<&Value> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::Bool(flag)) if !*flag => None,
        Some(Value::Number(number)) => {
            if number.as_f64().map(|n| n == 0.0).unwrap_or(false) {
                None
            } else {
                value
            }
        }
        Some(Value::String(text)) if text.is_empty() => None,
        Some(Value::Array(items)) if items.is_empty() => None,
        Some(Value::Object(map)) if map.is_empty() => None,
        other => other,
    }
}

fn py_str(value: &Value) -> String {
    match value {
        Value::Null => "None".to_string(),
        Value::String(text) => text.clone(),
        Value::Bool(flag) => if *flag { "True" } else { "False" }.to_string(),
        Value::Number(number) => number.to_string(),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(py_repr).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Object(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(key, item)| format!("{}: {}", py_repr(&Value::String(key.clone())), py_repr(item)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

fn py_repr(value: &Value) -> String {
    match value {
        Value::String(text) => {
            if text.contains('\'') && !text.contains('"') {
                format!("\"{}\"", text.replace('\\', "\\\\"))
            } else {
                format!(
                    "'{}'",
                    text.replace('\\', "\\\\").replace('\'', "\\'")
                )
            }
        }
        other => py_str(other),
    }
}

/// Format a string list like Python's ``str(list)`` for finding extras.
pub fn py_list_repr(items: &[String]) -> String {
    let parts: Vec<String> = items
        .iter()
        .map(|item| py_repr(&Value::String(item.clone())))
        .collect();
    format!("[{}]", parts.join(", "))
}

fn truthy_str(value: Option<&Value>) -> String {
    match truthy(value) {
        Some(item) => py_str(item),
        None => String::new(),
    }
}

fn parse_count(value: Option<&Value>) -> i64 {
    let Some(item) = truthy(value) else {
        return 1;
    };
    match item {
        Value::Bool(flag) => if *flag { 1 } else { 0 },
        Value::Number(number) => number
            .as_i64()
            .or_else(|| {
                number
                    .as_f64()
                    .filter(|f| f.is_finite())
                    .map(|f| f.trunc() as i64)
            })
            .unwrap_or(1),
        Value::String(text) => {
            let trimmed = text.trim();
            if let Ok(value) = trimmed.parse::<i64>() {
                value
            } else {
                trimmed
                    .parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite())
                    .map(|f| f.trunc() as i64)
                    .unwrap_or(1)
            }
        }
        _ => 1,
    }
}

fn extract_section<'a>(body: &'a str, header: &str, stops: &[&str]) -> Option<&'a str> {
    let header_re = Regex::new(&format!(r"(?m)^\s*{}\s*:\s*", regex::escape(header))).ok()?;
    let mat = header_re.find(body)?;
    let start = mat.end();
    let rest = &body[start..];
    let mut end = rest.len();
    for stop in stops {
        let stop_re =
            Regex::new(&format!(r"(?m)^\s*(?:{})\s*:", stop)).ok()?;
        if let Some(found) = stop_re.find(rest) {
            if found.start() < end {
                end = found.start();
            }
        }
    }
    Some(&rest[..end])
}

fn string_to_pattern(value: &str, modifiers: &str) -> Option<Pattern> {
    let lower = modifiers.to_lowercase();
    let nocase = lower.contains("nocase") || modifiers.split_whitespace().any(|t| t == "i");
    let fullword = lower.contains("fullword");
    let wide_value;
    let value = if lower.contains("wide") {
        let mut wide = String::new();
        for (index, ch) in value.chars().enumerate() {
            if index > 0 {
                wide.push('\0');
            }
            wide.push(ch);
        }
        wide_value = wide;
        wide_value.as_str()
    } else {
        value
    };
    compile_string_pattern(value, nocase, fullword)
}

fn compile_string_pattern(value: &str, nocase: bool, fullword: bool) -> Option<Pattern> {
    let source = if value.starts_with('/') && value.ends_with('/') {
        let inner = if value.len() >= 2 {
            &value[1..value.len() - 1]
        } else {
            ""
        };
        inner.to_string()
    } else {
        regex::escape(value)
    };
    let source = if fullword {
        format!("(?<![A-Za-z0-9])(?:{source})(?![A-Za-z0-9])")
    } else {
        source
    };
    compile_pattern(&source, nocase)
}

fn parse_yara_rule(
    name: &str,
    tags_text: Option<&str>,
    body: &str,
) -> Option<Rule> {
    let tags: Vec<String> = tags_text
        .unwrap_or("")
        .split(|ch: char| ch.is_whitespace() || ch == ',')
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect();
    let mut rule = Rule::with_patterns(name, Vec::new());
    rule.tags = tags;
    if let Some(meta) = extract_section(body, "meta", &["strings", "condition"]) {
        let kv_re = Regex::new(r#"(\w+)\s*=\s*"([^"]*)""#).unwrap();
        for caps in kv_re.captures_iter(meta) {
            let key = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let value = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if key == "description" || key == "desc" {
                rule.description = value.to_string();
            } else if key == "severity" || key == "level" {
                rule.level = value.trim().to_lowercase();
            }
        }
    }
    if let Some(strings) = extract_section(body, "strings", &["condition"]) {
        for raw_line in strings.lines() {
            let line = raw_line.trim();
            if line.is_empty() || !line.starts_with('$') {
                continue;
            }
            let value = match line.split_once('=') {
                Some((_, rest)) => rest.trim(),
                None => "",
            };
            let mut value = value.to_string();
            let mut modifiers = String::new();
            if value.starts_with('/') {
                if let Some(end) = value.rfind('/') {
                    if end > 0 {
                        modifiers = value[end + 1..].to_string();
                        value = value[..=end].to_string();
                    }
                }
            } else if value.starts_with('"') {
                if let Some(offset) = value[1..].find('"') {
                    let end = offset + 1;
                    modifiers = value[end + 1..].to_string();
                    value = value[..=end].to_string();
                }
            }
            let mut value = value.trim().to_string();
            if value.starts_with('"') && value.ends_with('"') && value.len() >= 2 {
                value = value[1..value.len() - 1].to_string();
            }
            if let Some(pattern) = string_to_pattern(&value, &modifiers) {
                rule.patterns.push(pattern);
            }
        }
    }
    if let Some(condition) = extract_section(body, "condition", &[]) {
        let text_condition = condition.trim().to_string();
        let lowered = text_condition.to_lowercase();
        let count_re = Regex::new(r"(\d+)\s+of\s+them").unwrap();
        if let Some(caps) = count_re.captures(&lowered) {
            rule.mode = "count".to_string();
            rule.count = caps
                .get(1)
                .and_then(|m| m.as_str().parse::<i64>().ok())
                .unwrap_or(i64::MAX);
        } else if lowered.contains("all of them") {
            rule.mode = "all".to_string();
        } else if lowered.contains("any of them") {
            rule.mode = "any".to_string();
        } else if !text_condition.is_empty() && text_condition.contains('$') {
            rule.mode = "expr".to_string();
            rule.expression = text_condition;
        } else if !rule.patterns.is_empty() {
            rule.mode = "any".to_string();
        }
    }
    if rule.patterns.is_empty() {
        return None;
    }
    Some(rule)
}

/// Parse the supported YARA-like subset.
pub fn parse_yara(text: &str) -> Vec<Rule> {
    let block_re = Regex::new(
        r"(?ms)^\s*rule\s+([A-Za-z0-9_]+)\s*(?::\s*([\w\s,]+))?\{(.*?)^\s*\}",
    )
    .unwrap();
    let mut rules: Vec<Rule> = Vec::new();
    for caps in block_re.captures_iter(text) {
        if rules.len() >= MAX_RULES {
            break;
        }
        let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let tags = caps.get(2).map(|m| m.as_str());
        let body = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        if let Some(rule) = parse_yara_rule(name, tags, body) {
            rules.push(rule);
        }
    }
    rules
}

fn line_rule_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([A-Za-z0-9_.\-]+)\s*[=:]\s*(.+)$").unwrap())
}

/// One regular expression per line (``name = regex`` names a rule).
pub fn parse_line_rules(text: &str) -> Vec<Rule> {
    let mut rules: Vec<Rule> = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        let number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if rules.len() >= MAX_RULES {
            break;
        }
        let mut name = format!("line_{number}");
        let mut body = line.to_string();
        if !line.starts_with('(') && !line.starts_with('[') && !line.starts_with('\\') {
            if let Some(caps) = line_rule_re().captures(line) {
                if let (Some(name_match), Some(body_match)) = (caps.get(1), caps.get(2)) {
                    name = name_match.as_str().to_string();
                    body = body_match.as_str().trim().to_string();
                }
            }
        }
        if let Some(pattern) = compile_pattern(&body, false) {
            rules.push(Rule::with_patterns(&name, vec![pattern]));
        }
    }
    rules
}

/// Parse the JSON rule format (``{"rules": [...]}`` or a bare list).
pub fn parse_json(text: &str) -> Vec<Rule> {
    let data: Value = match serde_json::from_str(text) {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };
    let items: &Vec<Value> = match &data {
        Value::Object(map) => match map.get("rules") {
            Some(Value::Array(items)) => items,
            _ => return Vec::new(),
        },
        Value::Array(items) => items,
        _ => return Vec::new(),
    };
    let mut rules: Vec<Rule> = Vec::new();
    for item in items.iter().take(MAX_RULES) {
        let Some(object) = item.as_object() else {
            continue;
        };
        let primary = truthy_str(object.get("name"));
        let name_raw = if primary.is_empty() {
            truthy_str(object.get("id"))
        } else {
            primary
        };
        let name = name_raw.trim().to_string();
        let raw_patterns = truthy(object.get("patterns"))
            .or_else(|| truthy(object.get("pattern")))
            .or_else(|| truthy(object.get("regex")));
        let Some(raw_patterns) = raw_patterns else {
            continue;
        };
        let pattern_values: Vec<String> = match raw_patterns {
            Value::String(text) => vec![text.clone()],
            Value::Array(items) => items.iter().map(py_str).collect(),
            _ => continue,
        };
        if name.is_empty() {
            continue;
        }
        let mut compiled: Vec<Pattern> = Vec::new();
        for value in &pattern_values {
            if let Some(pattern) = compile_pattern(value, false) {
                compiled.push(pattern);
            }
        }
        if compiled.is_empty() {
            continue;
        }
        let mut mode = {
            let raw = truthy_str(object.get("mode"));
            if raw.is_empty() {
                "any".to_string()
            } else {
                raw.to_lowercase()
            }
        };
        if mode != "any" && mode != "all" && mode != "count" {
            mode = "any".to_string();
        }
        let count = parse_count(object.get("count"));
        let tags: Vec<String> = match object.get("tags") {
            Some(Value::String(text)) => {
                if text.is_empty() {
                    Vec::new()
                } else {
                    vec![text.clone()]
                }
            }
            Some(Value::Array(items)) => items.iter().map(py_str).collect(),
            _ => Vec::new(),
        };
        let description = truthy_str(object.get("description"));
        let level_raw = truthy_str(object.get("level"));
        let level = if level_raw.is_empty() {
            "warn".to_string()
        } else {
            level_raw.to_lowercase()
        };
        rules.push(Rule {
            name,
            patterns: compiled,
            mode,
            count,
            expression: String::new(),
            description,
            tags,
            level,
        });
    }
    rules
}

/// Detect the rule syntax and parse it into :class:`Rule` objects.
pub fn parse_rules(text: &str, suffix: &str) -> Vec<Rule> {
    let suffix_lower = suffix.to_lowercase();
    let lstripped = text.trim_start();
    if suffix_lower == ".json" || lstripped.starts_with('{') || lstripped.starts_with('[') {
        return parse_json(text);
    }
    static DETECT: OnceLock<Regex> = OnceLock::new();
    let detect = DETECT.get_or_init(|| {
        Regex::new(r"(?m)^\s*rule\s+[A-Za-z0-9_]+\s*(?::|\{)").unwrap()
    });
    if detect.is_match(text) {
        return parse_yara(text);
    }
    parse_line_rules(text)
}

/// Load and compile a rule file.
pub fn load_rules(path: &Path) -> Result<Vec<Rule>, String> {
    let target = crate::paths::expanduser(&path.to_string_lossy());
    if !target.is_file() {
        return Err(format!("规则文件不存在: {}", target.display()));
    }
    let metadata = fs::metadata(&target)
        .map_err(|err| format!("无法读取规则文件 {}: {err}", target.display()))?;
    if metadata.len() > MAX_RULE_FILE {
        return Err("规则文件过大（上限 8 MiB）".to_string());
    }
    let bytes = fs::read(&target)
        .map_err(|err| format!("无法读取规则文件 {}: {err}", target.display()))?;
    let text = String::from_utf8_lossy(&bytes);
    let suffix = target
        .extension()
        .map(|ext| format!(".{}", ext.to_string_lossy().to_lowercase()))
        .unwrap_or_default();
    let rules = parse_rules(&text, &suffix);
    if rules.is_empty() {
        return Err("规则文件中没有可用的规则".to_string());
    }
    Ok(rules)
}

/// Short printable excerpt around the first hit (character based, like Python).
pub fn snippet(text: &str, pattern: Option<&Pattern>) -> String {
    if let Some(pattern) = pattern {
        if let Some((found_start, _found_end)) = pattern.find(text) {
            let start_chars = text[..found_start].chars().count();
            let start = start_chars.saturating_sub(40);
            let excerpt: String = text.chars().skip(start).take(MAX_SNIPPET).collect();
            return excerpt.replace('\n', " ");
        }
    }
    text.chars().take(MAX_SNIPPET).collect::<String>().replace('\n', " ")
}

fn match_text_limit(
    rules: &[Rule],
    text: &str,
    frame: &str,
    time: &str,
    protocol: &str,
    limit: usize,
) -> Vec<RuleMatch> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut hits: Vec<RuleMatch> = Vec::new();
    for rule in rules {
        let (matched, count) = rule.matches(text);
        if !matched {
            continue;
        }
        let excerpt = snippet(text, rule.patterns.first());
        let label = if rule.description.is_empty() {
            rule.name.clone()
        } else {
            format!("{}（{}）", rule.name, rule.description)
        };
        let level = if LEVELS.contains(&rule.level.as_str()) {
            rule.level.clone()
        } else {
            "warn".to_string()
        };
        let protocol_label = if protocol.is_empty() { "数据" } else { protocol };
        let frame_label = if frame.is_empty() { "-" } else { frame };
        hits.push(RuleMatch {
            rule: rule.name.clone(),
            tags: rule.tags.clone(),
            level,
            frame: frame.to_string(),
            time: time.to_string(),
            protocol: protocol.to_string(),
            hits: count,
            summary: format!("自定义规则命中：{label}"),
            detail: format!(
                "{protocol_label} 帧 {frame_label} 命中 {count}/{} 个表达式；片段：{excerpt}",
                rule.patterns.len()
            ),
        });
        if hits.len() >= limit {
            break;
        }
    }
    hits
}

/// Match every rule against one payload and return finding records.
pub fn match_text(
    rules: &[Rule],
    text: &str,
    frame: &str,
    time: &str,
    protocol: &str,
) -> Vec<RuleMatch> {
    match_text_limit(rules, text, frame, time, protocol, MAX_MATCHES)
}

/// Decode one tshark hex payload field, tolerating separators.
pub fn decode_payload(value: &str) -> String {
    let raw: String = value.chars().filter(|ch| ch.is_ascii_hexdigit()).collect();
    if raw.len() < 2 || raw.len() % 2 != 0 {
        return String::new();
    }
    let Ok(data) = hex::decode(&raw) else {
        return String::new();
    };
    match std::str::from_utf8(&data) {
        Ok(text) => text.to_string(),
        Err(_) => data.iter().map(|&byte| byte as char).collect(),
    }
}

/// Match rules against already fetched tshark rows (pure helper for tests).
pub fn scan_rows(
    rules: &[Rule],
    rows: &[Vec<String>],
    cancel: Option<&CancelToken>,
    limit: usize,
) -> Vec<RuleMatch> {
    let mut found: Vec<RuleMatch> = Vec::new();
    for row in rows {
        if cancel.map(|token| token.is_set()).unwrap_or(false) {
            break;
        }
        let mut values: Vec<String> = row.clone();
        if values.len() < SCAN_FIELDS.len() {
            values.resize(SCAN_FIELDS.len(), String::new());
        }
        let frame = values[0].clone();
        let time = values[1].clone();
        let protocol = values[2].clone();
        let mut chunks: Vec<String> = Vec::new();
        for (offset, field_value) in values[3..].iter().enumerate() {
            let index = offset + 3;
            if field_value.is_empty() {
                continue;
            }
            let text = if index <= 5 {
                decode_payload(field_value)
            } else {
                field_value.clone()
            };
            if !text.is_empty() {
                chunks.push(text);
            }
        }
        if chunks.is_empty() {
            continue;
        }
        let payload = chunks.join("\n");
        found.extend(match_text(rules, &payload, &frame, &time, &protocol));
        if found.len() >= limit {
            break;
        }
    }
    found.truncate(limit);
    found
}

/// Scan packet payloads in a capture and return rule hits.
pub fn scan_pcap(
    rules: &[Rule],
    pcap: &str,
    tshark: Option<&TShark>,
    cancel: Option<&CancelToken>,
    limit: usize,
) -> Vec<RuleMatch> {
    let Some(tshark) = tshark else {
        return Vec::new();
    };
    if rules.is_empty() {
        return Vec::new();
    }
    let fields: Vec<String> = SCAN_FIELDS.iter().map(|s| s.to_string()).collect();
    let rows = tshark.fields(pcap, &fields, "", None, cancel, false);
    scan_rows(rules, &rows, cancel, limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compiled(pattern: &str) -> Pattern {
        compile_pattern(pattern, false).unwrap()
    }

    #[test]
    fn any_all_count_expr_modes() {
        let mut rule = Rule::with_patterns("r", vec![compiled("password="), compiled("token=")]);
        assert_eq!(rule.matches("see password=abc"), (true, 1));
        assert_eq!(rule.matches("password= a token= b"), (true, 2));
        assert_eq!(rule.matches("nothing"), (false, 0));

        rule.mode = "all".into();
        let all = Rule {
            patterns: vec![compiled("user"), compiled("pass")],
            mode: "all".into(),
            ..Rule::with_patterns("r", Vec::new())
        };
        assert_eq!(all.matches("user pass"), (true, 2));
        assert_eq!(all.matches("user only"), (false, 1));

        let count = Rule {
            patterns: vec![compiled("a"), compiled("b"), compiled("c")],
            mode: "count".into(),
            count: 2,
            ..Rule::with_patterns("r", Vec::new())
        };
        assert_eq!(count.matches("a only"), (false, 1));
        assert_eq!(count.matches("a and b"), (true, 2));

        let expr = Rule {
            patterns: vec![compiled("user"), compiled("pass"), compiled("admin")],
            mode: "expr".into(),
            expression: "not $a or ($b and $c)".into(),
            ..Rule::with_patterns("r", Vec::new())
        };
        assert_eq!(expr.matches("user"), (false, 1));
        assert_eq!(expr.matches("pass admin"), (true, 2));
    }

    #[test]
    fn no_patterns_never_matches_and_bad_expr_falls_back() {
        let empty = Rule::with_patterns("r", Vec::new());
        assert_eq!(empty.matches("anything"), (false, 0));
        let pattern = compiled("user");
        assert!(eval_expression("$a and", &[pattern.clone()], "user"));
        assert!(!eval_expression("$a and", &[pattern], "nothing"));
    }

    #[test]
    fn parse_line_rules_matches_python() {
        let parsed = parse_line_rules("flag\\{[^}]+\\}\n# comment\n\npassword=");
        let names: Vec<&str> = parsed.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["line_1", "line_4"]);
        assert!(parsed[0].patterns[0].is_match("flag{abc}"));
        assert!(parsed[1].patterns[0].is_match("password=x"));

        let parsed = parse_line_rules("secret = password=\\w+\nother: token\\s*[:=]");
        let names: Vec<&str> = parsed.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["secret", "other"]);

        assert!(parse_line_rules("bad [").is_empty());
        assert_eq!(
            parse_line_rules("ok123\nbad [").len(),
            parse_line_rules("ok123").len()
        );

        let parsed = parse_line_rules("password=\\w+");
        assert_eq!(parsed[0].name, "password");
        assert!(parsed[0].patterns[0].is_match("anything123"));
        let escaped = parse_line_rules("password\\=");
        assert_ne!(escaped[0].name, "password");
        assert!(escaped[0].patterns[0].is_match("see password=x"));
        assert!(!escaped[0].patterns[0].is_match("passwordx"));
    }

    #[test]
    fn parse_json_rules_matches_python() {
        let text = r#"{"rules": [
            {"name": "cred", "pattern": "password=", "description": "clear text credential", "level": "error", "tags": ["credential"], "mode": "any"},
            {"name": "multi", "patterns": ["user=", "pass="], "mode": "all"}
        ]}"#;
        let parsed = parse_json(text);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].level, "error");
        assert_eq!(parsed[0].description, "clear text credential");
        assert_eq!(parsed[0].tags, vec!["credential"]);
        assert_eq!(parsed[1].mode, "all");

        let parsed = parse_json(r#"[{"name": "r1", "regex": "abc"}]"#);
        assert_eq!(parsed[0].name, "r1");

        let parsed = parse_json(
            r#"[{"pattern": "no-name"}, {"name": "no-patterns"}, {"name": "bad-regex", "pattern": "["}, "not-a-dict"]"#,
        );
        assert!(parsed.is_empty());

        let parsed = parse_json(r#"{"rules": [{"name": "r", "pattern": "a", "mode": "weird"}]}"#);
        assert_eq!(parsed[0].mode, "any");
        assert!(parse_json("{not json").is_empty());
        assert!(parse_json("not json at all").is_empty());
    }

    const YARA: &str = r#"
    rule credential_leak : credential clear
    {
        meta:
            description = "password in clear text"
            severity = "error"
        strings:
            $a = "password=" nocase
            $b = /passwd\s*[:=]/ nocase
        condition:
            any of them
    }

    rule two_strings
    {
        strings:
            $a = "alpha"
            $b = "beta"
        condition:
            2 of them
    }

    rule all_required
    {
        strings:
            $a = "user"
            $b = "pass"
        condition:
            all of them
    }

    rule expression_rule
    {
        strings:
            $a = "user"
            $b = "pass"
        condition:
            $a and not $b
    }
    "#;

    #[test]
    fn parse_yara_matches_python() {
        let parsed = parse_yara(YARA);
        let names: Vec<&str> = parsed.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["credential_leak", "two_strings", "all_required", "expression_rule"]
        );
        let rule = &parsed[0];
        assert_eq!(rule.tags, vec!["credential", "clear"]);
        assert_eq!(rule.description, "password in clear text");
        assert_eq!(rule.level, "error");
        assert_eq!(rule.mode, "any");
        assert!(rule.patterns[0].is_match("PASSWORD=admin"));
        assert!(rule.patterns[1].is_match("Passwd: secret"));

        let count = &parsed[1];
        assert_eq!(count.mode, "count");
        assert_eq!(count.count, 2);
        assert_eq!(count.matches("alpha beta"), (true, 2));
        assert_eq!(count.matches("alpha only"), (false, 1));

        let all = &parsed[2];
        assert_eq!(all.mode, "all");
        assert!(!all.matches("user only").0);

        let expr = &parsed[3];
        assert_eq!(expr.mode, "expr");
        assert_eq!(expr.expression, "$a and not $b");
        assert!(expr.matches("user").0);
        assert!(!expr.matches("user pass").0);

        let wide = parse_yara(
            "rule wide_rule\n{\n strings:\n $a = \"AB\" wide\n condition:\n any of them\n}\n",
        );
        assert!(wide[0].patterns[0].is_match("A\0B"));

        let empty = parse_yara("rule empty\n{\n condition:\n true\n}\n");
        assert!(empty.is_empty());

        assert_eq!(parse_rules(YARA, "").len(), 4);
        assert_eq!(parse_rules("flag\\{[^}]+\\}", "")[0].name, "line_1");
        let json = r#"{"rules": [{"name": "j", "pattern": "abc"}]}"#;
        assert_eq!(parse_rules(json, "")[0].name, "j");
        assert_eq!(parse_rules(json, ".json")[0].name, "j");
    }

    #[test]
    fn load_rules_error_messages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.txt");
        fs::write(&path, "flag\\{[^}]+\\}\n").unwrap();
        let parsed = load_rules(&path).unwrap();
        assert_eq!(parsed[0].name, "line_1");

        let json_path = dir.path().join("rules.json");
        fs::write(&json_path, r#"{"rules": [{"name": "j", "pattern": "abc"}]}"#).unwrap();
        assert_eq!(load_rules(&json_path).unwrap()[0].name, "j");

        let missing = dir.path().join("missing.txt");
        let err = load_rules(&missing).unwrap_err();
        assert!(err.contains("规则文件不存在"));

        let empty = dir.path().join("empty.txt");
        fs::write(&empty, "# only a comment\n").unwrap();
        let err = load_rules(&empty).unwrap_err();
        assert!(err.contains("没有可用的规则"));

        let big = dir.path().join("big.txt");
        fs::write(&big, vec![b'a'; (MAX_RULE_FILE + 1) as usize]).unwrap();
        let err = load_rules(&big).unwrap_err();
        assert!(err.contains("规则文件过大"));
    }

    #[test]
    fn match_text_and_snippet_match_python() {
        let mut rule = Rule::with_patterns("cred", vec![compiled("password=\\w+")]);
        rule.description = "明文口令".into();
        rule.level = "good".into();
        rule.tags = vec!["tag".into()];
        let text = format!("{}password=hunter2{}", "x".repeat(60), "y".repeat(80));
        let hits = match_text(&[rule.clone()], &text, "7", "12:00:01", "HTTP");
        assert_eq!(hits.len(), 1);
        let hit = &hits[0];
        assert_eq!(hit.rule, "cred");
        assert_eq!(hit.level, "good");
        assert_eq!(hit.frame, "7");
        assert_eq!(hit.hits, 1);
        assert!(hit.summary.contains("明文口令"));
        assert!(hit.detail.contains("password=hunter2"));

        let mut bogus = Rule::with_patterns("r", vec![compiled("a")]);
        bogus.level = "bogus".into();
        assert_eq!(match_text(&[bogus], "aaa", "", "", "")[0].level, "warn");
        assert!(match_text(&[Rule::with_patterns("r", Vec::new())], "", "", "", "").is_empty());

        let many: Vec<Rule> = (0..20)
            .map(|i| Rule::with_patterns(&format!("r{i}"), vec![compiled("hit")]))
            .collect();
        let hits = match_text_limit(&many, "hit", "", "", "", 5);
        assert_eq!(hits.len(), 5);

        let long = format!("{}flag{{here}}{}", "a".repeat(100), "b".repeat(300));
        let result = snippet(&long, Some(&compiled("flag\\{[^}]+\\}")));
        assert!(result.contains("flag{here}"));
        assert!(result.chars().count() <= MAX_SNIPPET);
        assert_eq!(
            snippet(&"x".repeat(500), Some(&compiled("zzz"))),
            "x".repeat(MAX_SNIPPET)
        );
    }

    #[test]
    fn decode_payload_and_scan_rows() {
        assert_eq!(decode_payload(&hex::encode("flag{r}")), "flag{r}");
        assert_eq!(decode_payload("66:6c:61:67"), "flag");
        assert_eq!(decode_payload("abc"), "");
        assert_eq!(decode_payload(""), "");
        assert_eq!(decode_payload(&hex::encode("caf\u{e9}".as_bytes())), "caf\u{e9}");

        let rule = Rule::with_patterns("cred", vec![compiled("password=\\w+")]);
        let rows = vec![
            vec![
                "5".into(),
                "12.5".into(),
                "HTTP".into(),
                hex::encode("password=admin"),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],
            vec![
                "6".into(),
                "12.6".into(),
                "DNS".into(),
                String::new(),
                String::new(),
                String::new(),
                "evil.example.com".into(),
                String::new(),
                String::new(),
            ],
            vec![
                "7".into(),
                "12.7".into(),
                "TCP".into(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],
        ];
        let hits = scan_rows(&[rule.clone()], &rows, None, MAX_MATCHES);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].frame, "5");
        assert_eq!(hits[0].protocol, "HTTP");

        let cancel = CancelToken::new();
        cancel.set();
        assert!(scan_rows(&[rule.clone()], &rows, Some(&cancel), MAX_MATCHES).is_empty());

        let mut many_rows = Vec::new();
        for i in 0..10 {
            many_rows.push(vec![
                i.to_string(),
                String::new(),
                String::new(),
                hex::encode("password=x"),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ]);
        }
        let rule2 = parse_line_rules("password=\\w+\n").remove(0);
        assert_eq!(scan_rows(&[rule2], &many_rows, None, 3).len(), 3);
        assert!(scan_pcap(&[rule], "x.pcap", None, None, MAX_MATCHES).is_empty());
    }

    #[test]
    fn legacy_rule_new_accepts_regex_patterns() {
        let rule = Rule::new(
            "legacy",
            vec![
                Regex::new("password=\\w+").unwrap(),
                Regex::new("token=").unwrap(),
            ],
        );
        assert_eq!(rule.patterns.len(), 2);
        assert!(rule.patterns[0].is_match("password=abc"));
        assert!(rule.matches("password=abc").0);
        assert_eq!(snippet("hello", None), "hello");
    }

    #[test]
    fn py_list_repr_matches_python() {
        assert_eq!(py_list_repr(&[]), "[]");
        assert_eq!(
            py_list_repr(&["credential".into(), "clear".into()]),
            "['credential', 'clear']"
        );
    }

    #[test]
    fn lookaround_lookbehind_and_backrefs() {
        let ahead = compiled("user(?=name)");
        assert!(ahead.is_match("username"));
        assert!(!ahead.is_match("userpass"));

        let neg_ahead = compiled("foo(?!bar)");
        assert!(neg_ahead.is_match("foobaz"));
        assert!(!neg_ahead.is_match("foobar"));

        let behind = compiled("(?<=user=)\\w+");
        assert!(behind.is_match("user=admin"));
        assert_eq!(behind.find("user=admin"), Some((5, 10)));
        assert!(!behind.is_match("pass=admin"));
        assert!(behind.is_fancy());

        let alt_behind = compiled("(?<=user=|pass=)\\w+");
        assert!(alt_behind.is_match("pass=123"));
        assert!(!alt_behind.is_match("name=123"));

        let neg_behind = compiled("(?<!not )admin");
        assert!(neg_behind.is_match("admin"));
        assert!(neg_behind.is_match("is admin"));
        assert!(!neg_behind.is_match("not admin"));

        let backref = compiled("(\\w+)=\\1");
        assert!(backref.is_match("abc=abc"));
        assert!(!backref.is_match("abc=def"));
        assert!(backref.is_fancy());

        let named = compiled("(?P<word>\\w+)-(?P=word)");
        assert!(named.is_match("abc-abc"));
        assert!(!named.is_match("abc-def"));
        assert!(named.is_fancy());

        let conditional = compiled("^(a)?(?(1)b|c)$");
        assert!(conditional.is_match("ab"));
        assert!(conditional.is_match("c"));
        assert!(!conditional.is_match("ac"));
    }

    #[test]
    fn named_groups_mix_with_numeric_backrefs_and_conditionals() {
        let mixed = compiled("^(?P<a>x)(y)\\2$");
        assert!(mixed.is_match("xyy"));
        assert!(!mixed.is_match("xyz"));

        let cond = compiled("^(?P<a>x)?(?(a)y|z)$");
        assert!(cond.is_match("xy"));
        assert!(cond.is_match("z"));
        assert!(!cond.is_match("x"));
        assert!(!cond.is_match("y"));

        let named_backref = compiled("(?P<word>\\w+)-(?P=word)");
        assert!(named_backref.is_match("abc-abc"));
        assert!(!named_backref.is_match("abc-def"));

        assert!(compile_pattern("(?P<a>x)(?P<a>y)", false).is_none());
        assert!(compile_pattern("(?P<a>x)(?P=b)", false).is_none());
        assert!(compile_pattern("(?P<bad name>x)", false).is_none());
        assert!(compile_pattern("(?(?=a)b|c)", false).is_none());
    }

    #[test]
    fn inline_flags_and_python_anchors() {
        let ci = compiled("(?i)secret");
        assert!(ci.is_match("SECRET"));
        assert!(!ci.is_match("secrat"));

        let scoped = compiled("(?i:foo)bar");
        assert!(scoped.is_match("FOObar"));
        assert!(!scoped.is_match("fooBAR"));

        let dotall = compiled("(?s)a.b");
        assert!(dotall.is_match("a\nb"));
        assert!(!compiled("a.b").is_match("a\nb"));

        assert!(compiled("^foo$").is_match("bar\nfoo\nbaz"));
        let multiline_fancy = compiled("(?<=^)foo$");
        assert!(multiline_fancy.is_match("bar\nfoo\nbaz"));
        assert!(!multiline_fancy.is_match("bar\nxfoo"));

        let end_anchor = compiled("\\Afoo\\Z");
        assert!(end_anchor.is_match("foo"));
        assert!(!end_anchor.is_match("foo\n"));
        assert!(!end_anchor.is_match("xfoo"));
        let fancy_end = compiled("(?<=x)foo\\Z");
        assert!(fancy_end.is_match("xfoo"));
        assert!(!fancy_end.is_match("xfoo\n"));
        let fancy_start = compiled("\\A(?=foo)foo");
        assert!(fancy_start.is_match("foo"));
        assert!(!fancy_start.is_match("xfoo"));

        let ci_behind = compile_pattern("(?<=user=)admin", true).unwrap();
        assert!(ci_behind.is_match("USER=ADMIN"));
        assert!(!ci_behind.is_match("USER=guest"));

        let ci_fancy_inline = compiled("(?i)(?=foo)foo");
        assert!(ci_fancy_inline.is_match("FOO"));
        let dotall_fancy = compiled("(?s)(?=a.)a.");
        assert!(dotall_fancy.is_match("a\n"));
    }

    #[test]
    fn python_regex_translation_compat() {
        assert!(compiled("password\\=").is_match("password=x"));
        assert!(!compiled("password\\=").is_match("passwordx"));
        assert!(compiled("(?#comment)abc").is_match("abc"));
        assert!(compile_pattern("(?#unfinished", false).is_none());
        let trailing_digit = compiled("^(?P<x>a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(?P=x)0$");
        assert!(trailing_digit.is_match("abcdefghija0"));
        assert!(!trailing_digit.is_match("abcdefghijj"));
        assert!(compiled("\\101").is_match("A"));
        assert!(compiled("\\x41\\u0042").is_match("AB"));
        assert!(compiled("\\v\\f").is_match("\x0b\x0c"));
        assert!(compiled("[\\=]").is_match("="));
        assert!(compiled("\\0").is_match("\0"));
        assert!(compiled("(?<=a)\\Z").is_match("a"));
        assert!(!compiled("(?<=a)\\Z").is_match("ab"));
        assert!(compile_pattern("\\400", false).is_none());
        assert!(compile_pattern("bad [", false).is_none());
        assert!(compile_pattern("(a)\\2", false).is_none());
        assert!(compile_pattern("(?<=a+)b", false).is_none());
        assert!(compile_pattern("(?P=missing)", false).is_none());
    }

    #[test]
    fn zero_width_patterns_do_not_loop() {
        for pattern in ["^", "$", "\\b", "(?=a)", "(?<=a)", "(?=)", "a*"] {
            let compiled_pattern = compiled(pattern);
            assert!(compiled_pattern.is_match("abc"), "{pattern}");
            assert!(compiled_pattern.find("abc").is_some(), "{pattern}");
            let rule = Rule::with_patterns("z", vec![compiled_pattern]);
            assert!(rule.matches("abc").0, "{pattern}");
        }
        let result = snippet("abc", Some(&compiled("(?=a)")));
        assert_eq!(result, "abc");
        let result = snippet("abc", Some(&compiled("(?<=b)")));
        assert_eq!(result, "abc");
    }

    #[test]
    fn fancy_backtrack_limit_guards_redos() {
        let start = std::time::Instant::now();
        let lookahead = compiled("(?=(a+)+b)a");
        assert!(lookahead.is_fancy());
        assert!(!lookahead.is_match(&"a".repeat(40)));
        let backref = compiled("(a+)+b\\1");
        assert!(backref.is_fancy());
        assert!(!backref.is_match(&"a".repeat(40)));
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn parse_line_json_and_yara_with_fancy_patterns() {
        let lines = parse_line_rules(
            "look = user(?=name)\nbackref = (\\w+)=\\1\nbad = [\n",
        );
        let names: Vec<&str> = lines.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["look", "backref"]);
        assert!(lines[0].matches("username").0);
        assert!(lines[1].matches("abc=abc").0);

        let json = parse_json(
            r#"{"rules": [
                {"name": "look", "pattern": "foo(?=bar)"},
                {"name": "multi", "patterns": ["(?<=user=)\\w+", "(\\w+)=\\1"], "mode": "all"}
            ]}"#,
        );
        assert_eq!(json.len(), 2);
        assert!(json[0].matches("foobar").0);
        assert!(json[1].matches("user=abc abc=abc").0);
        assert!(!json[1].matches("user=abc abc=def").0);

        let yara = r#"
        rule fancy_yara : credential
        {
            meta:
                description = "fancy patterns"
                severity = "error"
            strings:
                $a = /(?<=user=)\w+/ nocase
                $b = /(\w+)=\1/
            condition:
                $a and $b
        }

        rule fullword_rule
        {
            strings:
                $a = "cat" fullword
                $b = /c.t/ nocase fullword
            condition:
                2 of them
        }

        rule huge_count
        {
            strings:
                $a = "x"
            condition:
                999999999999999999999 of them
        }
        "#;
        let parsed = parse_yara(yara);
        let names: Vec<&str> = parsed.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["fancy_yara", "fullword_rule", "huge_count"]);
        let fancy_rule = &parsed[0];
        assert_eq!(fancy_rule.mode, "expr");
        assert_eq!(fancy_rule.description, "fancy patterns");
        assert_eq!(fancy_rule.level, "error");
        assert!(fancy_rule.matches("USER=admin token=token").0);
        assert!(!fancy_rule.matches("USER=admin token=other").0);
        assert!(fancy_rule.patterns.iter().all(|p| p.is_fancy()));

        let fullword = &parsed[1];
        assert_eq!(fullword.mode, "count");
        assert_eq!(fullword.count, 2);
        assert!(fullword.matches("a cat! CAT.").0);
        assert!(!fullword.matches("concatenate").0);
        assert!(!fullword.matches("cat1").0);
        assert!(fullword.matches("cat_1 c.t").0);
        assert!(!parsed[2].matches("x").0);
        assert_eq!(parsed[2].count, i64::MAX);
    }

    #[test]
    fn json_count_overflow_and_deep_inputs_do_not_panic() {
        let parsed = parse_json(r#"[{"name":"a","pattern":"x","count":"1e309"}]"#);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].count, 1);
        assert!(parse_json(r#"[{"name":"a","pattern":"x","count":1e309}]"#).is_empty());

        let deep = format!("{}x{}", "(".repeat(600), ")".repeat(600));
        assert!(parse_line_rules(&deep).is_empty());
        assert!(parse_line_rules(&"(".repeat(80)).is_empty());
        let yara = format!(
            "rule deep\n{{\n strings:\n  $a = /{deep}/\n condition:\n  any of them\n}}\n"
        );
        assert!(parse_yara(&yara).is_empty());

        let deep_expr = format!("{}$a{}", "(".repeat(5000), ")".repeat(5000));
        let rule = Rule::with_patterns("deep", vec![compiled("user")]);
        assert!(eval_expression(&deep_expr, &rule.patterns, "user"));
        assert!(!eval_expression(&deep_expr, &rule.patterns, "nothing"));
        let odd_nots = format!("{}$a", "not ".repeat(10_001));
        assert!(!eval_expression(&odd_nots, &rule.patterns, "user"));
        let even_nots = format!("{}$a", "not ".repeat(10_000));
        assert!(eval_expression(&even_nots, &rule.patterns, "user"));
    }
}
