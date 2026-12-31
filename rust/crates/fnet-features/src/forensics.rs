//! Cross-protocol credential correlation and authentication timeline.
//!
//! Port of the credential-correlation part of ``fnet/features/forensics.py``:
//! ``forensics.correlate`` and ``forensics.timeline``.  The log-import handler
//! lives in [`crate::evidence`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

use fnet_core::context::FeatureContext;
use fnet_core::findings;
use fnet_core::flag::find_flags;
use regex::Regex;
use serde_json::{Map, Value};

use crate::common::{clean_cell, table};
use crate::logs::{csv_line, py_truthy_str};

const PROTOCOL_ALIASES: &[(&str, &str)] = &[
    ("http", "http"),
    ("https", "http"),
    ("basic", "http"),
    ("ftp", "ftp"),
    ("redis", "redis"),
    ("mongodb", "mongodb"),
    ("mongo", "mongodb"),
    ("postgres", "postgres"),
    ("postgresql", "postgres"),
    ("pgsql", "postgres"),
    ("ldap", "ldap"),
    ("smb", "smb"),
    ("smb2", "smb"),
    ("ntlm", "ntlm"),
    ("kerberos", "kerberos"),
    ("mysql", "mysql"),
    ("wifi", "wifi"),
    ("wpa", "wifi"),
    ("winrm", "winrm"),
    ("rdp", "rdp"),
];

const ACCOUNT_KEYS: &[&str] = &[
    "user", "username", "account", "login", "email", "uname", "userid",
];
const SECRET_KEYS: &[&str] = &["pass", "password", "passwd", "pwd", "secret", "token"];

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CredRecord {
    pub protocol: String,
    pub account: String,
    pub secret: String,
    pub hash: String,
    pub host: String,
    pub frames: Vec<String>,
    pub sources: Vec<String>,
    pub kinds: Vec<String>,
    pub level: String,
    pub detail: String,
    pub summary: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct TimelineEvent {
    pub frame: String,
    pub time: String,
    pub kind: String,
    pub level: String,
    pub event: String,
    pub summary: String,
    pub feature: String,
}

// ---------------------------------------------------------------------------
// Regexes
// ---------------------------------------------------------------------------

fn host_field_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:host|server|bssid|target)\s*[:=]?\s*([^\s,;]+)").unwrap()
    })
}

fn url_host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(?:https?|ftp)://([^/\s:]+)").unwrap())
}

fn host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap())
}

fn pair_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:认证|auth|登录|login|bind|basic|密码|password)\s*[:=]?\s*([^\s:/]+)[:/]([^\s,;]+)",
        )
        .unwrap()
    })
}

fn kv_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(user(?:name)?|account|login|email|pass(?:word|wd)?|pwd|token|secret)\s*[:=]\s*['"]?([^"',}\s;]+)"#,
        )
        .unwrap()
    })
}

fn domain_user_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b([A-Za-z0-9_.-]+)\\([A-Za-z0-9_.$-]+)").unwrap())
}

fn hash_account_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b([^\s:]+)::([^:\s]+):").unwrap())
}

fn ftp_verb_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^FTP (USER|PASS|ACCT) ").unwrap())
}

fn protocol_patterns() -> &'static Vec<(&'static str, &'static str, Regex)> {
    static RE: OnceLock<Vec<(&'static str, &'static str, Regex)>> = OnceLock::new();
    RE.get_or_init(|| {
        PROTOCOL_ALIASES
            .iter()
            .map(|(name, alias)| {
                (
                    *name,
                    *alias,
                    Regex::new(&format!(r"\b{}\b", regex::escape(name))).unwrap(),
                )
            })
            .collect()
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn extra_object(item: &Value) -> Option<&Map<String, Value>> {
    item.get("extra").and_then(|value| value.as_object())
}

fn normalise_protocol(value: &str) -> String {
    let text = value.trim().to_lowercase();
    for (name, alias) in PROTOCOL_ALIASES {
        if text == *name {
            return (*alias).to_string();
        }
    }
    text
}

fn protocol_from(item: &Value, text: &str) -> String {
    if let Some(extra) = extra_object(item) {
        if let Some(value) = extra.get("protocol") {
            let raw = py_truthy_str(Some(value));
            if !raw.is_empty() {
                return normalise_protocol(&raw);
            }
        }
    }
    let lowered = text.to_lowercase();
    if lowered.contains("http/2") || lowered.contains("basic") || lowered.contains("authorization")
    {
        return "http".to_string();
    }
    for (name, alias, pattern) in protocol_patterns() {
        if pattern.is_match(&lowered) {
            let _ = name;
            return (*alias).to_string();
        }
    }
    "other".to_string()
}

fn split_patterns(value: Option<&Value>) -> Vec<String> {
    let mut patterns: Vec<String> = Vec::new();
    match value {
        Some(Value::Array(items)) => {
            for item in items {
                let text = crate::logs::py_value_str(item);
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    patterns.push(trimmed.to_string());
                }
            }
        }
        other => {
            let raw = py_truthy_str(other);
            for part in raw.split(|ch: char| ch == ';' || ch == '\n') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    patterns.push(trimmed.to_string());
                }
            }
        }
    }
    patterns
}

fn first_host(text: &str) -> String {
    if let Some(captures) = host_field_re().captures(text) {
        if let Some(group) = captures.get(1) {
            return group.as_str().trim_matches(|ch| matches!(ch, '[' | ']' | '(' | ')')).to_string();
        }
    }
    if let Some(captures) = url_host_re().captures(text) {
        if let Some(group) = captures.get(1) {
            return group.as_str().trim_matches(|ch| matches!(ch, '[' | ']' | '(' | ')')).to_string();
        }
    }
    if let Some(found) = host_re().find(text) {
        return found
            .as_str()
            .trim_matches(|ch| matches!(ch, '[' | ']' | '(' | ')'))
            .to_string();
    }
    String::new()
}

fn pair_from_text(text: &str) -> (String, String) {
    let Some(captures) = pair_re().captures(text) else {
        return (String::new(), String::new());
    };
    let account = captures
        .get(1)
        .map(|item| item.as_str().to_string())
        .unwrap_or_default();
    let secret = captures
        .get(2)
        .map(|item| item.as_str().to_string())
        .unwrap_or_default();
    if matches!(
        account.to_lowercase().as_str(),
        "user" | "username" | "account" | "login"
    ) {
        return (String::new(), String::new());
    }
    (account, secret)
}

fn from_text(text: &str) -> (String, String) {
    let mut account = String::new();
    let mut secret = String::new();
    for captures in kv_re().captures_iter(text) {
        let key = captures
            .get(1)
            .map(|item| item.as_str().to_lowercase())
            .unwrap_or_default();
        let value = captures
            .get(2)
            .map(|item| item.as_str().trim().to_string())
            .unwrap_or_default();
        if value.is_empty() {
            continue;
        }
        if ACCOUNT_KEYS.contains(&key.as_str()) && account.is_empty() {
            account = value;
        } else if SECRET_KEYS.contains(&key.as_str()) && secret.is_empty() {
            secret = value;
        }
    }
    if account.is_empty() && secret.is_empty() {
        let (pair_account, pair_secret) = pair_from_text(text);
        account = pair_account;
        secret = pair_secret;
    }
    if account.is_empty() {
        if let Some(captures) = domain_user_re().captures(text) {
            let domain = captures.get(1).map(|item| item.as_str()).unwrap_or("");
            let user = captures.get(2).map(|item| item.as_str()).unwrap_or("");
            if !domain.is_empty() && !user.is_empty() {
                account = format!("{domain}\\{user}");
            }
        }
    }
    (account, secret)
}

fn hash_account(text: &str) -> String {
    if let Some(captures) = hash_account_re().captures(text) {
        let user = captures.get(1).map(|item| item.as_str()).unwrap_or("");
        let domain = captures.get(2).map(|item| item.as_str()).unwrap_or("");
        return format!("{domain}\\{user}");
    }
    String::new()
}

// ---------------------------------------------------------------------------
// Credential parsing / merging
// ---------------------------------------------------------------------------

pub fn parse_credential(item: &Value) -> Option<CredRecord> {
    if !item.is_object() {
        return None;
    }
    let kind = py_truthy_str(item.get("kind"));
    if kind != "credential" && kind != "hash" {
        return None;
    }
    let summary = py_truthy_str(item.get("summary"));
    let detail = py_truthy_str(item.get("detail"));
    let text = match (summary.is_empty(), detail.is_empty()) {
        (true, true) => String::new(),
        (true, false) => detail.clone(),
        (false, true) => summary.clone(),
        (false, false) => format!("{summary}\n{detail}"),
    };
    let protocol = protocol_from(item, &text);
    let extra = extra_object(item);
    let mut account = extra
        .and_then(|map| map.get("account"))
        .map(|value| py_truthy_str(Some(value)).trim().to_string())
        .unwrap_or_default();
    let mut secret = extra
        .and_then(|map| map.get("secret"))
        .map(|value| py_truthy_str(Some(value)).trim().to_string())
        .unwrap_or_default();
    let mut hashed = extra
        .and_then(|map| map.get("hash"))
        .map(|value| py_truthy_str(Some(value)).trim().to_string())
        .unwrap_or_default();
    let (text_account, text_secret) = from_text(&text);
    if account.is_empty() {
        account = text_account;
    }
    if secret.is_empty() {
        secret = text_secret;
    }
    if hashed.is_empty() && kind == "hash" {
        hashed = detail.trim().to_string();
    }
    if account.is_empty() && !hashed.is_empty() {
        account = hash_account(&hashed);
    }
    if account.is_empty() && secret.is_empty() && hashed.is_empty() {
        return None;
    }
    let host_from_extra = extra
        .and_then(|map| map.get("host"))
        .map(|value| py_truthy_str(Some(value)).trim().to_string())
        .unwrap_or_default();
    let host = if host_from_extra.is_empty() {
        first_host(&text)
    } else {
        host_from_extra
    };
    let frame = item.get("frame");
    let frames = if json_truthy(frame) {
        vec![py_truthy_str(frame)]
    } else {
        Vec::new()
    };
    let feature = item.get("feature");
    let sources = if json_truthy(feature) {
        vec![py_truthy_str(feature)]
    } else {
        Vec::new()
    };
    let level_raw = py_truthy_str(item.get("level"));
    let level = if level_raw.is_empty() {
        "info".to_string()
    } else {
        level_raw
    };
    Some(CredRecord {
        protocol,
        account: clean_cell(&account, 160),
        secret: clean_cell(&secret, 300),
        hash: clean_cell(&hashed, 1200),
        host: clean_cell(&host, 120),
        frames,
        sources,
        kinds: vec![kind],
        level,
        detail: clean_cell(&detail, 500),
        summary: clean_cell(&summary, 300),
    })
}

fn json_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().map(|f| f != 0.0).unwrap_or(true),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    }
}

fn extend_unique(target: &mut Vec<String>, items: &[String]) {
    for item in items {
        if !target.contains(item) {
            target.push(item.clone());
        }
    }
}

fn dedupe(values: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        if !out.contains(value) {
            out.push(value.clone());
        }
    }
    out
}

fn frame_key(value: &str) -> i64 {
    value
        .trim()
        .parse::<i64>()
        .unwrap_or(1_000_000_000_000)
}

fn merge(records: Vec<CredRecord>) -> Vec<CredRecord> {
    let mut merged: Vec<CredRecord> = Vec::new();
    let mut index: HashMap<(String, String, String, String, String), usize> = HashMap::new();
    for record in records {
        let key = (
            record.protocol.clone(),
            record.account.to_lowercase(),
            record.secret.clone(),
            record.hash.clone(),
            record.host.to_lowercase(),
        );
        if let Some(&position) = index.get(&key) {
            let current = &mut merged[position];
            let mut frames = current.frames.clone();
            extend_unique(&mut frames, &record.frames);
            current.frames = frames;
            let mut sources = current.sources.clone();
            extend_unique(&mut sources, &record.sources);
            current.sources = sources;
            let mut kinds = current.kinds.clone();
            extend_unique(&mut kinds, &record.kinds);
            current.kinds = kinds;
            if record.level == "good" {
                current.level = "good".to_string();
            }
        } else {
            index.insert(key, merged.len());
            merged.push(record);
        }
    }
    let mut secret_by_base: HashMap<(String, String, String), Vec<usize>> = HashMap::new();
    for (position, item) in merged.iter().enumerate() {
        if !item.secret.is_empty() || !item.hash.is_empty() {
            let base = (
                item.protocol.clone(),
                item.account.to_lowercase(),
                item.host.to_lowercase(),
            );
            secret_by_base.entry(base).or_default().push(position);
        }
    }
    let mut result: Vec<CredRecord> = Vec::new();
    for position in 0..merged.len() {
        let item = merged[position].clone();
        let base = (
            item.protocol.clone(),
            item.account.to_lowercase(),
            item.host.to_lowercase(),
        );
        if item.secret.is_empty() && item.hash.is_empty() && secret_by_base.contains_key(&base) {
            if let Some(targets) = secret_by_base.get(&base) {
                for &target in targets {
                    if target == position {
                        continue;
                    }
                    let item_frames = item.frames.clone();
                    let item_sources = item.sources.clone();
                    extend_unique(&mut merged[target].frames, &item_frames);
                    extend_unique(&mut merged[target].sources, &item_sources);
                }
            }
            continue;
        }
        result.push(item);
    }
    for item in &mut result {
        let unique = dedupe(&item.frames);
        let mut sorted = unique;
        sorted.sort_by_key(|value| frame_key(value));
        item.frames = sorted;
    }
    result
}

// ---------------------------------------------------------------------------
// fnmatchcase
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum PatternToken {
    Star,
    Any,
    Literal(char),
    Class { negate: bool, items: Vec<(char, char)> },
}

fn compile_pattern(pattern: &str) -> Vec<PatternToken> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens: Vec<PatternToken> = Vec::new();
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '*' {
            if !matches!(tokens.last(), Some(PatternToken::Star)) {
                tokens.push(PatternToken::Star);
            }
            index += 1;
        } else if ch == '?' {
            tokens.push(PatternToken::Any);
            index += 1;
        } else if ch == '[' {
            let mut scan = index + 1;
            if scan < chars.len() && chars[scan] == '!' {
                scan += 1;
            }
            if scan < chars.len() && chars[scan] == ']' {
                scan += 1;
            }
            while scan < chars.len() && chars[scan] != ']' {
                scan += 1;
            }
            if scan >= chars.len() {
                tokens.push(PatternToken::Literal('['));
                index += 1;
                continue;
            }
            let stuff: String = chars[index + 1..scan].iter().collect();
            let (negate, body) = if let Some(rest) = stuff.strip_prefix('!') {
                (true, rest.to_string())
            } else {
                (false, stuff)
            };
            let body_chars: Vec<char> = body.chars().collect();
            let mut items: Vec<(char, char)> = Vec::new();
            let mut cursor = 0usize;
            while cursor < body_chars.len() {
                if cursor + 2 < body_chars.len() && body_chars[cursor + 1] == '-' {
                    let start = body_chars[cursor];
                    let end = body_chars[cursor + 2];
                    if start <= end {
                        items.push((start, end));
                    }
                    cursor += 3;
                } else {
                    let value = body_chars[cursor];
                    items.push((value, value));
                    cursor += 1;
                }
            }
            tokens.push(PatternToken::Class { negate, items });
            index = scan + 1;
        } else {
            tokens.push(PatternToken::Literal(ch));
            index += 1;
        }
    }
    tokens
}

fn class_matches(negate: bool, items: &[(char, char)], ch: char) -> bool {
    let hit = items.iter().any(|(start, end)| *start <= ch && ch <= *end);
    if negate {
        !hit
    } else {
        hit
    }
}

fn fnmatchcase(name: &str, pattern: &str) -> bool {
    let tokens = compile_pattern(pattern);
    let chars: Vec<char> = name.chars().collect();
    let mut memo: HashMap<(usize, usize), bool> = HashMap::new();
    fn walk(
        tokens: &[PatternToken],
        chars: &[char],
        ti: usize,
        ni: usize,
        memo: &mut HashMap<(usize, usize), bool>,
    ) -> bool {
        if let Some(found) = memo.get(&(ti, ni)) {
            return *found;
        }
        let result = if ti >= tokens.len() {
            ni >= chars.len()
        } else {
            match &tokens[ti] {
                PatternToken::Star => {
                    walk(tokens, chars, ti + 1, ni, memo)
                        || (ni < chars.len() && walk(tokens, chars, ti, ni + 1, memo))
                }
                PatternToken::Any => {
                    ni < chars.len() && walk(tokens, chars, ti + 1, ni + 1, memo)
                }
                PatternToken::Literal(expected) => {
                    ni < chars.len()
                        && chars[ni] == *expected
                        && walk(tokens, chars, ti + 1, ni + 1, memo)
                }
                PatternToken::Class { negate, items } => {
                    ni < chars.len()
                        && class_matches(*negate, items, chars[ni])
                        && walk(tokens, chars, ti + 1, ni + 1, memo)
                }
            }
        };
        memo.insert((ti, ni), result);
        result
    }
    walk(&tokens, &chars, 0, 0, &mut memo)
}

// ---------------------------------------------------------------------------
// Public API (mirrors the pure Python helpers)
// ---------------------------------------------------------------------------

pub fn is_allowlisted(record: &CredRecord, patterns: Option<&Value>) -> bool {
    let patterns = split_patterns(patterns);
    if patterns.is_empty() {
        return false;
    }
    let haystack = format!(
        "{} {} {} {} {}",
        record.protocol, record.account, record.host, record.secret, record.summary
    )
    .to_lowercase();
    for pattern in patterns {
        let lowered = pattern.to_lowercase();
        if fnmatchcase(&haystack, &lowered) || haystack.contains(&lowered) {
            return true;
        }
    }
    false
}

pub fn correlate_credentials(
    items: &[Value],
    allowlist: Option<&Value>,
    min_secret: i64,
) -> Vec<CredRecord> {
    let minimum = min_secret.max(0) as usize;
    let mut records: Vec<CredRecord> = Vec::new();
    for item in items {
        let Some(record) = parse_credential(item) else {
            continue;
        };
        if is_allowlisted(&record, allowlist) {
            continue;
        }
        if !record.secret.is_empty() && record.secret.chars().count() < minimum {
            continue;
        }
        records.push(record);
    }
    let mut merged = merge(records);
    merged.sort_by(|a, b| {
        b.sources
            .len()
            .cmp(&a.sources.len())
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.account.cmp(&b.account))
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.secret.cmp(&b.secret))
    });
    merged
}

pub fn event_for(item: &Value) -> Option<TimelineEvent> {
    let kind = py_truthy_str(item.get("kind"));
    let summary = py_truthy_str(item.get("summary"));
    let detail = py_truthy_str(item.get("detail"));
    let level_raw = py_truthy_str(item.get("level"));
    let level = if level_raw.is_empty() {
        "info".to_string()
    } else {
        level_raw
    };
    let text = format!("{summary} {detail}").to_lowercase();
    let extra = extra_object(item);
    let mut event = String::new();
    if kind == "credential" || kind == "hash" {
        event = "登录/凭据".to_string();
        if kind.contains("hash") || text.contains("netntlm") {
            event = "凭据获取".to_string();
        }
        let success_flag = extra
            .and_then(|map| map.get("success"))
            .map(|value| py_truthy_str(Some(value)).to_lowercase())
            .unwrap_or_default();
        if text.contains("成功")
            || text.contains("success")
            || matches!(success_flag.as_str(), "1" | "true" | "yes")
            || detail.contains("状态: 2")
            || detail.contains("状态: 3")
        {
            event = "登录成功".to_string();
        } else if text.contains("失败")
            || text.contains("fail")
            || matches!(success_flag.as_str(), "0" | "false" | "no")
            || detail.contains("状态: 401")
            || text.contains(" 401")
        {
            event = "登录失败".to_string();
        }
    } else if kind == "file" {
        if text.contains("write")
            || text.contains("写入")
            || text.contains("上传")
            || text.contains("stor")
        {
            event = "文件写入".to_string();
        } else if text.contains("read")
            || text.contains("读取")
            || text.contains("下载")
            || text.contains("retr")
        {
            event = "文件读取".to_string();
        } else {
            event = "文件操作".to_string();
        }
    } else if kind == "webshell" {
        event = "Webshell 活动".to_string();
        if text.contains("内存马") {
            event = "内存马".to_string();
        }
    } else if kind == "sql" {
        event = "SQL 注入".to_string();
    } else if kind == "dns" {
        event = "DNS 隐蔽通道".to_string();
    } else if kind == "flag" {
        event = "Flag".to_string();
    } else if kind == "http" {
        event = "HTTP 请求".to_string();
    }
    if event.is_empty() {
        return None;
    }
    Some(TimelineEvent {
        frame: py_truthy_str(item.get("frame")),
        time: py_truthy_str(item.get("time")),
        kind,
        level,
        event,
        summary: clean_cell(&summary, 300),
        feature: py_truthy_str(item.get("feature")),
    })
}

pub fn build_timeline(items: &[Value]) -> Vec<TimelineEvent> {
    let mut events: Vec<TimelineEvent> = Vec::new();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    for item in items {
        let Some(event) = event_for(item) else {
            continue;
        };
        let key = (event.frame.clone(), event.event.clone(), event.summary.clone());
        if !seen.insert(key) {
            continue;
        }
        events.push(event);
    }
    if events
        .iter()
        .any(|event| event.summary.starts_with("FTP 登录"))
    {
        events.retain(|event| !ftp_verb_re().is_match(&event.summary));
    }
    events.sort_by(|a, b| {
        (frame_key(&a.frame), &a.time, &a.event).cmp(&(
            frame_key(&b.frame),
            &b.time,
            &b.event,
        ))
    });
    events
}

fn credential_csv(records: &[CredRecord]) -> String {
    let headers = [
        "协议",
        "账号",
        "密码",
        "哈希",
        "主机",
        "来源功能",
        "来源帧",
        "次数",
    ];
    let mut out = String::new();
    let header_cells: Vec<String> = headers.iter().map(|item| item.to_string()).collect();
    out.push_str(&csv_line(&header_cells));
    for record in records {
        let row = vec![
            record.protocol.clone(),
            record.account.clone(),
            record.secret.clone(),
            record.hash.clone(),
            record.host.clone(),
            record.sources.join(","),
            record.frames.join(","),
            record.frames.len().to_string(),
        ];
        out.push_str(&csv_line(&row));
    }
    out
}

fn timeline_text(events: &[TimelineEvent]) -> String {
    let mut lines: Vec<String> = vec!["帧\t时间\t类型\t事件\t来源功能\t摘要".to_string()];
    for event in events {
        lines.push(
            [
                event.frame.as_str(),
                event.time.as_str(),
                event.event.as_str(),
                event.summary.as_str(),
                event.feature.as_str(),
            ]
            .join("\t"),
        );
    }
    format!("{}\n", lines.join("\n"))
}

fn int_param(value: Option<&Value>, default: i64) -> i64 {
    let parsed = match value {
        None | Some(Value::Null) => None,
        Some(Value::Bool(flag)) => Some(if *flag { 1 } else { 0 }),
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_f64().filter(|f| f.is_finite()).map(|f| f.trunc() as i64)),
        Some(Value::String(text)) => text.trim().parse::<i64>().ok(),
        _ => None,
    };
    match parsed {
        Some(value) => value.max(0),
        None => default,
    }
}

fn flag_scan(ctx: &mut FeatureContext, records: &[CredRecord]) -> usize {
    let mut found = 0usize;
    for record in records {
        for (field, confidence) in [("secret", "高"), ("detail", "中"), ("hash", "中")] {
            let text = match field {
                "secret" => &record.secret,
                "detail" => &record.detail,
                _ => &record.hash,
            };
            for flag in find_flags(text) {
                found += 1;
                ctx.report(
                    &format!("凭据关联中发现 flag: {flag}（置信度 {confidence}）"),
                    "good",
                );
                let mut extra = BTreeMap::new();
                extra.insert("confidence".to_string(), confidence.to_string());
                extra.insert("source".to_string(), record.protocol.clone());
                ctx.add_finding(
                    "flag",
                    &flag,
                    "",
                    &format!(
                        "来源 {} {} 置信度 {confidence}",
                        record.protocol,
                        if record.account.is_empty() {
                            "-"
                        } else {
                            &record.account
                        }
                    ),
                    "good",
                    Some(extra),
                );
            }
        }
    }
    found
}

pub fn correlate(ctx: &mut FeatureContext) {
    let snapshot: Vec<Value> = ctx.findings.iter().map(findings::to_json).collect();
    let allowlist = ctx.param("cred_allowlist").cloned();
    let min_secret = int_param(ctx.param("cred_min_secret"), 0);
    let records = correlate_credentials(&snapshot, allowlist.as_ref(), min_secret);
    let events = build_timeline(&snapshot);
    ctx.report("===== 跨协议凭据关联 =====", "good");
    if records.is_empty() {
        ctx.report(
            "没有可关联的凭据（请先运行 HTTP/FTP/NTLM/LDAP/SMB2/数据库等提取功能）",
            "warn",
        );
    } else {
        let rows: Vec<Vec<String>> = records
            .iter()
            .map(|record| {
                let secret_display = if !record.secret.is_empty() {
                    record.secret.clone()
                } else if !record.hash.is_empty() {
                    record.hash.chars().take(60).collect()
                } else {
                    "-".to_string()
                };
                vec![
                    record.protocol.clone(),
                    record.account.clone(),
                    secret_display,
                    if record.host.is_empty() {
                        "-".to_string()
                    } else {
                        record.host.clone()
                    },
                    record.sources.join(","),
                    record.frames.join(","),
                    record.frames.len().to_string(),
                ]
            })
            .collect();
        table(
            ctx,
            "凭据汇总（已去重）",
            &[
                "协议".to_string(),
                "账号".to_string(),
                "密码/哈希".to_string(),
                "主机".to_string(),
                "来源".to_string(),
                "帧".to_string(),
                "次数".to_string(),
            ],
            &rows,
            200,
            160,
        );
        for record in &records {
            let sources = if record.sources.is_empty() {
                "-".to_string()
            } else {
                record.sources.join(",")
            };
            let frames = if record.frames.is_empty() {
                "-".to_string()
            } else {
                record.frames.join(",")
            };
            let account = if record.account.is_empty() {
                "-"
            } else {
                &record.account
            };
            let host = if record.host.is_empty() {
                "-"
            } else {
                &record.host
            };
            ctx.report(
                &format!(
                    "{} {account} @ {host} 来源 {sources} 帧 {frames}",
                    record.protocol
                ),
                if record.level == "good" {
                    "good"
                } else {
                    "info"
                },
            );
            let finding_frame = record
                .frames
                .iter()
                .take(8)
                .cloned()
                .collect::<Vec<_>>()
                .join(",");
            let mut extra = BTreeMap::new();
            extra.insert("protocol".to_string(), record.protocol.clone());
            extra.insert("account".to_string(), record.account.clone());
            extra.insert("host".to_string(), record.host.clone());
            extra.insert("sources".to_string(), sources.clone());
            extra.insert("frames".to_string(), frames.clone());
            ctx.add_finding(
                "credential",
                &format!("关联 {} {account} @ {host}", record.protocol),
                &finding_frame,
                &format!(
                    "来源功能: {sources}\n出现次数: {}",
                    record.frames.len()
                ),
                &record.level,
                Some(extra),
            );
        }
        let csv = credential_csv(&records);
        let _ = ctx.write_output_text("credentials_correlated.csv", &csv);
        flag_scan(ctx, &records);
    }
    ctx.report(
        &format!("===== 认证/文件时间线（{} 条）=====", events.len()),
        "good",
    );
    if !events.is_empty() {
        for event in events.iter().take(200) {
            ctx.report(
                &format!(
                    "[{}] {}: {}",
                    if event.frame.is_empty() {
                        "-"
                    } else {
                        &event.frame
                    },
                    event.event,
                    clean_cell(&event.summary, 220)
                ),
                if event.level == "good" {
                    "good"
                } else {
                    "info"
                },
            );
        }
        let text = timeline_text(&events);
        let _ = ctx.write_output_text("auth_timeline.txt", &text);
    } else {
        ctx.report("没有可用于时间线的凭据、文件或 Webshell 事件", "warn");
    }
    ctx.set_progress(100);
}

pub fn timeline(ctx: &mut FeatureContext) {
    let snapshot: Vec<Value> = ctx.findings.iter().map(findings::to_json).collect();
    let events = build_timeline(&snapshot);
    ctx.report("===== 认证/文件时间线 =====", "good");
    if events.is_empty() {
        ctx.report("没有可用于时间线的事件", "warn");
        return;
    }
    let rows: Vec<Vec<String>> = events
        .iter()
        .map(|item| {
            vec![
                item.frame.clone(),
                item.time.clone(),
                item.event.clone(),
                clean_cell(&item.summary, 180),
                item.feature.clone(),
            ]
        })
        .collect();
    table(
        ctx,
        "时间线",
        &[
            "帧".to_string(),
            "时间".to_string(),
            "事件".to_string(),
            "摘要".to_string(),
            "来源".to_string(),
        ],
        &rows,
        300,
        160,
    );
    let text = timeline_text(&events);
    let _ = ctx.write_output_text("auth_timeline.txt", &text);
    let detail = events
        .iter()
        .take(50)
        .map(|item| format!("[{}] {} {}", item.frame, item.event, item.summary))
        .collect::<Vec<_>>()
        .join("\n");
    ctx.add_finding(
        "log",
        &format!("认证时间线 {} 条事件", events.len()),
        "",
        &detail,
        "info",
        None,
    );
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn finding(kind: &str, summary: &str, frame: &str, detail: &str, extra: Value) -> Value {
        json!({
            "kind": kind,
            "summary": summary,
            "detail": detail,
            "frame": frame,
            "feature": "测试功能",
            "level": "good",
            "time": "12:00:00",
            "extra": extra,
        })
    }

    #[test]
    fn parses_basic_and_ftp_credentials() {
        let item = finding(
            "credential",
            "Basic 认证 admin:P@ssw0rd",
            "1",
            "GET /admin/",
            json!({"host": "ctf.local"}),
        );
        let record = parse_credential(&item).unwrap();
        assert_eq!(record.protocol, "http");
        assert_eq!(record.account, "admin");
        assert_eq!(record.secret, "P@ssw0rd");
        assert_eq!(record.host, "ctf.local");

        let ftp = finding(
            "credential",
            "FTP 登录 alice:s3cr3t",
            "1",
            "",
            json!({"protocol": "ftp", "account": "alice", "secret": "s3cr3t"}),
        );
        let record = parse_credential(&ftp).unwrap();
        assert_eq!(record.protocol, "ftp");
        assert_eq!(record.account, "alice");
        assert_eq!(record.secret, "s3cr3t");
    }

    #[test]
    fn parses_ntlm_hash_and_ldap() {
        let detail = "Administrator::WORKGROUP:aabbccddeeff0011:11223344556677889900aabbccddeeff:1122334455667788";
        let item = finding(
            "hash",
            "Administrator::WORKGROUP NetNTLMv1",
            "1",
            detail,
            json!({"protocol": "ntlm"}),
        );
        let record = parse_credential(&item).unwrap();
        assert_eq!(record.protocol, "ntlm");
        assert_eq!(record.account, "WORKGROUP\\Administrator");
        assert_eq!(record.hash, detail);

        let ldap = finding(
            "credential",
            "LDAP cn=admin:secret",
            "1",
            "",
            json!({"protocol": "ldap", "account": "cn=admin", "secret": "secret"}),
        );
        let record = parse_credential(&ldap).unwrap();
        assert_eq!(record.protocol, "ldap");
        assert_eq!(record.account, "cn=admin");

        let non = finding("file", "SMB2 写入 a.txt", "1", "", json!({}));
        assert!(parse_credential(&non).is_none());
    }

    #[test]
    fn merges_duplicates_and_drops_account_only() {
        let items = vec![
            finding(
                "credential",
                "Basic 认证 admin:pw",
                "1",
                "",
                json!({"protocol": "http", "account": "admin", "secret": "pw"}),
            ),
            finding(
                "credential",
                "HTTP/2 Basic admin:pw",
                "2",
                "",
                json!({"protocol": "http", "account": "admin", "secret": "pw"}),
            ),
        ];
        let records = correlate_credentials(&items, None, 0);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].frames, vec!["1", "2"]);
        assert_eq!(records[0].sources, vec!["测试功能"]);

        let items = vec![
            finding(
                "credential",
                "FTP USER alice",
                "1",
                "",
                json!({"protocol": "ftp", "account": "alice"}),
            ),
            finding(
                "credential",
                "FTP 登录 alice:s3cr3t",
                "2",
                "",
                json!({"protocol": "ftp", "account": "alice", "secret": "s3cr3t"}),
            ),
        ];
        let records = correlate_credentials(&items, None, 0);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].secret, "s3cr3t");
        assert_eq!(records[0].frames, vec!["1", "2"]);
    }

    #[test]
    fn allowlist_and_min_secret_filter() {
        let items = vec![
            finding(
                "credential",
                "Basic 认证 guest:guest",
                "1",
                "",
                json!({"protocol": "http", "account": "guest", "secret": "guest"}),
            ),
            finding(
                "credential",
                "Basic 认证 admin:abc",
                "1",
                "",
                json!({"protocol": "http", "account": "admin", "secret": "abc"}),
            ),
            finding(
                "credential",
                "Basic 认证 root:strongpass",
                "1",
                "",
                json!({"protocol": "http", "account": "root", "secret": "strongpass"}),
            ),
        ];
        let allow = Value::String("guest".to_string());
        let records = correlate_credentials(&items, Some(&allow), 5);
        assert_eq!(
            records.iter().map(|item| item.account.as_str()).collect::<Vec<_>>(),
            vec!["root"]
        );
        assert!(is_allowlisted(&records[0], Some(&Value::String("*root*".to_string()))));
        assert!(!is_allowlisted(&records[0], Some(&Value::String("guest".to_string()))));
        assert!(fnmatchcase("guest.local", "*guest*"));
        assert!(fnmatchcase("abc", "a?c"));
        assert!(fnmatchcase("a1", "a[0-9]"));
        assert!(fnmatchcase("ax", "a[!0-9]"));
        assert!(!fnmatchcase("a1", "a[!0-9]"));
    }

    #[test]
    fn timeline_events_sorted_and_deduped() {
        let items = vec![
            finding("credential", "Basic 认证 admin:pw", "10", "", json!({})),
            finding("file", "SMB2 写入 \\share\\a.txt", "2", "", json!({})),
            finding("file", "SMB2 写入 \\share\\a.txt", "2", "", json!({})),
            finding("webshell", "Behinder 解密 /shell.jsp", "5", "", json!({})),
        ];
        let events = build_timeline(&items);
        assert_eq!(
            events.iter().map(|item| item.frame.as_str()).collect::<Vec<_>>(),
            vec!["2", "5", "10"]
        );
        assert_eq!(events[0].event, "文件写入");
        assert_eq!(events[1].event, "Webshell 活动");

        let success = finding(
            "credential",
            "POST /login",
            "1",
            "表单: user=admin&pass=pw\n状态: 200",
            json!({"success": "1"}),
        );
        assert_eq!(event_for(&success).unwrap().event, "登录成功");
        let unrelated = finding("other", "long name", "1", "", json!({}));
        assert!(event_for(&unrelated).is_none());

        let ftp = vec![
            finding("credential", "FTP USER alice", "1", "", json!({})),
            finding("credential", "FTP 登录 alice:pw", "2", "", json!({})),
        ];
        let events = build_timeline(&ftp);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].summary, "FTP 登录 alice:pw");
    }
}
