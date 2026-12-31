//! Extra protocol handlers: port-independent detection and legacy aliases.
//!
//! Port of ``fnet/features/protocols.py`` (detection, shared helpers,
//! ``protocols.*`` aliases and the combined credentials action).  WebSocket
//! and HTTP/2 live in [`crate::protocols_ws`] and [`crate::protocols_h2`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use fnet_core::pcap::{hex_to_bytes, payload_text_bytes};
use regex::Regex;
use serde_json::{Map, Value};

use crate::common::{table, tshark_rows};
use crate::pyutil::{b64_decode_str, is_printable_char, strip_whitespace};
use crate::streams::{default_ports, detect_protocol_scored};

pub const MAX_LINES: usize = 300;
pub const MAX_RAW: usize = 200_000;
pub const MAX_DETECT_ROWS: usize = 40_000;
const DETECT_CACHE_LIMIT: usize = 4;

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

pub(crate) fn col_names(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

pub(crate) fn py_str_value(value: &Value) -> String {
    match value {
        Value::Null => "None".to_string(),
        Value::Bool(flag) => {
            if *flag {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn value_or_empty_str(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::Bool(flag)) => {
            if *flag {
                "True".to_string()
            } else {
                String::new()
            }
        }
        Some(Value::Number(number)) => {
            if number.as_f64().unwrap_or(0.0) == 0.0 {
                String::new()
            } else {
                number.to_string()
            }
        }
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(items)) => {
            if items.is_empty() {
                String::new()
            } else {
                value.map(py_str_value).unwrap_or_default()
            }
        }
        Some(Value::Object(map)) => {
            if map.is_empty() {
                String::new()
            } else {
                value.map(py_str_value).unwrap_or_default()
            }
        }
    }
}

fn split_patterns_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[;\n]+").unwrap())
}

pub(crate) fn patterns_value(value: Option<&Value>) -> Vec<String> {
    let mut items: Vec<String> = Vec::new();
    match value {
        Some(Value::Array(values)) => {
            for item in values {
                items.push(py_str_value(item));
            }
        }
        other => {
            let text = value_or_empty_str(other);
            for part in split_patterns_re().split(&text) {
                items.push(part.to_string());
            }
        }
    }
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(trimmed.to_lowercase());
    }
    out
}

pub(crate) fn int_param_value(value: Option<&Value>, default: i64) -> i64 {
    match value {
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|value| value as i64))
            .unwrap_or(default),
        Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(default),
        Some(Value::Bool(flag)) => {
            if *flag {
                1
            } else {
                0
            }
        }
        _ => default,
    }
}

// -- fnmatchcase ------------------------------------------------------------

#[derive(Debug, Clone)]
enum PatternToken {
    Star,
    Any,
    Literal(char),
    Class {
        negate: bool,
        items: Vec<(char, char)>,
    },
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

pub(crate) fn fnmatchcase(name: &str, pattern: &str) -> bool {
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

pub(crate) fn ignored_detection(
    patterns: &[String],
    protocol: &str,
    port: i64,
    stream: &str,
) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let lowered = protocol.to_lowercase();
    let haystacks = [
        lowered.clone(),
        format!("{lowered}@{port}"),
        format!("stream:{stream}"),
    ];
    patterns.iter().any(|pattern| {
        haystacks
            .iter()
            .any(|item| fnmatchcase(item, pattern) || item == pattern)
    })
}

// -- detection cache --------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub frame: String,
    pub stream: String,
    pub protocol: String,
    pub port: i64,
    pub srcport: i64,
    pub dstport: i64,
    pub confidence: u32,
    pub non_default: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheKey {
    path: String,
    mtime_ns: i128,
    size: i64,
    min_confidence: i64,
    ignore: Vec<String>,
}

fn detection_cache() -> &'static Mutex<Vec<(CacheKey, Vec<Detection>)>> {
    static CACHE: OnceLock<Mutex<Vec<(CacheKey, Vec<Detection>)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

/// Drop cached detection results (used by tests).
pub fn clear_detection_cache() {
    detection_cache()
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clear();
}

fn cache_key(pcap: &str, params: &Map<String, Value>) -> CacheKey {
    let (path, mtime_ns, size) = match fs::metadata(pcap) {
        Ok(meta) => {
            let resolved = fs::canonicalize(pcap)
                .map(|path| path.to_string_lossy().to_string())
                .unwrap_or_else(|_| pcap.to_string());
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map(|duration| duration.as_nanos() as i128)
                .unwrap_or(0);
            (resolved, mtime_ns, meta.len() as i64)
        }
        Err(_) => (pcap.to_string(), 0, 0),
    };
    let min_confidence = int_param_value(params.get("protocol_min_confidence"), 60);
    let ignore = patterns_value(params.get("protocol_ignore"));
    CacheKey {
        path,
        mtime_ns,
        size,
        min_confidence,
        ignore,
    }
}

fn cache_get(key: &CacheKey) -> Option<Vec<Detection>> {
    let cache = detection_cache()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    cache
        .iter()
        .find(|(item, _)| item == key)
        .map(|(_, detections)| detections.clone())
}

fn cache_store(key: CacheKey, detections: &[Detection]) {
    let mut cache = detection_cache()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    cache.retain(|(item, _)| item != &key);
    cache.push((key, detections.to_vec()));
    while cache.len() > DETECT_CACHE_LIMIT {
        cache.remove(0);
    }
}

enum RowOutcome {
    Skip,
    Ignored(String),
    Detection(Detection),
}

fn detection_from_row(
    row: &[String],
    seen: &mut HashSet<String>,
    min_confidence: i64,
    ignore: &[String],
) -> RowOutcome {
    let get = |index: usize| row.get(index).cloned().unwrap_or_default();
    let frame = get(0);
    let stream = get(1);
    let srcport = get(2);
    let dstport = get(3);
    let raw = get(4);
    if stream.is_empty() || !seen.insert(stream.clone()) {
        return RowOutcome::Skip;
    }
    let data = hex_to_bytes(&raw);
    let (protocol, confidence) = detect_protocol_scored(&data);
    if protocol.is_empty() || (confidence as i64) < min_confidence {
        return RowOutcome::Skip;
    }
    let sport = srcport.trim().parse::<i64>().unwrap_or(0);
    let dport = dstport.trim().parse::<i64>().unwrap_or(0);
    let ports = default_ports(protocol);
    let in_ports = |port: i64| ports.iter().any(|item| *item as i64 == port);
    let port = if in_ports(dport) {
        dport
    } else if in_ports(sport) {
        sport
    } else if dport != 0 {
        dport
    } else {
        sport
    };
    if ignored_detection(ignore, protocol, port, &stream) {
        return RowOutcome::Ignored(format!(
            "协议识别: 已按忽略规则跳过 {protocol} port {port} stream {stream}"
        ));
    }
    let non_default = port != 0 && !in_ports(port);
    RowOutcome::Detection(Detection {
        frame,
        stream,
        protocol: protocol.to_string(),
        port,
        srcport: sport,
        dstport: dport,
        confidence,
        non_default,
    })
}

#[cfg(test)]
fn scan_detection_rows(
    rows: &[Vec<String>],
    min_confidence: i64,
    ignore: &[String],
) -> (Vec<Detection>, Vec<String>) {
    let mut detections: Vec<Detection> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for row in rows {
        match detection_from_row(row, &mut seen, min_confidence, ignore) {
            RowOutcome::Skip => {}
            RowOutcome::Ignored(message) => skipped.push(message),
            RowOutcome::Detection(item) => detections.push(item),
        }
    }
    (detections, skipped)
}

/// Identify Redis/MongoDB/PostgreSQL/LDAP/SMB2/HTTP2 streams by payload.
pub fn detect_streams(ctx: &FeatureContext) -> Vec<Detection> {
    detect_streams_cached(ctx, true)
}

pub fn detect_streams_cached(ctx: &FeatureContext, use_cache: bool) -> Vec<Detection> {
    if ctx.tshark.is_none() {
        return Vec::new();
    }
    let key = cache_key(&ctx.pcap, &ctx.params);
    if use_cache {
        if let Some(cached) = cache_get(&key) {
            return cached;
        }
    }
    let fields = col_names(&[
        "frame.number",
        "tcp.stream",
        "tcp.srcport",
        "tcp.dstport",
        "tcp.payload",
    ]);
    let rows = tshark_rows(ctx, &fields, "tcp.len > 0", MAX_DETECT_ROWS, None);
    let min_confidence = int_param_value(ctx.param("protocol_min_confidence"), 60);
    let ignore = patterns_value(ctx.param("protocol_ignore"));
    let mut detections: Vec<Detection> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for row in &rows {
        match detection_from_row(row, &mut seen, min_confidence, &ignore) {
            RowOutcome::Skip => {}
            RowOutcome::Ignored(message) => ctx.report(&message, "debug"),
            RowOutcome::Detection(item) => {
                detections.push(item);
                if ctx.check_cancel().is_err() {
                    return detections;
                }
            }
        }
    }
    if use_cache {
        cache_store(key, &detections);
    }
    detections
}

pub fn detected(ctx: &FeatureContext, protocol: &str) -> Vec<Detection> {
    detect_streams(ctx)
        .into_iter()
        .filter(|item| item.protocol == protocol)
        .collect()
}

// -- text / flag / credential helpers ---------------------------------------

pub(crate) fn safe_name(value: &str, fallback: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"[^A-Za-z0-9._-]+").unwrap());
    let replaced = re.replace_all(value, "_");
    let trimmed = replaced.trim_matches(|ch| ch == '.' || ch == '_');
    let chosen: String = trimmed.chars().take(80).collect();
    if chosen.is_empty() {
        fallback.to_string()
    } else {
        chosen
    }
}

pub(crate) fn text_from_hex(value: &str) -> String {
    let data = hex_to_bytes(value);
    if data.is_empty() {
        return String::new();
    }
    payload_text_bytes(&data)
}

pub(crate) fn report_flags(
    ctx: &mut FeatureContext,
    text: &str,
    frame: &str,
    detail: &str,
) -> usize {
    let mut found = 0usize;
    for flag in find_flags(text) {
        found += 1;
        ctx.report(&format!("发现 flag: {flag}"), "good");
        ctx.add_finding("flag", &flag, frame, detail, "good", None);
    }
    found
}

pub(crate) fn report_credential(
    ctx: &mut FeatureContext,
    frame: &str,
    summary: &str,
    detail: &str,
    protocol: &str,
    account: &str,
    secret: &str,
) {
    let mut extra: BTreeMap<String, String> = BTreeMap::new();
    if !protocol.is_empty() {
        extra.insert("protocol".to_string(), protocol.to_string());
    }
    if !account.is_empty() {
        extra.insert("account".to_string(), account.to_string());
    }
    if !secret.is_empty() {
        extra.insert("secret".to_string(), secret.to_string());
    }
    ctx.report(&format!("凭据: {summary}"), "good");
    let extra = if extra.is_empty() { None } else { Some(extra) };
    ctx.add_finding("credential", summary, frame, detail, "good", extra);
}

pub(crate) fn decode_basic(value: &str) -> String {
    let raw = value.trim();
    if !raw.to_lowercase().starts_with("basic ") {
        return String::new();
    }
    let payload = raw[6..].trim();
    let padded = format!("{payload}===");
    match b64_decode_str(&padded) {
        Some(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        None => String::new(),
    }
}

fn base64_full_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[A-Za-z0-9+/=\s]+\z").unwrap())
}

fn hex_full_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[0-9a-fA-F\s]+\z").unwrap())
}

pub(crate) fn looks_readable(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() < 4 {
        return false;
    }
    let good = chars
        .iter()
        .filter(|ch| is_printable_char(**ch) || matches!(**ch, '\r' | '\n' | '\t'))
        .count();
    good as f64 / chars.len() as f64 >= 0.85
}

pub(crate) fn decoded_candidates(text: &str) -> Vec<(String, String)> {
    let stripped = text.trim();
    let mut results: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    if stripped.chars().count() >= 8 {
        if base64_full_re().is_match(stripped) {
            let cleaned = strip_whitespace(stripped);
            let decoded = fnet_core::codec::b64decode_text(&cleaned);
            if !decoded.is_empty() && !seen.contains(&decoded) && looks_readable(&decoded) {
                seen.insert(decoded.clone());
                results.push(("base64".to_string(), decoded));
            }
        }
        if stripped.chars().count() >= 16 && hex_full_re().is_match(stripped) {
            let cleaned = strip_whitespace(stripped);
            let decoded = fnet_core::codec::hexdecode_text(&cleaned);
            if !decoded.is_empty() && !seen.contains(&decoded) && looks_readable(&decoded) {
                seen.insert(decoded.clone());
                results.push(("hex".to_string(), decoded));
            }
        }
    }
    results
}

// ---------------------------------------------------------------------------
// Port-independent protocol detection handler
// ---------------------------------------------------------------------------

pub fn detect(ctx: &mut FeatureContext) {
    let detections = detect_streams(ctx);
    ctx.report("===== 端口/协议自动识别 =====", "good");
    if detections.is_empty() {
        ctx.report("没有识别到扩展协议流量", "warn");
        return;
    }
    let rows: Vec<Vec<String>> = detections
        .iter()
        .map(|item| {
            vec![
                item.frame.clone(),
                item.stream.clone(),
                item.protocol.clone(),
                item.port.to_string(),
                format!("{}->{}", item.srcport, item.dstport),
                if item.non_default {
                    "非默认端口".to_string()
                } else {
                    "默认端口".to_string()
                },
            ]
        })
        .collect();
    table(
        ctx,
        "协议识别结果",
        &col_names(&["帧", "流", "协议", "端口", "方向", "说明"]),
        &rows,
        200,
        160,
    );
    let non_default: Vec<&Detection> = detections
        .iter()
        .filter(|item| item.non_default)
        .collect();
    for item in &non_default {
        ctx.report(
            &format!(
                "非默认端口: {} 端口 {}（stream {}，帧 {}）",
                item.protocol, item.port, item.stream, item.frame
            ),
            "good",
        );
        ctx.add_finding(
            "protocol",
            &format!("{} 非默认端口 {}", item.protocol, item.port),
            &item.frame,
            &format!(
                "stream {} · {} -> {}",
                item.stream, item.srcport, item.dstport
            ),
            "good",
            None,
        );
    }
    let mut counts: Vec<(String, usize)> = Vec::new();
    for item in &detections {
        if let Some(entry) = counts.iter_mut().find(|(name, _)| name == &item.protocol) {
            entry.1 += 1;
        } else {
            counts.push((item.protocol.clone(), 1));
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1));
    let stats = counts
        .iter()
        .map(|(name, count)| format!("{name}×{count}"))
        .collect::<Vec<_>>()
        .join(", ");
    ctx.report(&format!("识别统计: {stats}"), "info");
    if non_default.is_empty() {
        ctx.report("所有识别结果都在默认端口，无需额外 Decode As", "info");
    }
    let mut lines: Vec<String> = vec!["帧,流,协议,端口,说明".to_string()];
    for item in &detections {
        lines.push(format!(
            "{},{},{},{},{}",
            item.frame,
            item.stream,
            item.protocol,
            item.port,
            if item.non_default {
                "非默认端口"
            } else {
                "默认端口"
            }
        ));
    }
    let _ = ctx.write_output_text("protocol_detection.csv", &format!("{}\n", lines.join("\n")));
    ctx.set_progress(100);
}

// ---------------------------------------------------------------------------
// Legacy protocol aliases
// ---------------------------------------------------------------------------

pub fn redis(ctx: &mut FeatureContext) {
    crate::proto_redis::analyze(ctx);
}

pub fn postgres(ctx: &mut FeatureContext) {
    crate::proto_pg::analyze(ctx);
}

pub fn mongodb(ctx: &mut FeatureContext) {
    crate::proto_mongo::analyze(ctx);
}

pub fn ldap(ctx: &mut FeatureContext) {
    crate::proto_ldap::analyze(ctx);
}

pub fn smb2(ctx: &mut FeatureContext) {
    crate::proto_smb::analyze_smb(ctx);
}

// ---------------------------------------------------------------------------
// Combined special action
// ---------------------------------------------------------------------------

pub fn credentials(ctx: &mut FeatureContext) {
    detect(ctx);
    let handlers: [(&str, fn(&mut FeatureContext)); 6] = [
        ("Redis", crate::proto_redis::analyze),
        ("MongoDB", crate::proto_mongo::analyze),
        ("PostgreSQL", crate::proto_pg::analyze),
        ("LDAP", crate::proto_ldap::analyze),
        ("WebSocket", crate::protocols_ws::websocket),
        ("HTTP/2", crate::protocols_h2::http2),
    ];
    let total = handlers.len();
    for (index, (name, handler)) in handlers.iter().enumerate() {
        if ctx.check_cancel().is_err() {
            return;
        }
        ctx.set_progress((index as f64 / total as f64 * 100.0) as i32);
        ctx.report(&format!("----- {name} -----"), "debug");
        handler(ctx);
    }
    ctx.report("多协议凭据/请求提取完成", "good");
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(frame: &str, stream: &str, srcport: &str, dstport: &str, payload: &[u8]) -> Vec<String> {
        vec![
            frame.to_string(),
            stream.to_string(),
            srcport.to_string(),
            dstport.to_string(),
            hex::encode(payload),
        ]
    }

    #[test]
    fn patterns_parse_strings_arrays_and_empty_values() {
        let value = Value::String(" redis ; PostgreSQL\n ldap ".to_string());
        assert_eq!(
            patterns_value(Some(&value)),
            vec!["redis", "postgresql", "ldap"]
        );
        let array = serde_json::json!(["Redis", " stream:0 ", ""]);
        assert_eq!(patterns_value(Some(&array)), vec!["redis", "stream:0"]);
        assert!(patterns_value(Some(&Value::Null)).is_empty());
        assert!(patterns_value(Some(&Value::Bool(false))).is_empty());
        assert!(patterns_value(None).is_empty());
    }

    #[test]
    fn int_param_and_basic_decode_helpers() {
        assert_eq!(int_param_value(Some(&serde_json::json!(95)), 60), 95);
        assert_eq!(
            int_param_value(Some(&Value::String(" 90 ".into())), 60),
            90
        );
        assert_eq!(int_param_value(Some(&Value::String("x".into())), 60), 60);
        assert_eq!(int_param_value(Some(&Value::Bool(true)), 60), 1);
        assert_eq!(decode_basic("Basic YWRtaW46cHc="), "admin:pw");
        assert_eq!(decode_basic("Bearer token"), "");
        assert!(decode_basic("Basic !!!").is_empty());
    }

    #[test]
    fn decoded_candidates_find_base64_and_hex() {
        let base64_items = decoded_candidates("ZmxhZ3t3c30=");
        assert_eq!(
            base64_items,
            vec![("base64".to_string(), "flag{ws}".to_string())]
        );
        let hex_items = decoded_candidates("666c61677b77737d");
        assert!(hex_items.contains(&("hex".to_string(), "flag{ws}".to_string())));
        assert!(decoded_candidates("short").is_empty());
        assert!(decoded_candidates("!!!! !!!!").is_empty());
    }

    #[test]
    fn readability_and_safe_name() {
        assert!(looks_readable("hello world"));
        assert!(!looks_readable("\x00\x01"));
        assert!(!looks_readable("abc"));
        assert_eq!(safe_name("a/b c?.txt", "file"), "a_b_c_.txt");
        assert_eq!(safe_name("...", "fallback"), "fallback");
        assert_eq!(safe_name("", "file"), "file");
    }

    #[test]
    fn ignore_patterns_match_protocol_port_and_stream() {
        let patterns = patterns_value(Some(&Value::String(
            "redis*;*@16379;stream:7".into(),
        )));
        assert!(ignored_detection(&patterns, "redis", 6379, "0"));
        assert!(ignored_detection(&patterns, "http2", 16379, "0"));
        assert!(ignored_detection(&patterns, "http2", 8448, "7"));
        assert!(!ignored_detection(&patterns, "http2", 8448, "0"));
        assert!(!ignored_detection(&[], "redis", 6379, "0"));
        assert!(fnmatchcase("abc", "a?c"));
        assert!(fnmatchcase("a1", "a[0-9]"));
        assert!(!fnmatchcase("a1", "a[!0-9]"));
    }

    #[test]
    fn scan_rows_detects_protocols_and_filters_confidence_and_ignore() {
        let redis = b"*2\r\n$4\r\nAUTH\r\n$8\r\npassword\r\n";
        let startup = b"\x00\x00\x00\x08\x00\x03\x00\x00";
        let rows = vec![
            row("1", "0", "50000", "16379", redis),
            row("2", "0", "50000", "16379", redis),
            row("3", "1", "50000", "15432", startup),
        ];
        let (detections, skipped) = scan_detection_rows(&rows, 60, &[]);
        assert_eq!(detections.len(), 2);
        assert!(skipped.is_empty());
        assert_eq!(detections[0].protocol, "redis");
        assert_eq!(detections[0].port, 16379);
        assert!(detections[0].non_default);
        assert_eq!(detections[1].protocol, "postgres");
        assert_eq!(detections[1].confidence, 90);

        let (filtered, _) = scan_detection_rows(&rows, 90, &[]);
        assert_eq!(filtered.len(), 2);
        let (filtered, _) = scan_detection_rows(&rows, 95, &[]);
        assert!(filtered.is_empty());

        let (ignored, messages) = scan_detection_rows(&rows, 60, &["redis".to_string()]);
        assert_eq!(ignored.len(), 1);
        assert_eq!(ignored[0].protocol, "postgres");
        assert_eq!(messages.len(), 1);
        assert!(messages[0].contains("redis"));
        assert!(messages[0].contains("16379"));
    }

    #[test]
    fn detection_cache_is_bounded_and_copied() {
        clear_detection_cache();
        let item = Detection {
            frame: "1".into(),
            stream: "0".into(),
            protocol: "redis".into(),
            port: 6379,
            srcport: 50000,
            dstport: 6379,
            confidence: 90,
            non_default: false,
        };
        for index in 0..(DETECT_CACHE_LIMIT + 3) {
            let key = CacheKey {
                path: format!("/tmp/{index}.pcap"),
                mtime_ns: 0,
                size: 0,
                min_confidence: 60,
                ignore: Vec::new(),
            };
            cache_store(key, std::slice::from_ref(&item));
        }
        assert_eq!(
            detection_cache()
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .len(),
            DETECT_CACHE_LIMIT
        );
        let last_key = CacheKey {
            path: format!("/tmp/{}.pcap", DETECT_CACHE_LIMIT + 2),
            mtime_ns: 0,
            size: 0,
            min_confidence: 60,
            ignore: Vec::new(),
        };
        let mut fetched = cache_get(&last_key).expect("cached");
        fetched[0].protocol = "污染".into();
        let again = cache_get(&last_key).expect("cached");
        assert_eq!(again[0].protocol, "redis");
        clear_detection_cache();
    }

    fn make_ctx(dir: &std::path::Path) -> (FeatureContext, std::sync::Arc<fnet_core::logger::JobLog>) {
        use fnet_core::config::Config;
        use fnet_core::context::CancelToken;
        use fnet_core::logger::JobLog;
        use std::sync::Arc;

        let config = Arc::new(Config::new(Some(dir.join("config.ini"))));
        let log = Arc::new(JobLog::new("test", 1000));
        let sink: Arc<dyn fnet_core::logger::LogSink> = log.clone();
        let ctx = FeatureContext::new(
            config,
            sink,
            None,
            String::new(),
            Map::new(),
            None,
            CancelToken::new(),
            dir.to_path_buf(),
            "pcap".into(),
        );
        (ctx, log)
    }

    #[test]
    fn detect_handler_reports_no_traffic_without_tshark() {
        let dir = tempfile::tempdir().unwrap();
        let (mut ctx, log) = make_ctx(dir.path());
        detect(&mut ctx);
        let texts: Vec<String> = log.records().into_iter().map(|item| item.text).collect();
        assert!(texts.contains(&"===== 端口/协议自动识别 =====".to_string()));
        assert!(texts.contains(&"没有识别到扩展协议流量".to_string()));
        assert!(ctx.findings.is_empty());
        assert!(!dir.path().join("protocol_detection.csv").exists());
    }

    #[test]
    fn credential_and_flag_helpers_record_findings() {
        let dir = tempfile::tempdir().unwrap();
        let (mut ctx, log) = make_ctx(dir.path());
        report_credential(
            &mut ctx,
            "6,8",
            "HTTP/2 Basic admin:pw",
            "https://example/x",
            "http",
            "admin",
            "pw",
        );
        let flags = report_flags(&mut ctx, "flag{ws} flag{ws}", "6", "WebSocket text");
        assert_eq!(flags, 1);
        assert_eq!(ctx.findings.len(), 2);
        assert_eq!(ctx.findings[0].kind, "credential");
        assert_eq!(ctx.findings[0].summary, "HTTP/2 Basic admin:pw");
        let extra = ctx.findings[0].extra.as_ref().unwrap();
        assert_eq!(extra.get("protocol").unwrap(), "http");
        assert_eq!(extra.get("account").unwrap(), "admin");
        assert_eq!(extra.get("secret").unwrap(), "pw");
        assert_eq!(ctx.findings[1].kind, "flag");
        assert_eq!(ctx.findings[1].summary, "flag{ws}");
        assert_eq!(ctx.findings[1].detail, "WebSocket text");
        let texts: Vec<String> = log.records().into_iter().map(|item| item.text).collect();
        assert!(texts.contains(&"凭据: HTTP/2 Basic admin:pw".to_string()));
        assert!(texts.contains(&"发现 flag: flag{ws}".to_string()));
    }

    #[test]
    fn cache_key_includes_params() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("x.pcap");
        fs::write(&pcap, b"").unwrap();
        let mut params = Map::new();
        let first = cache_key(&pcap.to_string_lossy(), &params);
        params.insert("protocol_min_confidence".into(), serde_json::json!("95"));
        let second = cache_key(&pcap.to_string_lossy(), &params);
        assert_ne!(first, second);
        params.insert("protocol_min_confidence".into(), serde_json::json!("60"));
        params.insert("protocol_ignore".into(), serde_json::json!("redis"));
        let third = cache_key(&pcap.to_string_lossy(), &params);
        assert_ne!(first, third);
    }
}
