//! Keyword / flag scanning across all payloads of a capture.
//!
//! Port of ``fnet/features/text_scan.py``: a native streaming pcap scanner
//! (no tshark subprocess, no loading the whole capture) is the default fast
//! path for captures whose protocol dissection matches tshark's field rows;
//! captures with protocols the native decoder cannot reproduce (HTTP, FTP,
//! TLS, SMB, ...) fall back to the tshark field-row scan for exact parity.
//! Parsed-log scanning uses the same compiled pattern set.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

use crate::common;
use fnet_core::codec;
use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use fnet_core::logfile::{self, MAX_RECORDS};
use fnet_core::pcap::{
    count_frames_fast, count_packets, decode_packet, hex_to_bytes, payload_text_bytes,
    printable_ratio, DecodedPacket, PcapReader,
};
use regex::{Regex, RegexBuilder, RegexSet};
use serde_json::{Map, Value};

fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().map(|n| n != 0.0).unwrap_or(false),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

fn value_to_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(flag) => if *flag { "True" } else { "False" }.to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn extra_keywords(params: &Map<String, Value>) -> Vec<String> {
    let raw = ["keywords", "regex"]
        .iter()
        .find_map(|key| params.get(*key).filter(|value| is_truthy(value)));
    let Some(raw) = raw else {
        return Vec::new();
    };
    match raw {
        Value::Array(items) => items
            .iter()
            .map(value_to_string)
            .filter(|text| !text.trim().is_empty())
            .collect(),
        Value::String(text) => text
            .split(|ch| ch == ';' || ch == '\n')
            .map(|part| part.trim().to_string())
            .filter(|part| !part.is_empty())
            .collect(),
        other => value_to_string(other)
            .split(|ch| ch == ';' || ch == '\n')
            .map(|part| part.trim().to_string())
            .filter(|part| !part.is_empty())
            .collect(),
    }
}

/// Percent-decode like Python's ``urllib.parse.unquote`` (UTF-8 replace).
pub fn url_unquote(text: &str) -> String {
    codec::url_unquote(text)
}

/// Tolerant Base64 decode matching ``base64.b64decode(..., validate=False)``.
fn tolerant_base64_decode(input: &str) -> Option<Vec<u8>> {
    codec::tolerant_base64_decode(input)
}

enum ViewText<'a> {
    Borrowed(&'a str),
    Owned(String),
}

impl ViewText<'_> {
    fn as_str(&self) -> &str {
        match self {
            ViewText::Borrowed(text) => text,
            ViewText::Owned(text) => text,
        }
    }

    fn into_string(self) -> String {
        match self {
            ViewText::Borrowed(text) => text.to_string(),
            ViewText::Owned(text) => text,
        }
    }
}

fn strip_whitespace(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        let bytes = text.as_bytes();
        let is_ws = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
        if !bytes.iter().any(|&b| is_ws(b)) {
            return Cow::Borrowed(text);
        }
        let mut out = String::with_capacity(text.len());
        for &b in bytes {
            if !is_ws(b) {
                out.push(b as char);
            }
        }
        return Cow::Owned(out);
    }
    if !text.chars().any(char::is_whitespace) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if !ch.is_whitespace() {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

fn has_percent_escape(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index + 2 < bytes.len() {
        if bytes[index] == b'%'
            && bytes[index + 1].is_ascii_hexdigit()
            && bytes[index + 2].is_ascii_hexdigit()
        {
            return true;
        }
        index += 1;
    }
    false
}

fn is_ws_byte(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn percent_escape_at(bytes: &[u8], index: usize) -> bool {
    index + 2 < bytes.len()
        && bytes[index] == b'%'
        && bytes[index + 1].is_ascii_hexdigit()
        && bytes[index + 2].is_ascii_hexdigit()
}

fn decoded_views_impl(data: &[u8]) -> Vec<(&'static str, ViewText<'_>)> {
    let text = match std::str::from_utf8(data) {
        Ok(text) => ViewText::Borrowed(text),
        Err(_) => ViewText::Owned(payload_text_bytes(data)),
    };
    let source = text.as_str();
    let mut base64: Option<Vec<u8>> = None;
    let mut url: Option<String> = None;
    if source.is_ascii() {
        let bytes = source.as_bytes();
        let mut stripped_len = 0usize;
        let mut percent = false;
        for (index, &byte) in bytes.iter().enumerate() {
            if !is_ws_byte(byte) {
                stripped_len += 1;
            }
            if percent_escape_at(bytes, index) {
                percent = true;
            }
        }
        if (8..=400_000).contains(&stripped_len) {
            let padding = (4 - stripped_len % 4) % 4;
            if let Some(decoded) = codec::tolerant_base64_decode_with_padding(source, padding) {
                if !decoded.is_empty() && decoded != data && printable_ratio(&decoded) > 0.65 {
                    base64 = Some(decoded);
                }
            }
            if percent {
                let unquoted = url_unquote(source);
                if unquoted != source {
                    url = Some(unquoted);
                }
            }
        }
    } else {
        let mut length = 0usize;
        let mut stripped_ascii = true;
        for ch in source.chars() {
            if ch.is_whitespace() {
                continue;
            }
            length += 1;
            if !ch.is_ascii() {
                stripped_ascii = false;
            }
        }
        if (8..=400_000).contains(&length) {
            if stripped_ascii {
                let stripped = strip_whitespace(source);
                let padding = (4 - length % 4) % 4;
                let candidate: Cow<'_, str> = if padding == 0 {
                    Cow::Borrowed(stripped.as_ref())
                } else {
                    Cow::Owned(format!("{}{}", stripped.as_ref(), "=".repeat(padding)))
                };
                if let Some(decoded) = tolerant_base64_decode(&candidate) {
                    if !decoded.is_empty() && decoded != data && printable_ratio(&decoded) > 0.65 {
                        base64 = Some(decoded);
                    }
                }
            }
            if has_percent_escape(source) {
                let unquoted = url_unquote(source);
                if unquoted != source {
                    url = Some(unquoted);
                }
            }
        }
    }
    let mut views: Vec<(&'static str, ViewText<'_>)> = Vec::with_capacity(1);
    views.push(("raw", text));
    if let Some(decoded) = base64 {
        views.push(("base64", ViewText::Owned(payload_text_bytes(&decoded))));
    }
    if let Some(unquoted) = url {
        views.push(("url", ViewText::Owned(unquoted)));
    }
    views
}

/// Cheap transforms that reveal encoded flags: raw, base64, url.
pub fn decoded_views(data: &[u8]) -> Vec<(String, String)> {
    decoded_views_impl(data)
        .into_iter()
        .map(|(label, view)| (label.to_string(), view.into_string()))
        .collect()
}

/// Python ``repr()`` for the single-quoted rule strings used in logs.
pub fn python_repr(pattern: &str) -> String {
    if pattern.contains('\'') && !pattern.contains('"') {
        format!("\"{}\"", pattern.replace('\\', "\\\\"))
    } else {
        format!(
            "'{}'",
            pattern.replace('\\', "\\\\").replace('\'', "\\'")
        )
    }
}

enum PatternKind {
    WordLiteral(Regex),
    Regex(Regex),
}

pub struct CompiledPattern {
    pub source: String,
    kind: PatternKind,
    set_source: String,
}

impl CompiledPattern {
    /// Visit all non-overlapping matches (byte offsets), honouring word
    /// boundaries for short plain keywords like Python's lookaround wrapper.
    pub fn for_each_match(&self, haystack: &str, mut visit: impl FnMut(usize, usize)) {
        match &self.kind {
            PatternKind::Regex(regex) => {
                for mat in regex.find_iter(haystack) {
                    visit(mat.start(), mat.end());
                }
            }
            PatternKind::WordLiteral(regex) => {
                for mat in regex.find_iter(haystack) {
                    let start = mat.start();
                    let end = mat.end();
                    let before = haystack[..start].chars().next_back();
                    let after = haystack[end..].chars().next();
                    let is_word = |ch: Option<char>| {
                        matches!(ch, Some(c) if c.is_ascii_alphanumeric() || c == '_')
                    };
                    if !is_word(before) && !is_word(after) {
                        visit(start, end);
                    }
                }
            }
        }
    }

    /// All non-overlapping matches (byte offsets), honouring word boundaries
    /// for short plain keywords like Python's lookaround wrapper.
    pub fn find_matches(&self, haystack: &str) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        self.for_each_match(haystack, |start, end| out.push((start, end)));
        out
    }

    pub fn search_first(&self, haystack: &str) -> Option<(usize, usize)> {
        let mut first = None;
        self.for_each_match(haystack, |start, end| {
            if first.is_none() {
                first = Some((start, end));
            }
        });
        first
    }
}

/// Compile one keyword; short plain keywords get word boundaries.
pub fn compile_pattern(pattern: &str) -> CompiledPattern {
    const RE_META: &str = "\\^$.|?*+()[]{}";
    let literal = !pattern.chars().any(|ch| RE_META.contains(ch));
    if literal && pattern.chars().count() <= 8 && pattern.is_ascii() {
        if let Ok(regex) = RegexBuilder::new(&regex::escape(pattern))
            .case_insensitive(true)
            .build()
        {
            return CompiledPattern {
                source: pattern.to_string(),
                kind: PatternKind::WordLiteral(regex),
                set_source: format!("(?i){}", regex::escape(pattern)),
            };
        }
    }
    let normalised = pattern.replace("\\=", "=");
    if let Ok(regex) = RegexBuilder::new(&normalised)
        .case_insensitive(true)
        .build()
    {
        return CompiledPattern {
            source: pattern.to_string(),
            set_source: format!("(?i){normalised}"),
            kind: PatternKind::Regex(regex),
        };
    }
    let escaped = regex::escape(pattern);
    let regex = RegexBuilder::new(&escaped)
        .case_insensitive(true)
        .build()
        .expect("escaped literal always compiles");
    CompiledPattern {
        source: pattern.to_string(),
        kind: PatternKind::Regex(regex),
        set_source: format!("(?i){escaped}"),
    }
}

/// Compiled pattern list plus a `RegexSet` prefilter so large payloads only
/// run the individual regexes that actually match.
pub struct CompiledSet {
    patterns: Vec<CompiledPattern>,
    set: Option<RegexSet>,
    default_meta_hits: bool,
}

impl CompiledSet {
    pub fn new(patterns: Vec<CompiledPattern>) -> Self {
        let sources: Vec<String> = patterns.iter().map(|p| p.set_source.clone()).collect();
        let set = if sources.is_empty() {
            None
        } else {
            RegexSet::new(&sources).ok()
        };
        let mut compiled = CompiledSet {
            patterns,
            set,
            default_meta_hits: false,
        };
        compiled.default_meta_hits = !compiled.matched_indices("\n\n\n\n").is_empty();
        compiled
    }

    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn patterns(&self) -> &[CompiledPattern] {
        &self.patterns
    }

    fn for_each_matched(&self, haystack: &str, mut visit: impl FnMut(usize)) {
        match &self.set {
            Some(set) => {
                for index in set.matches(haystack).iter() {
                    visit(index);
                }
            }
            None => {
                for index in 0..self.patterns.len() {
                    visit(index);
                }
            }
        }
    }

    fn matched_indices(&self, haystack: &str) -> Vec<usize> {
        let mut indices = Vec::new();
        self.for_each_matched(haystack, |index| indices.push(index));
        indices
    }
}

fn snippet(haystack: &str, start: usize, end: usize) -> String {
    let before = &haystack[..start];
    let mut before_start = before.len();
    for (count, (index, _)) in before.char_indices().rev().enumerate() {
        if count == 50 {
            break;
        }
        before_start = index;
    }
    let mut after_end = end;
    for (count, (index, ch)) in haystack[end..].char_indices().enumerate() {
        if count == 70 {
            break;
        }
        after_end = end + index + ch.len_utf8();
    }
    let slice = &haystack[before_start..after_end];
    let mut out = String::with_capacity(slice.len());
    for ch in slice.chars() {
        out.push(if ch == '\r' || ch == '\n' { ' ' } else { ch });
    }
    out
}

/// Keep flag/encoded-flag rules when scanning text logs.
fn flag_like_pattern(pattern: &str) -> bool {
    let lowered = pattern.to_lowercase();
    pattern.contains('{')
        || lowered.contains("flag")
        || ["zmxh", "tvp", "mzw", "ctf", "begin", "q0nur", "q1rg"]
            .iter()
            .any(|prefix| lowered.starts_with(prefix))
}

fn param_truthy(ctx: &FeatureContext, key: &str, fallback: bool) -> bool {
    match ctx.param(key) {
        None => fallback,
        Some(Value::Null) => false,
        Some(value) => is_truthy(value),
    }
}

fn build_patterns(ctx: &FeatureContext, is_log: bool) -> CompiledSet {
    let mut auto_patterns = if param_truthy(ctx, "auto_regex", true) {
        ctx.config.regmatch()
    } else {
        Vec::new()
    };
    if is_log {
        let total = auto_patterns.len();
        auto_patterns.retain(|pattern| flag_like_pattern(pattern));
        if auto_patterns.len() != total {
            ctx.report(
                &format!(
                    "日志模式：跳过 {} 条面向报文的宽泛规则，仅保留 flag/编码类与自定义关键字",
                    total - auto_patterns.len()
                ),
                "info",
            );
        }
    }
    let mut patterns = auto_patterns;
    patterns.extend(extra_keywords(&ctx.params));
    let mut seen: HashSet<String> = HashSet::new();
    let mut compiled = Vec::new();
    for pattern in patterns {
        if pattern.is_empty() || !seen.insert(pattern.clone()) {
            continue;
        }
        compiled.push(compile_pattern(&pattern));
    }
    CompiledSet::new(compiled)
}

fn max_hits_of(ctx: &FeatureContext) -> i64 {
    let raw = ctx.param("max_hits");
    let truthy = match raw {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().map(|n| n != 0.0).unwrap_or(false),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    };
    if !truthy {
        return 500;
    }
    match raw {
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|f| f as i64))
            .unwrap_or(500),
        Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(500),
        Some(Value::Bool(_)) => 1,
        _ => 500,
    }
}

fn chunk_frames_of(ctx: &FeatureContext) -> u64 {
    let raw = ctx.param("chunk_frames");
    let truthy = raw.map(is_truthy).unwrap_or(false);
    if !truthy {
        return 20_000;
    }
    let value = match raw.unwrap() {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        Value::String(text) => text.trim().parse::<i64>().unwrap_or(0),
        Value::Bool(_) => 1,
        _ => 0,
    };
    value.clamp(2_000, 100_000) as u64
}

pub fn keyword_scan(ctx: &mut FeatureContext) {
    let is_log = ctx.input_kind == "log" || logfile::is_log_input(&ctx.pcap);
    let compiled = build_patterns(ctx, is_log);
    ctx.report(&format!("关键字检测：{} 条规则", compiled.len()), "info");
    let max_hits = max_hits_of(ctx);
    if is_log {
        log_keyword_scan(ctx, &compiled, max_hits);
        return;
    }
    let decode = param_truthy(ctx, "decode", true);
    if decode {
        ctx.report("已启用 Base64/URL 解码辅助扫描", "debug");
    }
    let post_only = param_truthy(ctx, "post_only", false);
    if post_only {
        ctx.report("仅扫描 POST 请求", "info");
    }
    if ctx.tshark.is_some() {
        if post_only {
            tshark_pcap_scan(ctx, &compiled, max_hits, "http.request.method == POST");
            return;
        }
        native_pcap_scan_strict(ctx, &compiled, max_hits);
        return;
    }
    let total_frames = count_frames_fast(&ctx.pcap).unwrap_or_else(|| count_packets(&ctx.pcap));
    native_pcap_scan(ctx, &compiled, max_hits, post_only, total_frames, false);
}

// ---------------------------------------------------------------------------
// Native streaming fast path
// ---------------------------------------------------------------------------

const HTTP_PORTS: &[u16] = &[80, 8000, 8008, 8080, 8088, 8888, 8448];
const TLS_PORTS: &[u16] = &[443, 465, 636, 990, 992, 993, 994, 995, 5061, 8443];
const SPECIAL_TCP_PORTS: &[u16] = &[
    20, 21, 22, 23, 25, 110, 143, 389, 445, 502, 587, 1883, 3389, 5432, 5433, 6379, 6380,
    8883, 27017, 27018, 27019,
];
const SPECIAL_UDP_PORTS: &[u16] = &[
    67, 68, 69, 123, 137, 138, 161, 162, 500, 1900, 4500, 4789, 51820, 5683,
];
const DNS_PORTS: &[u16] = &[53, 5353, 5355];

fn looks_like_http_payload(payload: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ",
        b"CONNECT ", b"TRACE ", b"HTTP/", b"PRI * HTTP/2.0",
    ];
    PREFIXES.iter().any(|prefix| payload.starts_with(prefix))
}

fn looks_like_tls_payload(payload: &[u8]) -> bool {
    payload.len() >= 3
        && matches!(payload[0], 0x14 | 0x15 | 0x16 | 0x17)
        && payload[1] == 0x03
        && payload[2] <= 0x04
}

fn tcp_plain_ok(decoded: &DecodedPacket) -> bool {
    let payload = &decoded.tcp_payload;
    if payload.is_empty() {
        return true;
    }
    let ports = [
        decoded.src_port.unwrap_or(0),
        decoded.dst_port.unwrap_or(0),
    ];
    if ports.iter().any(|port| {
        HTTP_PORTS.contains(port)
            || TLS_PORTS.contains(port)
            || SPECIAL_TCP_PORTS.contains(port)
    }) {
        return false;
    }
    if looks_like_http_payload(payload) || looks_like_tls_payload(payload) {
        return false;
    }
    if payload.starts_with(b"SSH-") {
        return false;
    }
    const TEXT_PREFIXES: &[&[u8]] = &[
        b"USER ", b"PASS ", b"RETR ", b"STOR ", b"EHLO ", b"HELO ", b"MAIL FROM",
        b"RCPT TO", b"220 ", b"331 ", b"230 ",
    ];
    if TEXT_PREFIXES
        .iter()
        .any(|prefix| payload.starts_with(prefix))
    {
        return false;
    }
    if payload.len() >= 8 && (&payload[4..8] == b"\xfeSMB" || &payload[4..8] == b"\xffSMB") {
        return false;
    }
    true
}

/// True when the native decoder's protocol label and payload fields match
/// what tshark emits for this packet (so findings/log lines are identical).
fn packet_exact_mode(decoded: &DecodedPacket) -> bool {
    match decoded.protocol.as_str() {
        "ARP" => true,
        "ICMP" | "ICMPv6" => decoded.info.starts_with("Echo"),
        "DNS" => decoded.l4 == "UDP",
        "QUIC" => {
            let payload = &decoded.udp_payload;
            payload.is_empty() || payload[0] & 0x80 != 0
        }
        "UDP" => {
            let ports = [
                decoded.src_port.unwrap_or(0),
                decoded.dst_port.unwrap_or(0),
            ];
            !ports.iter().any(|port| {
                SPECIAL_UDP_PORTS.contains(port) || DNS_PORTS.contains(port)
            })
        }
        "TCP" => tcp_plain_ok(decoded),
        _ => false,
    }
}

pub enum ScanEvent {
    Hit {
        label: &'static str,
        pattern_index: usize,
        snippet: String,
    },
    Flag {
        label: &'static str,
        flag: String,
    },
}

impl Clone for ScanEvent {
    fn clone(&self) -> Self {
        match self {
            ScanEvent::Hit {
                label,
                pattern_index,
                snippet,
            } => ScanEvent::Hit {
                label,
                pattern_index: *pattern_index,
                snippet: snippet.clone(),
            },
            ScanEvent::Flag { label, flag } => ScanEvent::Flag {
                label,
                flag: flag.clone(),
            },
        }
    }
}

pub struct FrameScan {
    pub frame: u64,
    pub proto: String,
    pub events: Vec<ScanEvent>,
}

fn meta_haystack(decoded: &DecodedPacket) -> Cow<'_, str> {
    if let Some(http) = &decoded.http {
        if http.is_request {
            return Cow::Owned(
                [
                    http.uri.as_str(),
                    http.full_uri().as_str(),
                    http.cookie().as_str(),
                    http.authorization().as_str(),
                    http.user_agent().as_str(),
                ]
                .join("\n"),
            );
        }
    }
    Cow::Borrowed("\n\n\n\n")
}

fn scan_view_into(
    haystack: &str,
    label: &'static str,
    compiled: &CompiledSet,
    events: &mut Vec<ScanEvent>,
) {
    if haystack.is_empty() {
        return;
    }
    compiled.for_each_matched(haystack, |index| {
        let pattern = &compiled.patterns()[index];
        pattern.for_each_match(haystack, |start, end| {
            events.push(ScanEvent::Hit {
                label,
                pattern_index: index,
                snippet: snippet(haystack, start, end),
            });
        });
    });
    for flag in find_flags(haystack) {
        events.push(ScanEvent::Flag { label, flag });
    }
}

fn scan_raw_into(raw: &[u8], compiled: &CompiledSet, events: &mut Vec<ScanEvent>) {
    for (label, view) in decoded_views_impl(raw) {
        scan_view_into(view.as_str(), label, compiled, events);
    }
}

/// Exact tshark-row emulation for captures accepted by the native fast path.
pub fn scan_frame_strict(decoded: &DecodedPacket, compiled: &CompiledSet) -> FrameScan {
    let mut events: Vec<ScanEvent> = Vec::new();
    let meta = meta_haystack(decoded);
    let meta_text = meta.as_ref();
    if !meta_text.is_empty() && (meta_text != "\n\n\n\n" || compiled.default_meta_hits) {
        scan_view_into(meta_text, "redis", compiled, &mut events);
    }
    let mut payloads: Vec<&[u8]> = Vec::new();
    match decoded.protocol.as_str() {
        "TCP" => {
            if !decoded.tcp_payload.is_empty() {
                payloads.push(&decoded.tcp_payload);
                payloads.push(&decoded.tcp_payload);
            }
        }
        "UDP" => {
            if !decoded.udp_payload.is_empty() {
                payloads.push(&decoded.udp_payload);
                payloads.push(&decoded.udp_payload);
            }
        }
        "DNS" | "QUIC" => {
            if !decoded.udp_payload.is_empty() {
                payloads.push(&decoded.udp_payload);
            }
        }
        "ICMP" | "ICMPv6" => {
            if !decoded.data_payload.is_empty() {
                payloads.push(&decoded.data_payload);
            }
        }
        _ => {}
    }
    let mut scanned: Option<(&[u8], usize, usize)> = None;
    for raw in payloads {
        if let Some((previous, start, end)) = scanned {
            let same = previous.len() == raw.len()
                && (previous.as_ptr() == raw.as_ptr() || previous == raw);
            if same {
                events.reserve(end - start);
                events.extend_from_within(start..end);
                continue;
            }
        }
        let start = events.len();
        scan_raw_into(raw, compiled, &mut events);
        scanned = Some((raw, start, events.len()));
    }
    let proto = if events.is_empty() {
        String::new()
    } else {
        decoded.protocol.clone()
    };
    FrameScan {
        frame: decoded.frame,
        proto,
        events,
    }
}

/// Best-effort native scan used when tshark is unavailable.
fn scan_frame_best_effort(decoded: &DecodedPacket, compiled: &CompiledSet) -> FrameScan {
    let mut events: Vec<ScanEvent> = Vec::new();
    let meta = meta_haystack(decoded);
    let meta_text = meta.as_ref();
    if !meta_text.is_empty() && (meta_text != "\n\n\n\n" || compiled.default_meta_hits) {
        scan_view_into(meta_text, "redis", compiled, &mut events);
    }
    let mut payloads: Vec<&[u8]> = Vec::new();
    if !decoded.tcp_payload.is_empty() {
        payloads.push(&decoded.tcp_payload);
    }
    if !decoded.udp_payload.is_empty() {
        payloads.push(&decoded.udp_payload);
    }
    if !decoded.data_payload.is_empty() {
        payloads.push(&decoded.data_payload);
    }
    if let Some(http) = &decoded.http {
        if !http.is_request && !http.body.is_empty() {
            payloads.push(&http.body);
        }
    }
    for raw in payloads {
        if raw.is_empty() {
            continue;
        }
        scan_raw_into(raw, compiled, &mut events);
    }
    let proto = if events.is_empty() {
        String::new()
    } else {
        decoded.protocol.clone()
    };
    FrameScan {
        frame: decoded.frame,
        proto,
        events,
    }
}

struct EmitState {
    hits: usize,
    flags: Vec<String>,
    seen_flags: HashSet<String>,
    seen_hits: HashSet<(String, String)>,
    stopped: bool,
}

fn emit_frame_events(
    ctx: &mut FeatureContext,
    state: &mut EmitState,
    scan: FrameScan,
    max_hits: i64,
    compiled: &CompiledSet,
) -> bool {
    let frame = scan.frame.to_string();
    let proto = scan.proto;
    for event in scan.events {
        match event {
            ScanEvent::Hit {
                label,
                pattern_index,
                snippet: snip,
            } => {
                state.hits += 1;
                let pattern = &compiled.patterns()[pattern_index].source;
                ctx.report(
                    &format!(
                        "[{}] 帧 {} ({}) 命中 {}: …{}…",
                        proto,
                        frame,
                        label,
                        python_repr(pattern),
                        snip
                    ),
                    "good",
                );
                if state
                    .seen_hits
                    .insert((frame.clone(), pattern.clone()))
                {
                    ctx.scan_hit_marks.push(state.hits);
                    ctx.add_finding(
                        "other",
                        &format!("命中 {pattern}"),
                        &frame,
                        &format!("[{}] ({}) …{}…", proto, label, snip),
                        "good",
                        None,
                    );
                }
                if state.hits as i64 >= max_hits {
                    ctx.report("命中数量达到上限，停止扫描", "warn");
                    state.stopped = true;
                    return false;
                }
            }
            ScanEvent::Flag { label, flag } => {
                if state.seen_flags.insert(flag.clone()) {
                    state.flags.push(flag.clone());
                    ctx.report(
                        &format!("[{}] 帧 {} 发现 flag: {}", proto, frame, flag),
                        "good",
                    );
                    ctx.scan_hit_marks.push(state.hits);
                    ctx.add_finding(
                        "flag",
                        &flag,
                        &frame,
                        &format!("[{}] {}", proto, label),
                        "good",
                        None,
                    );
                }
            }
        }
    }
    true
}

fn finish_native_scan(
    ctx: &mut FeatureContext,
    state: EmitState,
    processed: usize,
) {
    ctx.scan_hit_total = state.hits;
    if processed == 0 && state.hits == 0 && state.flags.is_empty() {
        ctx.report("没有可分析的报文", "warn");
        return;
    }
    ctx.set_progress(100);
    if !state.flags.is_empty() {
        ctx.report("===== 汇总 flag =====", "good");
        for flag in &state.flags {
            ctx.report(flag, "good");
        }
    }
    ctx.report(
        &format!("关键字检测完成，共 {} 处命中", state.hits),
        if state.hits > 0 { "info" } else { "warn" },
    );
}

/// Single-pass native scan with exact tshark parity: frames are scanned and
/// checked for exact-mode compatibility together, buffered until the scan
/// stops (hit limit or end of capture) and only then emitted.  A capture that
/// needs tshark's dissectors falls back before any output is produced.
fn native_pcap_scan_strict(ctx: &mut FeatureContext, compiled: &CompiledSet, max_hits: i64) {
    let shard_range = ctx.shard_range();
    let Some(total_frames) = count_frames_fast(&ctx.pcap) else {
        tshark_pcap_scan(ctx, compiled, max_hits, "");
        return;
    };
    let effective_total = match shard_range {
        Some((start, end)) => end.saturating_sub(start).saturating_add(1),
        None => total_frames,
    };
    let chunk = chunk_frames_of(ctx);
    let chunk_report = if effective_total > chunk {
        let ranges = (effective_total + chunk - 1) / chunk;
        Some(format!("分块扫描：{} 个区间，每区间 {} 帧", ranges, chunk))
    } else {
        None
    };
    let mut reader = match PcapReader::open(&ctx.pcap) {
        Ok(reader) => reader,
        Err(_) => {
            tshark_pcap_scan(ctx, compiled, max_hits, "");
            return;
        }
    };
    let mut frames: Vec<FrameScan> = Vec::new();
    let mut deferred_events = 0usize;
    let mut simulated_hits = 0usize;
    let mut processed = 0usize;
    let mut frame_counter = 0usize;
    let mut cancelled = false;
    let mut fallback = false;
    loop {
        let item = match reader.next_packet() {
            Some(item) => item,
            None => break,
        };
        let packet = match item {
            Ok(packet) => packet,
            Err(_) => {
                fallback = true;
                break;
            }
        };
        frame_counter += 1;
        if let Some((start, end)) = shard_range {
            let frame = frame_counter as u64;
            if frame > end {
                break;
            }
            if frame < start {
                if frame_counter % 200 == 1 && ctx.check_cancel().is_err() {
                    cancelled = true;
                    break;
                }
                continue;
            }
        }
        if (frame_counter - 1) % 200 == 0 {
            if effective_total > 0 {
                let done = processed as f64 / effective_total as f64 * 90.0;
                ctx.set_progress(done.min(90.0) as i32);
            }
            if ctx.check_cancel().is_err() {
                cancelled = true;
                break;
            }
        }
        let decoded = decode_packet(&packet);
        if !packet_exact_mode(&decoded) {
            fallback = true;
            break;
        }
        let scan = scan_frame_strict(&decoded, compiled);
        let mut reached = false;
        for event in &scan.events {
            if matches!(event, ScanEvent::Hit { .. }) {
                simulated_hits += 1;
                if simulated_hits as i64 >= max_hits {
                    reached = true;
                    break;
                }
            }
        }
        if !scan.events.is_empty() {
            deferred_events += scan.events.len();
            if deferred_events > 500_000 || frames.len() >= 200_000 {
                fallback = true;
                break;
            }
            frames.push(scan);
        }
        processed += 1;
        if reached {
            break;
        }
    }
    if fallback {
        tshark_pcap_scan(ctx, compiled, max_hits, "");
        return;
    }
    if let Some(line) = &chunk_report {
        ctx.report(line, "debug");
    }
    let mut state = EmitState {
        hits: 0,
        flags: Vec::new(),
        seen_flags: HashSet::new(),
        seen_hits: HashSet::new(),
        stopped: false,
    };
    for scan in frames {
        if !emit_frame_events(ctx, &mut state, scan, max_hits, compiled) {
            break;
        }
    }
    if cancelled {
        return;
    }
    let _ = state.stopped;
    finish_native_scan(ctx, state, processed);
}

fn native_pcap_scan(    ctx: &mut FeatureContext,
    compiled: &CompiledSet,
    max_hits: i64,
    post_only: bool,
    total_frames: u64,
    strict: bool,
) {
    let shard_range = ctx.shard_range();
    let effective_total = match shard_range {
        Some((start, end)) => end.saturating_sub(start).saturating_add(1),
        None => total_frames,
    };
    let chunk = chunk_frames_of(ctx);
    if effective_total > chunk {
        let ranges = (effective_total + chunk - 1) / chunk;
        ctx.report(
            &format!("分块扫描：{} 个区间，每区间 {} 帧", ranges, chunk),
            "debug",
        );
    }
    let mut reader = match PcapReader::open(&ctx.pcap) {
        Ok(reader) => reader,
        Err(err) => {
            ctx.report(&format!("无法读取抓包: {err}"), "error");
            ctx.report("没有可分析的报文", "warn");
            return;
        }
    };
    let mut state = EmitState {
        hits: 0,
        flags: Vec::new(),
        seen_flags: HashSet::new(),
        seen_hits: HashSet::new(),
        stopped: false,
    };
    let mut processed = 0usize;
    let mut frame_counter = 0usize;
    loop {
        let item = match reader.next_packet() {
            Some(item) => item,
            None => break,
        };
        let packet = match item {
            Ok(packet) => packet,
            Err(err) => {
                ctx.report(&format!("读取抓包失败: {err}"), "error");
                break;
            }
        };
        frame_counter += 1;
        if let Some((start, end)) = shard_range {
            let frame = frame_counter as u64;
            if frame > end {
                break;
            }
            if frame < start {
                if frame_counter % 200 == 1 && ctx.check_cancel().is_err() {
                    return;
                }
                continue;
            }
        }
        if (frame_counter - 1) % 200 == 0 {
            if effective_total > 0 {
                let done = processed as f64 / effective_total as f64 * 90.0;
                ctx.set_progress(done.min(90.0) as i32);
            }
            if ctx.check_cancel().is_err() {
                return;
            }
        }
        let decoded = decode_packet(&packet);
        if post_only {
            let is_post = decoded
                .http
                .as_ref()
                .map(|http| http.is_request && http.method.eq_ignore_ascii_case("POST"))
                .unwrap_or(false);
            if !is_post {
                continue;
            }
        }
        let scan = if strict {
            scan_frame_strict(&decoded, compiled)
        } else {
            scan_frame_best_effort(&decoded, compiled)
        };
        if !emit_frame_events(ctx, &mut state, scan, max_hits, compiled) {
            break;
        }
        processed += 1;
    }
    let _ = state.stopped;
    finish_native_scan(ctx, state, processed);
}

// ---------------------------------------------------------------------------
// tshark field-row fallback (exact Python parity for complex protocols)
// ---------------------------------------------------------------------------

const TSHARK_SCAN_FIELDS: &[&str] = &[
    "frame.number",
    "_ws.col.protocol",
    "_ws.col.info",
    "tcp.payload",
    "udp.payload",
    "data.data",
    "http.file_data",
    "http.request.uri",
    "http.request.full_uri",
    "http.cookie",
    "http.authorization",
    "http.user_agent",
];

struct PcapScanState {
    hits: usize,
    flags: Vec<String>,
    seen_flags: HashSet<String>,
    seen_hits: HashSet<(String, String)>,
    processed: usize,
    stopped: bool,
}

/// Faithful port of the Python keyword scan: rows come from the same tshark
/// field list (including reassembled HTTP metadata/file data) so findings and
/// logs match the Python oracle byte for byte.
fn tshark_pcap_scan(
    ctx: &mut FeatureContext,
    compiled: &CompiledSet,
    max_hits: i64,
    display_filter: &str,
) {
    let fields: Vec<String> = TSHARK_SCAN_FIELDS.iter().map(|s| s.to_string()).collect();
    let tshark_path = ctx
        .tshark
        .as_ref()
        .map(|tshark| tshark.path.clone())
        .unwrap_or_default();
    let total_frames = fnet_core::tshark::count_frames(&ctx.pcap, &tshark_path, 600);
    let shard_range = ctx.shard_range();
    let (range_start, range_end) = match shard_range {
        Some((start, end)) => {
            let bounded_end = if total_frames > 0 {
                end.min(total_frames)
            } else {
                end
            };
            (start, bounded_end)
        }
        None => (1, total_frames),
    };
    let effective_total = if range_end >= range_start {
        range_end - range_start + 1
    } else {
        0
    };
    let chunk = chunk_frames_of(ctx);
    let mut ranges: Vec<Option<(u64, u64)>> = Vec::new();
    if total_frames > 0 && effective_total > chunk {
        let mut start = range_start;
        while start <= range_end {
            ranges.push(Some((start, (start + chunk - 1).min(range_end))));
            start += chunk;
        }
        ctx.report(
            &format!(
                "分块扫描：{} 个区间，每区间 {} 帧",
                ranges.len(),
                chunk
            ),
            "debug",
        );
    } else {
        ranges.push(None);
    }
    let mut state = PcapScanState {
        hits: 0,
        flags: Vec::new(),
        seen_flags: HashSet::new(),
        seen_hits: HashSet::new(),
        processed: 0,
        stopped: false,
    };
    for bounds in ranges {
        if state.stopped {
            break;
        }
        let rows = match bounds {
            None => common::tshark_rows(ctx, &fields, display_filter, 200_000, None),
            Some((start, end)) => {
                let bound = format!("frame.number >= {start} && frame.number <= {end}");
                let combined = if display_filter.is_empty() {
                    bound
                } else {
                    format!("({display_filter}) && {bound}")
                };
                common::tshark_rows(ctx, &fields, &combined, 200_000, None)
            }
        };
        if rows.is_empty() {
            continue;
        }
        if !scan_tshark_rows(ctx, &rows, compiled, max_hits, effective_total, &mut state) {
            break;
        }
    }
    ctx.scan_hit_total = state.hits;
    if state.processed == 0 && state.hits == 0 && state.flags.is_empty() {
        ctx.report("没有可分析的报文", "warn");
        return;
    }
    ctx.set_progress(100);
    if !state.flags.is_empty() {
        ctx.report("===== 汇总 flag =====", "good");
        for flag in &state.flags {
            ctx.report(flag, "good");
        }
    }
    ctx.report(
        &format!("关键字检测完成，共 {} 处命中", state.hits),
        if state.hits > 0 { "info" } else { "warn" },
    );
}

fn scan_tshark_rows(
    ctx: &mut FeatureContext,
    rows: &[Vec<String>],
    compiled: &CompiledSet,
    max_hits: i64,
    total_frames: u64,
    state: &mut PcapScanState,
) -> bool {
    for (index, row) in rows.iter().enumerate() {
        if index % 200 == 0 {
            let done = state.processed + index;
            if total_frames > 0 {
                let progress = ((done as f64 / total_frames as f64 * 90.0) as i64).min(90);
                ctx.set_progress(progress as i32);
            }
            if ctx.check_cancel().is_err() {
                state.stopped = true;
                return false;
            }
        }
        let mut cells = row.clone();
        if cells.len() < TSHARK_SCAN_FIELDS.len() {
            cells.resize(TSHARK_SCAN_FIELDS.len(), String::new());
        }
        let frame = cells[0].clone();
        let proto = cells[1].clone();
        let payloads = [
            cells[3].clone(),
            cells[4].clone(),
            cells[5].clone(),
            cells[6].clone(),
        ];
        let meta = cells[7..12].join("\n");
        let mut haystacks: Vec<(String, String)> = Vec::new();
        if !meta.is_empty() {
            haystacks.push(("redis".to_string(), meta));
        }
        for raw in &payloads {
            let data = hex_to_bytes(raw);
            if data.is_empty() {
                continue;
            }
            for (label, view) in decoded_views(&data) {
                haystacks.push((label, view));
            }
        }
        for (label, haystack) in &haystacks {
            if haystack.is_empty() {
                continue;
            }
            for index in compiled.matched_indices(haystack) {
                let compiled_pattern = &compiled.patterns()[index];
                let pattern = &compiled_pattern.source;
                for (start, end) in compiled_pattern.find_matches(haystack) {
                    state.hits += 1;
                    let snip = snippet(haystack, start, end);
                    ctx.report(
                        &format!(
                            "[{proto}] 帧 {frame} ({label}) 命中 {}: …{snip}…",
                            python_repr(pattern)
                        ),
                        "good",
                    );
                    if state.seen_hits.insert((frame.clone(), pattern.clone())) {
                        ctx.scan_hit_marks.push(state.hits);
                        ctx.add_finding(
                            "other",
                            &format!("命中 {pattern}"),
                            &frame,
                            &format!("[{proto}] ({label}) …{snip}…"),
                            "good",
                            None,
                        );
                    }
                    if state.hits as i64 >= max_hits {
                        ctx.report("命中数量达到上限，停止扫描", "warn");
                        state.stopped = true;
                        return false;
                    }
                }
            }
            for flag in find_flags(haystack) {
                if state.seen_flags.insert(flag.clone()) {
                    state.flags.push(flag.clone());
                    ctx.report(
                        &format!("[{proto}] 帧 {frame} 发现 flag: {flag}"),
                        "good",
                    );
                    ctx.scan_hit_marks.push(state.hits);
                    ctx.add_finding(
                        "flag",
                        &flag,
                        &frame,
                        &format!("[{proto}] {label}"),
                        "good",
                        None,
                    );
                }
            }
        }
    }
    state.processed += rows.len();
    true
}

// ---------------------------------------------------------------------------
// Parsed log scan
// ---------------------------------------------------------------------------

fn log_keyword_scan(ctx: &mut FeatureContext, compiled: &CompiledSet, max_hits: i64) {
    let log = logfile::parse_path(&ctx.pcap, MAX_RECORDS);
    if log.records.is_empty() {
        ctx.report("日志中没有可扫描的记录", "warn");
        return;
    }
    ctx.report(
        &format!(
            "日志关键字扫描：{}，{} 条记录",
            log.format_name(),
            log.records.len()
        ),
        "info",
    );
    let decode = param_truthy(ctx, "decode", true);
    let mut hits = 0usize;
    let mut seen: HashSet<(usize, String)> = HashSet::new();
    let mut flags: Vec<String> = Vec::new();
    let mut seen_flags: HashSet<String> = HashSet::new();
    'records: for record in &log.records {
        if ctx.check_cancel().is_err() {
            return;
        }
        let mut haystacks: Vec<(&str, String)> = vec![("raw", record.raw.clone())];
        if decode {
            let unquoted = url_unquote(&record.raw);
            if unquoted != record.raw {
                haystacks.push(("url", unquoted));
            }
        }
        for (label, haystack) in &haystacks {
            for index in compiled.matched_indices(haystack) {
                let compiled_pattern = &compiled.patterns()[index];
                let pattern = &compiled_pattern.source;
                let Some((start, end)) = compiled_pattern.search_first(haystack) else {
                    continue;
                };
                hits += 1;
                let snip = snippet(haystack, start, end);
                ctx.report(
                    &format!(
                        "行 {} ({label}) 命中 {}: …{snip}…",
                        record.line,
                        python_repr(pattern)
                    ),
                    "good",
                );
                if seen.insert((record.line, pattern.clone())) {
                    let is_flag = !find_flags(haystack).is_empty() || flag_like_pattern(pattern);
                    let summary = if is_flag {
                        format!("发现 flag：{pattern}")
                    } else {
                        format!("日志关键字命中：{pattern}")
                    };
                    let mut extra = BTreeMap::new();
                    extra.insert("line".to_string(), record.line.to_string());
                    extra.insert("log_time".to_string(), record.time.clone());
                    ctx.add_finding(
                        if is_flag { "flag" } else { "log" },
                        &summary,
                        "",
                        &format!("第 {} 行 ({label}) …{snip}…", record.line),
                        if is_flag { "good" } else { "info" },
                        Some(extra),
                    );
                }
                if hits as i64 >= max_hits {
                    ctx.report("命中数量达到上限，停止扫描", "warn");
                    break 'records;
                }
            }
            for flag in find_flags(haystack) {
                if !seen_flags.insert(flag.clone()) {
                    continue;
                }
                flags.push(flag.clone());
                ctx.report(&format!("行 {} 发现 flag: {flag}", record.line), "good");
                let mut extra = BTreeMap::new();
                extra.insert("line".to_string(), record.line.to_string());
                ctx.add_finding(
                    "flag",
                    &flag,
                    "",
                    &format!("第 {} 行 {label}", record.line),
                    "good",
                    Some(extra),
                );
            }
            if hits as i64 >= max_hits {
                break 'records;
            }
        }
    }
    ctx.set_progress(100);
    if !flags.is_empty() {
        ctx.report("===== 汇总 flag =====", "good");
        for flag in &flags {
            ctx.report(flag, "good");
        }
    }
    ctx.report(
        &format!("关键字检测完成，共 {hits} 处命中"),
        if hits > 0 { "info" } else { "warn" },
    );
}

// Re-export helper for other native features.
pub fn _hex_payload(raw: &str) -> Vec<u8> {
    hex_to_bytes(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoded_views_finds_base64_and_url() {
        let data = b"ZmxhZ3t0ZXN0fQ==";
        let views = decoded_views(data);
        assert_eq!(views[0].0, "raw");
        assert!(views
            .iter()
            .any(|(label, value)| label == "base64" && value.contains("flag{test}")));
        let url = decoded_views(b"x%66lag%7Burl%7D");
        assert!(url
            .iter()
            .any(|(label, value)| label == "url" && value == "xflag{url}"));
    }

    #[test]
    fn short_keywords_use_word_boundaries() {
        let compiled = compile_pattern("CTF");
        assert_eq!(compiled.find_matches("ctf.local"), vec![(0, 3)]);
        assert!(compiled.find_matches("xctf").is_empty());
        assert!(compiled.find_matches("ctfshow").is_empty());
        let flag_re = compile_pattern(r"(flag\{.+?\}|ctf\{.+?\})");
        assert_eq!(flag_re.find_matches("x flag{abc} y").len(), 1);
    }

    #[test]
    fn compiled_set_preserves_pattern_order_and_matches() {
        let patterns = vec![
            compile_pattern("CTF"),
            compile_pattern(r"(flag\{.+?\}|ctf\{.+?\})"),
            compile_pattern("xctf"),
        ];
        let set = CompiledSet::new(patterns);
        let haystack = "x flag{abc} y ctf.local xxctf";
        let indices = set.matched_indices(haystack);
        assert_eq!(indices, vec![0, 1, 2]);
        let mut sources: Vec<&str> = Vec::new();
        for index in indices {
            let pattern = &set.patterns()[index];
            if !pattern.find_matches(haystack).is_empty() {
                sources.push(&pattern.source);
            }
        }
        assert_eq!(
            sources,
            vec!["CTF", r"(flag\{.+?\}|ctf\{.+?\})"]
        );
        let none = CompiledSet::new(vec![compile_pattern("zzz")]);
        assert!(none.matched_indices("nothing here").is_empty());
        let empty = CompiledSet::new(Vec::new());
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert!(empty.matched_indices("anything").is_empty());
    }

    #[test]
    fn native_exact_mode_matches_tshark_payload_fields() {
        let patterns = CompiledSet::new(vec![compile_pattern("flag")]);
        let mut udp = DecodedPacket {
            frame: 8,
            protocol: "UDP".into(),
            l4: "UDP".into(),
            src_port: Some(40000),
            dst_port: Some(40001),
            udp_payload: b"GET /x?q=flag{udp}".to_vec(),
            ..DecodedPacket::default()
        };
        assert!(packet_exact_mode(&udp));
        let scan = scan_frame_strict(&udp, &patterns);
        // tshark exposes generic UDP payload in udp.payload and data.data.
        assert_eq!(scan.events.len(), 4);
        let hits = scan
            .events
            .iter()
            .filter(|event| matches!(event, ScanEvent::Hit { .. }))
            .count();
        assert_eq!(hits, 2);

        udp.protocol = "DNS".into();
        udp.dst_port = Some(53);
        assert!(packet_exact_mode(&udp));
        let scan = scan_frame_strict(&udp, &patterns);
        let hits = scan
            .events
            .iter()
            .filter(|event| matches!(event, ScanEvent::Hit { .. }))
            .count();
        assert_eq!(hits, 1);

        let http = DecodedPacket {
            frame: 4,
            protocol: "HTTP".into(),
            l4: "TCP".into(),
            src_port: Some(40001),
            dst_port: Some(80),
            tcp_payload: b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
            http: Some(fnet_core::pcap::HttpMessage::default()),
            ..DecodedPacket::default()
        };
        assert!(!packet_exact_mode(&http));

        let tls = DecodedPacket {
            frame: 12,
            protocol: "TCP".into(),
            l4: "TCP".into(),
            src_port: Some(40142),
            dst_port: Some(3389),
            tcp_payload: vec![0x16, 0x03, 0x03, 0x00, 0x2f],
            ..DecodedPacket::default()
        };
        assert!(!packet_exact_mode(&tls));

        let icmp = DecodedPacket {
            frame: 7,
            protocol: "ICMP".into(),
            l4: "ICMP".into(),
            info: "Echo (ping) request".into(),
            data_payload: b"flag{icmp}".to_vec(),
            ..DecodedPacket::default()
        };
        assert!(packet_exact_mode(&icmp));
        let scan = scan_frame_strict(&icmp, &patterns);
        let hits = scan
            .events
            .iter()
            .filter(|event| matches!(event, ScanEvent::Hit { .. }))
            .count();
        assert_eq!(hits, 1);

        let other_icmp = DecodedPacket {
            info: "Destination unreachable".into(),
            ..icmp
        };
        assert!(!packet_exact_mode(&other_icmp));
    }

    #[test]
    fn python_repr_matches_python() {
        assert_eq!(python_repr("flag"), "'flag'");
        assert_eq!(
            python_repr(r"(Zmxh[\w+/\=]+|TVpXR0[\w+/\=]+)"),
            r"'(Zmxh[\\w+/\\=]+|TVpXR0[\\w+/\\=]+)'"
        );
    }

    #[test]
    fn url_unquote_handles_percent_and_utf8() {
        assert_eq!(url_unquote("a%20b"), "a b");
        assert_eq!(url_unquote("%E4%B8%AD"), "中");
        assert_eq!(url_unquote("100%zz"), "100%zz");
        assert_eq!(url_unquote("plain"), "plain");
    }

    #[test]
    fn tolerant_base64_matches_python() {
        assert_eq!(tolerant_base64_decode("ZmxhZ3t4fQ==").unwrap(), b"flag{x}");
        assert!(tolerant_base64_decode("ZmxhZ3t4fQ").is_none());
        assert!(tolerant_base64_decode("A").is_none());
        assert!(tolerant_base64_decode("!!!").unwrap().is_empty());
        assert!(tolerant_base64_decode("\x01ZmxhZ3t4fQ\x07").is_none());
        assert_eq!(
            tolerant_base64_decode("\x01ZmxhZ3t4fQ==\x07").unwrap(),
            b"flag{x}"
        );
        assert_eq!(tolerant_base64_decode("pass=QGluaV9z").unwrap(), b"\xa5\xab,@ini_s");
        assert!(tolerant_base64_decode("Zg").is_none());
        assert!(tolerant_base64_decode("Zg=").is_none());
        assert_eq!(tolerant_base64_decode("Zg==").unwrap(), b"f");
        assert_eq!(tolerant_base64_decode("Zm9v=").unwrap(), b"foo");
    }

    #[test]
    fn decoded_views_fast_paths_match_reference() {
        let plain = decoded_views(b"plain text without encodings");
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0].0, "raw");
        assert_eq!(plain[0].1, "plain text without encodings");

        let url = decoded_views(b"x%66lag%7Burl%7D");
        assert!(url
            .iter()
            .any(|(label, value)| label == "url" && value == "xflag{url}"));

        let no_escape = decoded_views(b"100%zz and %2");
        assert_eq!(no_escape.len(), 1);

        let spaced = decoded_views(b"Z m x h Z 3 t 0 f Q = =");
        assert!(spaced
            .iter()
            .any(|(label, value)| label == "base64" && value.contains("flag")));
    }
    fn decoded_views_reference(data: &[u8]) -> Vec<(String, String)> {
        let text = match std::str::from_utf8(data) {
            Ok(text) => text.to_string(),
            Err(_) => payload_text_bytes(data),
        };
        let mut extras: Vec<(String, String)> = Vec::new();
        let stripped = strip_whitespace(&text);
        let length = if stripped.is_ascii() {
            stripped.len()
        } else {
            stripped.chars().count()
        };
        if (8..=400_000).contains(&length) {
            if stripped.is_ascii() {
                let padding = (4 - length % 4) % 4;
                let candidate = if padding == 0 {
                    stripped.as_ref().to_string()
                } else {
                    format!("{}{}", stripped.as_ref(), "=".repeat(padding))
                };
                if let Some(decoded) = tolerant_base64_decode(&candidate) {
                    if !decoded.is_empty() && decoded != data && printable_ratio(&decoded) > 0.65 {
                        extras.push(("base64".to_string(), payload_text_bytes(&decoded)));
                    }
                }
            }
            if has_percent_escape(&text) {
                let unquoted = url_unquote(&text);
                if unquoted != text {
                    extras.push(("url".to_string(), unquoted));
                }
            }
        }
        let mut views = vec![("raw".to_string(), text)];
        views.extend(extras);
        views
    }

    #[test]
    fn decoded_views_impl_matches_reference_on_corpus() {
        let mut cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"plain text without encodings".to_vec(),
            b"short".to_vec(),
            b"1234567".to_vec(),
            b"12345678".to_vec(),
            b"ZmxhZ3t4fQ==".to_vec(),
            b"ZmxhZ3t4fQ".to_vec(),
            b" Z m x h Z 3 t 0 f Q = = ".to_vec(),
            b"ZmxhZ3t4fQ==\r\n".to_vec(),
            b"!!!ZmxhZ3t4fQ==!!!".to_vec(),
            b"x%66lag%7Burl%7D".to_vec(),
            b"100%zz and %2".to_vec(),
            b"%E4%B8%AD%E6%96%87".to_vec(),
            b"plain %41%42%43 percent".to_vec(),
            b"pass=QGluaV9z".to_vec(),
            "  \t Z m x h Z 3 t 0 f Q = = \n".as_bytes().to_vec(),
            "中文内容 %66lag%7Bx%7D".as_bytes().to_vec(),
            "中 Z m x h Z 3 t 0 f Q = =".as_bytes().to_vec(),
            b"\xff\xfeZm xhZ3t0fQ==".to_vec(),
            b"\xff\xfe\xfd\xfc raw bytes \x01\x02".to_vec(),
            b"GET /x?q=flag%7Babc%7D HTTP/1.1".to_vec(),
        ];
        let mut state = 0x1234_5678_9abc_def0u64;
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=% \t\r\n!\xff";
        for _ in 0..400 {
            let len = (next_test_rand(&mut state) % 40) as usize;
            let mut data = Vec::with_capacity(len);
            for _ in 0..len {
                let index = (next_test_rand(&mut state) as usize) % alphabet.len();
                data.push(alphabet[index]);
            }
            cases.push(data);
        }
        for case in cases {
            let fast = decoded_views(&case);
            let reference = decoded_views_reference(&case);
            assert_eq!(fast, reference, "case={case:?}");
        }
    }

    fn next_test_rand(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *state >> 33
    }

    fn snippet_reference(haystack: &str, start: usize, end: usize) -> String {
        let before: String = haystack[..start]
            .chars()
            .rev()
            .take(50)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let after: String = haystack[end..].chars().take(70).collect();
        format!("{before}{}{after}", &haystack[start..end])
            .replace('\r', " ")
            .replace('\n', " ")
    }

    #[test]
    fn snippet_matches_reference_on_unicode_and_boundaries() {
        let haystack = format!(
            "{}\r\n{}\n{}",
            "前缀a1".repeat(30),
            "flag{中间🙂x}".repeat(10),
            "尾部b2".repeat(40)
        );
        let boundaries: Vec<usize> = haystack
            .char_indices()
            .map(|(index, _)| index)
            .chain(std::iter::once(haystack.len()))
            .collect();
        for (start_index, &start) in boundaries.iter().enumerate().step_by(3) {
            for &end in boundaries.iter().skip(start_index).step_by(7) {
                assert_eq!(
                    snippet(&haystack, start, end),
                    snippet_reference(&haystack, start, end),
                    "start={start} end={end}"
                );
            }
        }
        for (start, end) in [(0, 0), (0, 3), (haystack.len(), haystack.len())] {
            assert_eq!(snippet(&haystack, start, end), snippet_reference(&haystack, start, end));
        }
    }

    #[test]
    fn default_meta_hits_preserves_newline_patterns() {
        let normal = CompiledSet::new(vec![compile_pattern("flag")]);
        assert!(!normal.default_meta_hits);
        let empty = DecodedPacket {
            frame: 1,
            protocol: "UDP".into(),
            l4: "UDP".into(),
            ..DecodedPacket::default()
        };
        let scan = scan_frame_strict(&empty, &normal);
        assert!(scan.events.is_empty());
        assert!(scan.proto.is_empty());

        let newline = CompiledSet::new(vec![compile_pattern("\n")]);
        assert!(newline.default_meta_hits);
        let scan = scan_frame_strict(&empty, &newline);
        assert_eq!(scan.events.len(), 4);
        assert!(scan.events.iter().all(|event| match event {
            ScanEvent::Hit { label, .. } => *label == "redis",
            _ => false,
        }));
        assert_eq!(scan.proto, "UDP");

        let mut with_payload = empty.clone();
        with_payload.udp_payload = b"flag{abc}".to_vec();
        let scan = scan_frame_strict(&with_payload, &normal);
        assert!(scan.events.iter().all(|event| match event {
            ScanEvent::Hit { label, .. } => *label == "raw",
            _ => true,
        }));
        assert!(!scan.events.is_empty());
    }

}
