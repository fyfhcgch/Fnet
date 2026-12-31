//! Keyword / flag scanning across all payloads of a capture.
//!
//! Port of ``fnet/features/text_scan.py``: native pcap scanning (no tshark
//! required) over packet payloads and HTTP fields, plus parsed-log scanning.
//! Built-in rules come from ``Config::regmatch()``; custom ``keywords`` /
//! ``regex`` params, hex/decimal rules, Base64/URL decoded views and the
//! ``flag{...}`` finding policy follow the Python implementation.

use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

use crate::common;
use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use fnet_core::logfile::{self, MAX_RECORDS};
use fnet_core::pcap::{
    decode_packet, hex_to_bytes, payload_text_bytes, printable_ratio, PcapReader,
};
use regex::{Regex, RegexBuilder};
use serde_json::{Map, Value};

fn whitespace_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+").unwrap())
}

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

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode like Python's ``urllib.parse.unquote`` (UTF-8 replace).
pub fn url_unquote(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex_val(bytes[index + 1]), hex_val(bytes[index + 2])) {
                out.push(high * 16 + low);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Tolerant Base64 decode matching ``base64.b64decode(..., validate=False)``.
///
/// Python discards every character outside the base64 alphabet (except that
/// ``=`` only counts as padding when it trails the cleaned string; stray
/// ``=`` in the middle is ignored).  Padding validation follows the cleaned
/// data length: 2 leftover chars need ``>=2`` trailing ``=``, 3 need ``>=1``.
fn tolerant_base64_decode(input: &str) -> Option<Vec<u8>> {
    if !input.is_ascii() {
        return None;
    }
    let mut cleaned: Vec<char> = Vec::with_capacity(input.len());
    for ch in input.chars() {
        if ch == '=' || base64_value(ch).is_some() {
            cleaned.push(ch);
        }
    }
    let data_count = cleaned.iter().filter(|ch| **ch != '=').count();
    let trailing_pad = cleaned.iter().rev().take_while(|ch| **ch == '=').count();
    let remainder = data_count % 4;
    match remainder {
        1 => return None,
        2 if trailing_pad < 2 => return None,
        3 if trailing_pad < 1 => return None,
        _ => {}
    }
    let data: Vec<u8> = cleaned
        .iter()
        .filter_map(|ch| base64_value(*ch))
        .collect();
    let mut out: Vec<u8> = Vec::with_capacity(data.len() / 4 * 3);
    let mut index = 0usize;
    while index + 4 <= data.len() {
        let value = ((data[index] as u32) << 18)
            | ((data[index + 1] as u32) << 12)
            | ((data[index + 2] as u32) << 6)
            | data[index + 3] as u32;
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
        index += 4;
    }
    let remaining = data.len() - index;
    if remaining == 2 {
        let value = ((data[index] as u32) << 18) | ((data[index + 1] as u32) << 12);
        out.push((value >> 16) as u8);
    } else if remaining == 3 {
        let value = ((data[index] as u32) << 18)
            | ((data[index + 1] as u32) << 12)
            | ((data[index + 2] as u32) << 6);
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
    }
    Some(out)
}

fn base64_value(ch: char) -> Option<u8> {
    match ch {
        'A'..='Z' => Some(ch as u8 - b'A'),
        'a'..='z' => Some(ch as u8 - b'a' + 26),
        '0'..='9' => Some(ch as u8 - b'0' + 52),
        '+' => Some(62),
        '/' => Some(63),
        _ => None,
    }
}

/// Cheap transforms that reveal encoded flags: raw, base64, url.
pub fn decoded_views(data: &[u8]) -> Vec<(String, String)> {
    let mut views: Vec<(String, String)> = Vec::new();
    let text = payload_text_bytes(data);
    views.push(("raw".to_string(), text.clone()));
    let stripped = whitespace_re().replace_all(&text, "").to_string();
    let length = stripped.chars().count();
    if (8..=400_000).contains(&length) {
        let padding = (4 - length % 4) % 4;
        let candidate = format!("{stripped}{}", "=".repeat(padding));
        if let Some(decoded) = tolerant_base64_decode(&candidate) {
            if !decoded.is_empty() && decoded != data && printable_ratio(&decoded) > 0.65 {
                views.push(("base64".to_string(), payload_text_bytes(&decoded)));
            }
        }
        let unquoted = url_unquote(&text);
        if unquoted != text {
            views.push(("url".to_string(), unquoted));
        }
    }
    views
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
}

impl CompiledPattern {
    /// All non-overlapping matches (byte offsets), honouring word boundaries
    /// for short plain keywords like Python's lookaround wrapper.
    pub fn find_matches(&self, haystack: &str) -> Vec<(usize, usize)> {
        match &self.kind {
            PatternKind::Regex(regex) => regex
                .find_iter(haystack)
                .map(|mat| (mat.start(), mat.end()))
                .collect(),
            PatternKind::WordLiteral(regex) => {
                let mut out = Vec::new();
                for mat in regex.find_iter(haystack) {
                    let start = mat.start();
                    let end = mat.end();
                    let before = haystack[..start].chars().next_back();
                    let after = haystack[end..].chars().next();
                    let is_word = |ch: Option<char>| {
                        matches!(ch, Some(c) if c.is_ascii_alphanumeric() || c == '_')
                    };
                    if !is_word(before) && !is_word(after) {
                        out.push((start, end));
                    }
                }
                out
            }
        }
    }

    pub fn search_first(&self, haystack: &str) -> Option<(usize, usize)> {
        self.find_matches(haystack).into_iter().next()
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
            kind: PatternKind::Regex(regex),
        };
    }
    let regex = RegexBuilder::new(&regex::escape(pattern))
        .case_insensitive(true)
        .build()
        .expect("escaped literal always compiles");
    CompiledPattern {
        source: pattern.to_string(),
        kind: PatternKind::Regex(regex),
    }
}

fn snippet(haystack: &str, start: usize, end: usize) -> String {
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

/// Keep flag/encoded-flag rules when scanning text logs.
fn flag_like_pattern(pattern: &str) -> bool {
    let lowered = pattern.to_lowercase();
    pattern.contains('{')
        || lowered.contains("flag")
        || ["zmxh", "tvp", "mzw", "ctf", "begin", "q0nur", "q1rg"]
            .iter()
            .any(|prefix| lowered.starts_with(prefix))
}

fn build_patterns(ctx: &FeatureContext, is_log: bool) -> Vec<CompiledPattern> {
    let mut auto_patterns = if ctx.param_bool("auto_regex", true) {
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
    compiled
}

fn max_hits_of(ctx: &FeatureContext) -> usize {
    let value = ctx.param_i64("max_hits", 500);
    if value <= 0 {
        500
    } else {
        value as usize
    }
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
    let decode = ctx.param_bool("decode", true);
    if decode {
        ctx.report("已启用 Base64/URL 解码辅助扫描", "debug");
    }
    let post_only = ctx.param_bool("post_only", false);
    if post_only {
        ctx.report("仅扫描 POST 请求", "info");
    }
    if ctx.tshark.is_some() {
        let display_filter = if post_only {
            "http.request.method == POST"
        } else {
            ""
        };
        tshark_pcap_scan(ctx, &compiled, max_hits, display_filter);
        return;
    }
    let total_frames = fnet_core::pcap::count_packets(&ctx.pcap);
    let mut reader = match PcapReader::open(&ctx.pcap) {
        Ok(reader) => reader,
        Err(err) => {
            ctx.report(&format!("无法读取抓包: {err}"), "error");
            ctx.report("没有可分析的报文", "warn");
            return;
        }
    };
    let mut hits = 0usize;
    let mut flags: Vec<String> = Vec::new();
    let mut seen_flags: HashSet<String> = HashSet::new();
    let mut seen_hits: HashSet<(String, String)> = HashSet::new();
    let mut processed = 0usize;
    let mut stopped = false;

    'packets: loop {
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
        if processed % 200 == 0 {
            if total_frames > 0 {
                let done = processed as f64 / total_frames as f64 * 90.0;
                ctx.set_progress(done.min(90.0) as i32);
            }
            if ctx.check_cancel().is_err() {
                return;
            }
        }
        let decoded = decode_packet(&packet);
        let proto = decoded.protocol.clone();
        let frame = packet.frame.to_string();
        if post_only {
            let is_post = decoded
                .http
                .as_ref()
                .map(|http| http.is_request && http.method.eq_ignore_ascii_case("POST"))
                .unwrap_or(false);
            if !is_post {
                processed += 1;
                continue;
            }
        }
        let mut haystacks: Vec<(String, String)> = Vec::new();
        if let Some(http) = &decoded.http {
            if http.is_request {
                let meta = [
                    http.uri.clone(),
                    http.full_uri(),
                    http.cookie(),
                    http.authorization(),
                    http.user_agent(),
                ]
                .join("\n");
                if !meta.is_empty() {
                    haystacks.push(("redis".to_string(), meta));
                }
            }
        }
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        if !decoded.tcp_payload.is_empty() {
            payloads.push(decoded.tcp_payload.clone());
        }
        if !decoded.udp_payload.is_empty() {
            payloads.push(decoded.udp_payload.clone());
        }
        if !decoded.data_payload.is_empty() {
            payloads.push(decoded.data_payload.clone());
        }
        if let Some(http) = &decoded.http {
            if !http.is_request && !http.body.is_empty() {
                payloads.push(http.body.clone());
            }
        }
        for raw in &payloads {
            if raw.is_empty() {
                continue;
            }
            for (label, view) in decoded_views(raw) {
                haystacks.push((label, view));
            }
        }
        for (label, haystack) in &haystacks {
            if haystack.is_empty() {
                continue;
            }
            for compiled_pattern in &compiled {
                let pattern = &compiled_pattern.source;
                for (start, end) in compiled_pattern.find_matches(haystack) {
                    hits += 1;
                    let snip = snippet(haystack, start, end);
                    ctx.report(
                        &format!(
                            "[{proto}] 帧 {frame} ({label}) 命中 {}: …{snip}…",
                            python_repr(pattern)
                        ),
                        "good",
                    );
                    if seen_hits.insert((frame.clone(), pattern.clone())) {
                        ctx.add_finding(
                            "other",
                            &format!("命中 {pattern}"),
                            &frame,
                            &format!("[{proto}] ({label}) …{snip}…"),
                            "good",
                            None,
                        );
                    }
                    if hits >= max_hits {
                        ctx.report("命中数量达到上限，停止扫描", "warn");
                        stopped = true;
                        break 'packets;
                    }
                }
            }
            for flag in find_flags(haystack) {
                if seen_flags.insert(flag.clone()) {
                    flags.push(flag.clone());
                    ctx.report(
                        &format!("[{proto}] 帧 {frame} 发现 flag: {flag}"),
                        "good",
                    );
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
        processed += 1;
    }
    let _ = stopped;
    if processed == 0 && hits == 0 && flags.is_empty() {
        ctx.report("没有可分析的报文", "warn");
        return;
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
    compiled: &[CompiledPattern],
    max_hits: usize,
    display_filter: &str,
) {
    let fields: Vec<String> = TSHARK_SCAN_FIELDS.iter().map(|s| s.to_string()).collect();
    let tshark_path = ctx
        .tshark
        .as_ref()
        .map(|tshark| tshark.path.clone())
        .unwrap_or_default();
    let total_frames = fnet_core::tshark::count_frames(&ctx.pcap, &tshark_path, 600);
    let chunk_param = ctx.param_i64("chunk_frames", 0);
    let chunk = if chunk_param == 0 {
        20_000
    } else {
        chunk_param.clamp(2_000, 100_000) as u64
    };
    let mut ranges: Vec<Option<(u64, u64)>> = Vec::new();
    if total_frames > chunk {
        let mut start = 1u64;
        while start <= total_frames {
            ranges.push(Some((start, (start + chunk - 1).min(total_frames))));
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
                let bound = format!("frame >= {start} && frame <= {end}");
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
        if !scan_tshark_rows(ctx, &rows, compiled, max_hits, total_frames, &mut state) {
            break;
        }
    }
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
    compiled: &[CompiledPattern],
    max_hits: usize,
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
            for compiled_pattern in compiled {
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
                        ctx.add_finding(
                            "other",
                            &format!("命中 {pattern}"),
                            &frame,
                            &format!("[{proto}] ({label}) …{snip}…"),
                            "good",
                            None,
                        );
                    }
                    if state.hits >= max_hits {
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

fn log_keyword_scan(ctx: &mut FeatureContext, compiled: &[CompiledPattern], max_hits: usize) {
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
    let decode = ctx.param_bool("decode", true);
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
            for compiled_pattern in compiled {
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
                if hits >= max_hits {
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
            if hits >= max_hits {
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
        assert!(views.iter().any(|(label, value)| label == "base64" && value.contains("flag{test}")));
        let url = decoded_views(b"x%66lag%7Burl%7D");
        assert!(url.iter().any(|(label, value)| label == "url" && value == "xflag{url}"));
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
        // Non-alphabet characters are discarded before the padding check.
        assert!(tolerant_base64_decode("\x01ZmxhZ3t4fQ\x07").is_none());
        assert_eq!(
            tolerant_base64_decode("\x01ZmxhZ3t4fQ==\x07").unwrap(),
            b"flag{x}"
        );
        // A stray '=' in the middle is ignored, like Python's non-strict decoder.
        assert_eq!(tolerant_base64_decode("pass=QGluaV9z").unwrap(), b"\xa5\xab,@ini_s");
        assert!(tolerant_base64_decode("Zg").is_none());
        assert!(tolerant_base64_decode("Zg=").is_none());
        assert_eq!(tolerant_base64_decode("Zg==").unwrap(), b"f");
        assert_eq!(tolerant_base64_decode("Zm9v=").unwrap(), b"foo");
    }
}
