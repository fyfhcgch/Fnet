//! Deep flag scan across reassembled streams, files and prior findings.
//!
//! Port of ``fnet/features/flag_deep.py`` (handler ``text_scan.deep``).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use fnet_core::codec;
use fnet_core::context::FeatureContext;
use fnet_core::findings::Finding;
use fnet_core::flag::find_flags;
use fnet_core::pcap::{
    file_magic_bytes, hex_to_bytes, payload_text_bytes, printable_ratio,
};
use regex::bytes::Regex as BytesRegex;
use regex::{Regex, RegexBuilder};

use crate::common::{clean_cell, tshark_rows};

const PLACEHOLDERS: &[&str] = &[
    "test",
    "tests",
    "example",
    "sample",
    "demo",
    "placeholder",
    "xxx",
    "flag",
    "ctf",
    "todo",
    "dummy",
    "fake",
    "notreal",
    "not_a_flag",
];
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_STREAM_BYTES: usize = 8 * 1024 * 1024;
const MAX_TOTAL_STREAM_BYTES: usize = 128 * 1024 * 1024;
const SEQ_MOD: i64 = 0x1_0000_0000;
const SEQ_HALF: i64 = 0x8000_0000;

fn confidence_order(value: &str) -> i32 {
    match value {
        "高" => 3,
        "中" => 2,
        "低" => 1,
        _ => 0,
    }
}

fn placeholder_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\{(.*)\}").unwrap())
}

fn whitespace_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+").unwrap())
}

fn b64_chunk_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/]{16,}={0,2}").unwrap())
}

fn hex_chunk_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(r"\b(?:[0-9a-f]{2}){8,}\b")
            .case_insensitive(true)
            .build()
            .unwrap()
    })
}

fn ascii_re() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(r"[\x20-\x7e]{6,}").unwrap())
}

/// True for obvious documentation/test flags that should not be reported.
pub fn is_placeholder(flag: &str) -> bool {
    let Some(caps) = placeholder_re().captures(flag) else {
        return false;
    };
    let value = caps
        .get(1)
        .map(|m| m.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if PLACEHOLDERS.contains(&value.as_str()) {
        return true;
    }
    value.chars().all(|ch| "xX*.-_ ".contains(ch))
}

/// Readable views of a binary blob: raw, strings, Base64, hex, URL.
pub fn decoded_views(data: &[u8]) -> Vec<(String, String)> {
    const LIMIT: usize = 400_000;
    let mut views: Vec<(String, String)> = Vec::new();
    if data.is_empty() {
        return views;
    }
    let raw = payload_text_bytes(&data[..data.len().min(LIMIT)]);
    views.push(("raw".to_string(), raw.clone()));
    if data.len() <= LIMIT {
        let strings = ascii_re()
            .find_iter(data)
            .map(|mat| String::from_utf8_lossy(mat.as_bytes()).to_string())
            .collect::<Vec<_>>()
            .join(" ");
        if !strings.is_empty() && strings != raw {
            views.push(("strings".to_string(), strings));
        }
    }
    let stripped = whitespace_re().replace_all(&raw, "").to_string();
    for mat in b64_chunk_re().find_iter(&stripped) {
        let chunk = mat.as_str();
        let mut candidate = chunk.to_string();
        let padding = (4 - chunk.chars().count() % 4) % 4;
        candidate.push_str(&"=".repeat(padding));
        let Some(blob) = codec::tolerant_base64_decode(&candidate) else {
            continue;
        };
        if !blob.is_empty() && blob != data && printable_ratio(&blob) >= 0.6 {
            views.push(("base64".to_string(), payload_text_bytes(&blob)));
        }
    }
    for mat in hex_chunk_re().find_iter(&raw) {
        let blob = hex_to_bytes(mat.as_str());
        if !blob.is_empty() && printable_ratio(&blob) >= 0.6 {
            views.push(("hex".to_string(), payload_text_bytes(&blob)));
        }
    }
    let unquoted = codec::url_unquote(&raw);
    if unquoted != raw {
        views.push(("url".to_string(), unquoted));
    }
    views
}

#[derive(Debug, Clone)]
pub struct FlagItem {
    pub flag: String,
    pub source: String,
    pub confidence: String,
    pub frame: String,
    pub detail: String,
}

/// De-duplicate flags while keeping the strongest source/confidence.
pub struct FlagCollector {
    allow_placeholders: bool,
    items: Vec<FlagItem>,
    index: HashMap<String, usize>,
}

impl FlagCollector {
    pub fn new(allow_placeholders: bool) -> Self {
        FlagCollector {
            allow_placeholders,
            items: Vec::new(),
            index: HashMap::new(),
        }
    }

    pub fn add(
        &mut self,
        flag: &str,
        source: &str,
        confidence: &str,
        frame: &str,
        detail: &str,
    ) -> bool {
        if flag.is_empty() || (!self.allow_placeholders && is_placeholder(flag)) {
            return false;
        }
        let record = FlagItem {
            flag: flag.to_string(),
            source: source.to_string(),
            confidence: confidence.to_string(),
            frame: frame.to_string(),
            detail: detail.to_string(),
        };
        if let Some(&idx) = self.index.get(flag) {
            let current = &mut self.items[idx];
            if confidence_order(confidence) > confidence_order(&current.confidence) {
                *current = record;
                return true;
            }
            if !frame.is_empty() && !current.frame.contains(frame) {
                let mut parts: Vec<&str> = Vec::new();
                if !current.frame.is_empty() {
                    parts.push(&current.frame);
                }
                if !frame.is_empty() {
                    parts.push(frame);
                }
                current.frame = parts.join(",");
            }
            return false;
        }
        self.index.insert(flag.to_string(), self.items.len());
        self.items.push(record);
        true
    }

    pub fn sorted(&self) -> Vec<FlagItem> {
        let mut items = self.items.clone();
        items.sort_by(|a, b| {
            confidence_order(&b.confidence)
                .cmp(&confidence_order(&a.confidence))
                .then_with(|| a.source.cmp(&b.source))
                .then_with(|| a.flag.cmp(&b.flag))
        });
        items
    }
}

fn scan_text(
    collector: &mut FlagCollector,
    text: &str,
    source: &str,
    frame: &str,
    confidence: &str,
) {
    for flag in find_flags(text) {
        collector.add(&flag, source, confidence, frame, source);
    }
    for candidate in codec::decode_chain(text, 2) {
        if candidate.is_empty() || candidate == text {
            continue;
        }
        let chain_source = format!("{source}/解码链");
        let chain_detail = format!("{source} 解码后");
        for flag in find_flags(&candidate) {
            collector.add(&flag, &chain_source, "中", frame, &chain_detail);
        }
    }
}

// ---------------------------------------------------------------------------
// TCP stream reassembly (port of fnet/utils/stream.py)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Segment {
    frame: String,
    seq: Option<i64>,
    order: usize,
    data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct StreamData {
    pub stream: String,
    pub src: String,
    pub sport: String,
    pub dst: String,
    pub dport: String,
    pub data: Vec<u8>,
    pub segments: Vec<(usize, usize, String)>,
    pub gaps: usize,
    pub retransmits: usize,
    pub truncated: bool,
}

impl StreamData {
    pub fn frame_at(&self, offset: usize) -> String {
        if self.segments.is_empty() {
            return String::new();
        }
        let mut index = 0usize;
        for (position, (start, _end, _frame)) in self.segments.iter().enumerate() {
            if *start <= offset {
                index = position;
            } else {
                break;
            }
        }
        let (start, end, frame) = &self.segments[index];
        let _ = start;
        if offset >= *end && index + 1 < self.segments.len() {
            return self.segments[index + 1].2.clone();
        }
        if frame.is_empty() {
            self.segments[index].2.clone()
        } else {
            frame.clone()
        }
    }
}

fn parse_seq(value: &str) -> Option<i64> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    let parsed = text.parse::<i128>().ok()?;
    Some(parsed.rem_euclid(SEQ_MOD as i128) as i64)
}

fn assemble(
    segments: &[Segment],
    limit: usize,
) -> (Vec<u8>, Vec<(usize, usize, String)>, usize, usize, bool) {
    if segments.is_empty() {
        return (Vec::new(), Vec::new(), 0, 0, false);
    }
    if segments.iter().any(|segment| segment.seq.is_none()) {
        let mut ordered: Vec<&Segment> = segments.iter().collect();
        ordered.sort_by_key(|segment| segment.order);
        let mut buffer: Vec<u8> = Vec::new();
        let mut spans: Vec<(usize, usize, String)> = Vec::new();
        let mut truncated = false;
        for segment in ordered {
            if buffer.len() >= limit {
                truncated = true;
                break;
            }
            let take = (limit - buffer.len()).min(segment.data.len());
            let start = buffer.len();
            buffer.extend_from_slice(&segment.data[..take]);
            spans.push((start, buffer.len(), segment.frame.clone()));
        }
        return (buffer, spans, 0, 0, truncated);
    }
    let base = segments[0].seq.unwrap_or(0);
    let mut rel: Vec<(i64, &Segment)> = Vec::with_capacity(segments.len());
    for segment in segments {
        let mut delta = (segment.seq.unwrap_or(0) - base).rem_euclid(SEQ_MOD);
        if delta >= SEQ_HALF {
            delta -= SEQ_MOD;
        }
        rel.push((delta, segment));
    }
    rel.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.order.cmp(&b.1.order)));
    let origin = rel[0].0;
    let mut buffer: Vec<u8> = Vec::new();
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    let mut gaps = 0usize;
    let mut retransmits = 0usize;
    let mut truncated = false;
    let mut expected = origin;
    for (offset, segment) in rel {
        let seg_len = segment.data.len() as i64;
        if offset + seg_len <= expected {
            retransmits += 1;
            continue;
        }
        if offset > expected {
            gaps += 1;
        }
        let skip = (expected - offset).max(0) as usize;
        let mut payload: &[u8] = if skip >= segment.data.len() {
            &[]
        } else {
            &segment.data[skip..]
        };
        if buffer.len() + payload.len() > limit {
            let room = limit.saturating_sub(buffer.len());
            payload = &payload[..payload.len().min(room)];
            truncated = true;
        }
        if payload.is_empty() {
            expected = expected.max(offset + seg_len);
            continue;
        }
        let start = buffer.len();
        buffer.extend_from_slice(payload);
        spans.push((start, buffer.len(), segment.frame.clone()));
        expected = offset + seg_len;
        if truncated {
            break;
        }
    }
    (buffer, spans, gaps, retransmits, truncated)
}

type StreamKey = (String, String, String, String, String);

fn stream_sort_num(value: &str) -> i128 {
    if !value.is_empty() && value.chars().all(|ch| ch.is_ascii_digit()) {
        value.parse::<i128>().unwrap_or(1_000_000_000)
    } else {
        1_000_000_000
    }
}

pub fn reassemble_rows(
    rows: &[Vec<String>],
    max_stream_bytes: usize,
    max_total_bytes: usize,
) -> Vec<StreamData> {
    let mut groups: Vec<(StreamKey, Vec<Segment>)> = Vec::new();
    let mut group_index: HashMap<StreamKey, usize> = HashMap::new();
    let mut order = 0usize;
    for row in rows {
        let mut values = row.clone();
        if values.len() < 8 {
            values.resize(8, String::new());
        }
        let frame = values[0].clone();
        let stream = values[1].clone();
        let src = values[2].clone();
        let sport = values[3].clone();
        let dst = values[4].clone();
        let dport = values[5].clone();
        let seq_raw = values[6].clone();
        let raw = values[7].clone();
        let data = hex_to_bytes(&raw);
        if stream.is_empty() || data.is_empty() {
            continue;
        }
        let key = (stream, src, sport, dst, dport);
        let segment = Segment {
            frame,
            seq: parse_seq(&seq_raw),
            order,
            data,
        };
        order += 1;
        if let Some(&idx) = group_index.get(&key) {
            groups[idx].1.push(segment);
        } else {
            group_index.insert(key.clone(), groups.len());
            groups.push((key, vec![segment]));
        }
    }
    let mut streams: Vec<StreamData> = Vec::new();
    let mut remaining = max_total_bytes;
    for (key, segments) in groups {
        if remaining == 0 {
            break;
        }
        let (stream, src, sport, dst, dport) = key;
        let limit = max_stream_bytes.min(remaining);
        let (data, spans, gaps, retransmits, truncated) = assemble(&segments, limit);
        remaining = remaining.saturating_sub(data.len());
        streams.push(StreamData {
            stream,
            src,
            sport,
            dst,
            dport,
            data,
            segments: spans,
            gaps,
            retransmits,
            truncated,
        });
    }
    streams.sort_by(|a, b| {
        stream_sort_num(&a.stream)
            .cmp(&stream_sort_num(&b.stream))
            .then_with(|| a.sport.cmp(&b.sport))
    });
    streams
}

fn tcp_streams(ctx: &FeatureContext) -> Vec<StreamData> {
    let fields: Vec<String> = [
        "frame.number",
        "tcp.stream",
        "ip.src",
        "tcp.srcport",
        "ip.dst",
        "tcp.dstport",
        "tcp.seq",
        "tcp.payload",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let rows = tshark_rows(ctx, &fields, "", 200_000, None);
    reassemble_rows(&rows, MAX_STREAM_BYTES, MAX_TOTAL_STREAM_BYTES)
}

fn udp_streams(ctx: &FeatureContext) -> Vec<(String, Vec<u8>, String)> {
    let fields: Vec<String> = [
        "frame.number",
        "udp.stream",
        "ip.src",
        "udp.srcport",
        "ip.dst",
        "udp.dstport",
        "udp.payload",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let rows = tshark_rows(ctx, &fields, "", 200_000, None);
    let mut groups: Vec<(StreamKey, Vec<(i64, Vec<u8>)>)> = Vec::new();
    let mut group_index: HashMap<StreamKey, usize> = HashMap::new();
    for row in rows {
        let mut values = row.clone();
        if values.len() < 7 {
            values.resize(7, String::new());
        }
        let frame = values[0].clone();
        let stream = values[1].clone();
        let src = values[2].clone();
        let sport = values[3].clone();
        let dst = values[4].clone();
        let dport = values[5].clone();
        let raw = values[6].clone();
        let data = hex_to_bytes(&raw);
        if data.is_empty() {
            continue;
        }
        let number = frame.trim().parse::<i64>().unwrap_or(0);
        let key = (stream, src, sport, dst, dport);
        if let Some(&idx) = group_index.get(&key) {
            groups[idx].1.push((number, data));
        } else {
            group_index.insert(key.clone(), groups.len());
            groups.push((key, vec![(number, data)]));
        }
    }
    let mut output: Vec<(String, Vec<u8>, String)> = Vec::new();
    for (key, mut chunks) in groups {
        chunks.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let (stream, src, sport, dst, dport) = key;
        let mut data: Vec<u8> = Vec::new();
        for (_number, chunk) in &chunks {
            let room = MAX_STREAM_BYTES.saturating_sub(data.len());
            if room == 0 {
                break;
            }
            data.extend_from_slice(&chunk[..chunk.len().min(room)]);
        }
        let frame = chunks
            .first()
            .map(|(number, _)| number.to_string())
            .unwrap_or_default();
        output.push((
            format!("udp {stream} {src}:{sport}->{dst}:{dport}"),
            data,
            frame,
        ));
    }
    output
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn scan_files(ctx: &FeatureContext, collector: &mut FlagCollector) -> usize {
    scan_files_in(&ctx.output_dir, collector)
}

fn scan_files_in(base: &Path, collector: &mut FlagCollector) -> usize {
    if !base.is_dir() {
        return 0;
    }
    let mut paths: Vec<PathBuf> = Vec::new();
    collect_files(base, &mut paths);
    paths.sort_by(|a, b| a.to_string_lossy().cmp(&b.to_string_lossy()));
    let mut scanned = 0usize;
    for path in paths {
        let Ok(metadata) = fs::metadata(&path) else {
            continue;
        };
        if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
            continue;
        }
        if let Some(ext) = path.extension().and_then(|value| value.to_str()) {
            if matches!(ext, "html" | "csv" | "json") {
                continue;
            }
        }
        let Ok(data) = fs::read(&path) else {
            continue;
        };
        scanned += 1;
        let magic = file_magic_bytes(&data[..data.len().min(32)]);
        let name = path
            .file_name()
            .map(|value| value.to_string_lossy().to_string())
            .unwrap_or_default();
        let source = format!("文件 {name} ({magic})");
        for (label, text) in decoded_views(&data) {
            let confidence = if label == "raw" { "高" } else { "中" };
            scan_text(collector, &text, &source, "", confidence);
        }
    }
    scanned
}

fn scan_findings(findings: &[Finding], collector: &mut FlagCollector) {
    for item in findings {
        let summary = item.summary.clone();
        let detail = item.detail.clone();
        let frame = item.frame.clone();
        if item.kind == "flag" {
            collector.add(&summary, "已有发现", "高", &frame, &detail);
            continue;
        }
        let source = format!("发现/{}", item.kind);
        for text in [&summary, &detail] {
            scan_text(collector, text, &source, &frame, "中");
        }
    }
}

pub fn deep_scan(ctx: &mut FeatureContext) {
    if ctx.check_cancel().is_err() {
        return;
    }
    let allow = match ctx.param("flag_allow_placeholders") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(flag)) => *flag,
        Some(serde_json::Value::Number(number)) => {
            let text = number.to_string();
            matches!(text.as_str(), "1" | "true" | "yes" | "on")
        }
        Some(serde_json::Value::String(text)) => {
            matches!(
                text.to_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        }
        _ => false,
    };
    let mut collector = FlagCollector::new(allow);

    scan_findings(&ctx.existing_findings, &mut collector);

    let streams = tcp_streams(ctx);
    if ctx.check_cancel().is_err() {
        return;
    }
    ctx.report(
        &format!("深度扫描: 重组 TCP 流 {} 条", streams.len()),
        "info",
    );
    for (index, stream) in streams.iter().enumerate() {
        if index % 20 == 0 && ctx.check_cancel().is_err() {
            return;
        }
        let mut label = format!(
            "TCP 流 {} {}:{}->{}:{}",
            stream.stream, stream.src, stream.sport, stream.dst, stream.dport
        );
        if stream.gaps > 0 {
            label.push_str(&format!(" (丢包 {})", stream.gaps));
        }
        let frame = if stream.segments.is_empty() {
            String::new()
        } else {
            stream.frame_at(0)
        };
        for (kind, text) in decoded_views(&stream.data) {
            let confidence = if kind == "raw" { "高" } else { "中" };
            let source = format!("{label}/{kind}");
            scan_text(&mut collector, &text, &source, &frame, confidence);
        }
    }

    let udp = udp_streams(ctx);
    if ctx.check_cancel().is_err() {
        return;
    }
    ctx.report(&format!("深度扫描: UDP 会话 {} 条", udp.len()), "info");
    for (label, data, frame) in &udp {
        for (kind, text) in decoded_views(data) {
            let source = format!("{label}/{kind}");
            scan_text(&mut collector, &text, &source, frame, "中");
        }
    }

    let files = scan_files(ctx, &mut collector);
    ctx.report(&format!("深度扫描: 已导出文件 {} 个", files), "info");

    let found = collector.sorted();
    if found.is_empty() {
        ctx.report("深度 flag 扫描完成，未发现新的 flag", "warn");
        ctx.set_progress(100);
        return;
    }
    ctx.report(
        &format!("===== 深度 flag 扫描结果（{} 个）=====", found.len()),
        "good",
    );
    let mut lines: Vec<String> = vec!["flag\t置信度\t来源\t帧".to_string()];
    for item in &found {
        ctx.report(
            &format!("[{}] {}  ← {}", item.confidence, item.flag, item.source),
            if item.confidence == "高" { "good" } else { "info" },
        );
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("confidence".to_string(), item.confidence.clone());
        extra.insert("source".to_string(), item.source.clone());
        ctx.add_finding(
            "flag",
            &item.flag,
            &item.frame,
            &format!(
                "来源: {}\n置信度: {}",
                clean_cell(&item.source, 220),
                item.confidence
            ),
            "good",
            Some(extra),
        );
        lines.push(format!(
            "{}\t{}\t{}\t{}",
            item.flag, item.confidence, item.source, item.frame
        ));
    }
    let text = format!("{}\n", lines.join("\n"));
    let _ = ctx.write_output("flags_deep.txt", text.as_bytes());
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_suppression() {
        assert!(is_placeholder("flag{test}"));
        assert!(is_placeholder("flag{example}"));
        assert!(is_placeholder("flag{xxxx}"));
        assert!(!is_placeholder("flag{real_value}"));
        let mut collector = FlagCollector::new(false);
        assert!(!collector.add("flag{test}", "x", "高", "", ""));
        assert!(collector.add("flag{real_value}", "x", "高", "", ""));
    }

    #[test]
    fn collector_prefers_high_confidence() {
        let mut collector = FlagCollector::new(false);
        collector.add("flag{abc}", "strings", "中", "1", "");
        collector.add("flag{abc}", "stream", "高", "2", "");
        collector.add("flag{abc}", "stream", "高", "3", "");
        let items = collector.sorted();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].confidence, "高");
        assert_eq!(items[0].source, "stream");
        assert!(items[0].frame.contains('2'));
    }

    #[test]
    fn decoded_views_base64_and_hex() {
        let flag = b"flag{deep_view}";
        let encoded = base64_encode(flag);
        let views = decoded_views(encoded.as_bytes());
        assert!(views.iter().any(|(label, _)| label == "base64"));
        assert!(views.iter().any(|(_, text)| text.contains("flag{deep_view}")));
        let hex_views = decoded_views(hex::encode(flag).as_bytes());
        assert!(hex_views.iter().any(|(label, _)| label == "hex"));
    }

    #[test]
    fn decoded_views_strings_and_url() {
        let views = decoded_views(b"\x00\x01flag%7Burl_view%7D\x00");
        assert!(views.iter().any(|(label, _)| label == "url"));
        assert!(views.iter().any(|(_, text)| text.contains("flag{url_view}")));
    }

    fn base64_encode(data: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(data)
    }

    #[test]
    fn reassembles_ordered_and_deduplicates_retransmits() {
        let row = |frame: &str, seq: &str, data: &[u8]| {
            vec![
                frame.to_string(),
                "0".to_string(),
                "10.0.0.1".to_string(),
                "1234".to_string(),
                "10.0.0.2".to_string(),
                "80".to_string(),
                seq.to_string(),
                hex::encode(data),
            ]
        };
        let rows = vec![
            row("2", "6", b"world"),
            row("1", "1", b"hello"),
            row("3", "1", b"hello"),
        ];
        let streams = reassemble_rows(&rows, MAX_STREAM_BYTES, MAX_TOTAL_STREAM_BYTES);
        assert_eq!(streams.len(), 1);
        assert_eq!(streams[0].data, b"helloworld");
        assert_eq!(streams[0].segments.len(), 2);
        assert_eq!(streams[0].retransmits, 1);
        assert_eq!(streams[0].frame_at(0), "1");
        assert_eq!(streams[0].frame_at(6), "2");
    }

    #[test]
    fn scan_findings_uses_prior_findings_and_files() {
        let prior_flag = Finding {
            kind: "flag".into(),
            summary: "flag{prior}".into(),
            frame: "3".into(),
            detail: "src".into(),
            ..Finding::default()
        };
        let prior_other = Finding {
            kind: "other".into(),
            summary: "hit".into(),
            frame: "4".into(),
            detail: "contains flag{detail_flag}".into(),
            ..Finding::default()
        };
        let mut collector = FlagCollector::new(false);
        scan_findings(&[prior_flag, prior_other], &mut collector);
        let found = collector.sorted();
        let flags: Vec<(&str, &str, &str)> = found
            .iter()
            .map(|item| (item.flag.as_str(), item.source.as_str(), item.confidence.as_str()))
            .collect();
        assert!(flags.contains(&("flag{prior}", "已有发现", "高")));
        assert!(flags.contains(&("flag{detail_flag}", "发现/other", "中")));

        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("dump.txt"), b"hello flag{file_flag}").unwrap();
        fs::write(dir.path().join("skip.json"), b"flag{json_skipped}").unwrap();
        let mut file_collector = FlagCollector::new(false);
        let scanned = scan_files_in(dir.path(), &mut file_collector);
        assert_eq!(scanned, 1);
        let found = file_collector.sorted();
        assert_eq!(found.len(), 3);
        let primary = found
            .iter()
            .find(|item| item.flag == "flag{file_flag}")
            .expect("raw flag found");
        assert!(primary.source.contains("dump.txt"));
        assert_eq!(primary.confidence, "高");
        assert!(found.iter().all(|item| item.flag != "flag{json_skipped}"));
        assert!(found
            .iter()
            .filter(|item| item.source.contains("/解码链"))
            .all(|item| item.confidence == "中"));
    }

    #[test]
    fn scan_text_follows_decode_chain_and_placeholders() {
        let mut collector = FlagCollector::new(false);
        scan_text(&mut collector, "ZmxhZ3tjaGFpbn0=", "stream/raw", "5", "高");
        let found = collector.sorted();
        assert_eq!(found.len(), 2);
        for item in &found {
            assert_eq!(item.source, "stream/raw/解码链");
            assert_eq!(item.confidence, "中");
            assert_eq!(item.frame, "5");
        }
        let flags: Vec<&str> = found.iter().map(|item| item.flag.as_str()).collect();
        assert!(flags.contains(&"flag{chain}"));
        assert!(flags.contains(&"FLAG{CHAIN}"));

        let mut allowed = FlagCollector::new(true);
        assert!(allowed.add("flag{test}", "x", "高", "", ""));
        assert_eq!(allowed.sorted().len(), 1);
    }

    #[test]
    fn udp_label_format_and_collector_sorted() {
        let mut collector = FlagCollector::new(false);
        collector.add("flag{b}", "z", "中", "", "");
        collector.add("flag{a}", "z", "中", "", "");
        collector.add("flag{high}", "a", "高", "", "");
        let sorted = collector.sorted();
        let flags: Vec<&str> = sorted.iter().map(|item| item.flag.as_str()).collect();
        assert_eq!(flags, vec!["flag{high}", "flag{a}", "flag{b}"]);
        assert_eq!(is_placeholder("flag{xxxx}"), true);
    }
}
