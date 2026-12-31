//! Industrial control protocol summaries (Modbus, S7, MQTT, IEC104, ...).
//!
//! Port of ``fnet/features/ics.py`` including the Modbus register covert
//! channel detector (ASCII steganography across register values).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;

use crate::common;
use crate::pyutil_w1g::{format_percent0, parse_py_int10, py_opt_i64, truncate_chars, OrderedCounter};
use crate::query_cache;
use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use fnet_core::pcap::{hex_to_bytes, payload_text_bytes};

pub const MODBUS_CODE_NAMES: &[(i64, &str)] = &[
    (1, "Read Coils"),
    (2, "Read Discrete Inputs"),
    (3, "Read Holding Registers"),
    (4, "Read Input Registers"),
    (5, "Write Single Coil"),
    (6, "Write Single Register"),
    (15, "Write Multiple Coils"),
    (16, "Write Multiple Registers"),
];
pub const MODBUS_NORMAL_CODES: &[i64] = &[1, 2, 3, 4, 5, 6, 15, 16];
pub const MODBUS_WRITE_CODES: &[i64] = &[6, 16];
pub const MODBUS_MAX_WRITE_FINDINGS: usize = 20;
pub const MODBUS_MAX_STEGO_SEGMENTS: usize = 5;

pub const MODBUS_EXT_FIELDS: &[&str] = &[
    "frame.number",
    "mbtcp.unit_id",
    "modbus.func_code",
    "modbus.reference_num",
    "modbus.regval_uint16",
    "modbus.exception_code",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.stream",
];

const MODBUS_STEGO_LABELS: &[(&str, &str)] = &[
    ("big", "大端"),
    ("little", "小端"),
    ("low8", "低字节"),
];

fn modbus_stego_label(encoding: &str) -> &'static str {
    MODBUS_STEGO_LABELS
        .iter()
        .find(|(key, _)| *key == encoding)
        .map(|(_, label)| *label)
        .unwrap_or("寄存器")
}

fn flag_shape_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)[a-z0-9_]{0,8}(?:flag|ctf|key|token)\{").unwrap())
}

pub fn flag_shape(text: &str) -> bool {
    flag_shape_re().is_match(text)
}

fn cell(row: &[String], index: usize) -> &str {
    row.get(index).map(|value| value.as_str()).unwrap_or("")
}

fn string_fields(fields: &[&str]) -> Vec<String> {
    fields.iter().map(|field| field.to_string()).collect()
}

fn summary_rows(
    ctx: &FeatureContext,
    title: &str,
    display_filter: &str,
    fields: &[String],
    limit: usize,
) -> Vec<Vec<String>> {
    let rows = query_cache::rows(ctx, fields, display_filter, 50_000, None);
    common::table(ctx, title, fields, &rows, limit, 160);
    rows
}

fn int_or(value: &str) -> Option<i64> {
    parse_py_int10(value)
}

fn frame_range(first: &str, last: &str) -> String {
    if first == last {
        first.to_string()
    } else {
        format!("{first}-{last}")
    }
}

// --------------------------------------------------------------------------
// Modbus register covert channel detection
// --------------------------------------------------------------------------
pub fn encoding_bytes(values: &[i64], encoding: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 2);
    match encoding {
        "low8" => {
            for &value in values {
                out.push((value & 0xFF) as u8);
            }
        }
        "little" => {
            for &value in values {
                let value = (value & 0xFFFF) as u16;
                out.push(value as u8);
                out.push((value >> 8) as u8);
            }
        }
        _ => {
            for &value in values {
                let value = (value & 0xFFFF) as u16;
                out.push((value >> 8) as u8);
                out.push(value as u8);
            }
        }
    }
    out
}

pub fn decode_registers(values: &[i64], encoding: &str) -> String {
    encoding_bytes(values, encoding)
        .iter()
        .map(|&byte| {
            if (0x20..=0x7E).contains(&byte) {
                byte as char
            } else {
                '·'
            }
        })
        .collect()
}

fn ascii_runs(values: &[i64], encoding: &str, min_len: usize, ratio: f64) -> Vec<(usize, usize)> {
    let bytes_per_value = if encoding == "low8" { 1usize } else { 2usize };
    let printable_of = |value: i64| -> (bool, usize) {
        let bytes = encoding_bytes(&[value], encoding);
        let printable = bytes
            .iter()
            .filter(|&&byte| (0x20..=0x7E).contains(&byte))
            .count();
        (printable > 0, printable)
    };
    let mut runs = Vec::new();
    let mut current_start = 0usize;
    let mut current_len = 0usize;
    let mut current_printable = 0usize;
    for (index, &value) in values.iter().enumerate() {
        let (window_ok, printable) = printable_of(value);
        if !window_ok {
            if current_len >= min_len {
                runs.push((current_start, current_start + current_len - 1));
            }
            current_len = 0;
            current_printable = 0;
            continue;
        }
        if current_len > 0 {
            let new_printable = current_printable + printable;
            let new_len = current_len + 1;
            let printable_ratio = new_printable as f64 / (new_len * bytes_per_value) as f64;
            if printable_ratio < ratio {
                if current_len >= min_len {
                    runs.push((current_start, current_start + current_len - 1));
                }
                current_start = index;
                current_len = 1;
                current_printable = printable;
            } else {
                current_len = new_len;
                current_printable = new_printable;
            }
        } else {
            current_start = index;
            current_len = 1;
            current_printable = printable;
        }
    }
    if current_len >= min_len {
        runs.push((current_start, current_start + current_len - 1));
    }
    runs
}

#[derive(Debug, Clone, PartialEq)]
pub struct ModbusSegment {
    pub start: usize,
    pub end: usize,
    pub encoding: &'static str,
    pub ratio: f64,
    pub text: String,
    pub frame: String,
    pub frame_end: String,
    pub reference: i64,
    pub ref_end: i64,
    pub count: usize,
    pub source: Option<String>,
}

struct Candidate {
    start: usize,
    end: usize,
    encoding: &'static str,
    ratio: f64,
    text: String,
}

fn encoding_priority(encoding: &str) -> i32 {
    match encoding {
        "big" => 2,
        "little" => 1,
        _ => 0,
    }
}

fn candidate_better(new: &Candidate, old: &Candidate) -> bool {
    let new_shape = flag_shape(&new.text);
    let old_shape = flag_shape(&old.text);
    if new_shape != old_shape {
        return new_shape;
    }
    if new.ratio != old.ratio {
        return new.ratio > old.ratio;
    }
    encoding_priority(new.encoding) > encoding_priority(old.encoding)
}

/// Detect ASCII steganography segments in a sequence of Modbus registers.
///
/// ``entries`` is the frame-ordered ``(frame, ref, value)`` sequence.
pub fn modbus_register_stego(entries: &[(String, i64, i64)]) -> Vec<ModbusSegment> {
    modbus_register_stego_with(entries, MODBUS_MAX_STEGO_SEGMENTS, 4, 6)
}

pub fn modbus_register_stego_with(
    entries: &[(String, i64, i64)],
    max_segments: usize,
    min_regs: usize,
    min_low8: usize,
) -> Vec<ModbusSegment> {
    let values: Vec<i64> = entries.iter().map(|(_, _, value)| *value & 0xFFFF).collect();
    if values.is_empty() {
        return Vec::new();
    }
    let frames: Vec<String> = entries.iter().map(|(frame, _, _)| frame.clone()).collect();
    let refs: Vec<i64> = entries.iter().map(|(_, reference, _)| *reference).collect();
    let mut candidates: Vec<Candidate> = Vec::new();
    for (encoding, min_len) in [
        ("big", min_regs),
        ("little", min_regs),
        ("low8", min_low8),
    ] {
        for (start, end) in ascii_runs(&values, encoding, min_len, 0.8) {
            let window = &values[start..=end];
            let data = encoding_bytes(window, encoding);
            let printable = data
                .iter()
                .filter(|&&byte| (0x20..=0x7E).contains(&byte))
                .count();
            let mut text = decode_registers(window, encoding);
            while let Some(last) = text.chars().last() {
                if (0x20..=0x7E).contains(&(last as u32)) {
                    break;
                }
                text.pop();
            }
            let ratio = if data.is_empty() {
                0.0
            } else {
                printable as f64 / data.len() as f64
            };
            candidates.push(Candidate {
                start,
                end,
                encoding,
                ratio,
                text,
            });
        }
    }
    let mut best: Vec<Candidate> = Vec::new();
    let mut positions: HashMap<(usize, usize), usize> = HashMap::new();
    for candidate in candidates {
        let key = (candidate.start, candidate.end);
        if let Some(&position) = positions.get(&key) {
            if candidate_better(&candidate, &best[position]) {
                best[position] = candidate;
            }
        } else {
            positions.insert(key, best.len());
            best.push(candidate);
        }
    }
    let endian_spans: Vec<(usize, usize)> = best
        .iter()
        .filter(|candidate| candidate.encoding != "low8")
        .map(|candidate| (candidate.start, candidate.end))
        .collect();
    let mut segments: Vec<ModbusSegment> = Vec::new();
    for candidate in best {
        if candidate.encoding == "low8"
            && endian_spans
                .iter()
                .any(|&(start, end)| start <= candidate.start && candidate.end <= end)
        {
            continue;
        }
        let span_frames = &frames[candidate.start..=candidate.end];
        let span_refs = &refs[candidate.start..=candidate.end];
        let reference = *span_refs.iter().min().unwrap_or(&0);
        let ref_end = *span_refs.iter().max().unwrap_or(&0);
        segments.push(ModbusSegment {
            start: candidate.start,
            end: candidate.end,
            encoding: candidate.encoding,
            ratio: candidate.ratio,
            text: candidate.text,
            frame: span_frames[0].clone(),
            frame_end: span_frames[span_frames.len() - 1].clone(),
            reference,
            ref_end,
            count: candidate.end - candidate.start + 1,
            source: None,
        });
    }
    segments.sort_by_key(|segment| parse_py_int10(&segment.frame).unwrap_or(0));
    segments.truncate(max_segments);
    segments
}

// --------------------------------------------------------------------------
// Modbus handler
// --------------------------------------------------------------------------
#[derive(Debug, Clone)]
struct ModbusRow {
    frame: String,
    unit: String,
    code: Option<i64>,
    reference: Option<i64>,
    values: Vec<i64>,
    is_request: bool,
}

fn parse_modbus_rows(rows: &[Vec<String>]) -> Vec<ModbusRow> {
    rows.iter()
        .map(|row| {
            let values: Vec<i64> = cell(row, 4)
                .split(',')
                .filter_map(|token| int_or(token.trim()))
                .map(|value| value & 0xFFFF)
                .collect();
            ModbusRow {
                frame: cell(row, 0).to_string(),
                unit: cell(row, 1).to_string(),
                code: int_or(cell(row, 2)),
                reference: int_or(cell(row, 3)),
                values,
                is_request: true,
            }
        })
        .collect()
}

fn assign_directions(parsed: &mut [ModbusRow], rows: &[Vec<String>]) {
    let mut server_ports: HashMap<String, i64> = HashMap::new();
    for (row, _item) in rows.iter().zip(parsed.iter()) {
        let dport = int_or(cell(row, 7)).unwrap_or(0);
        let stream = cell(row, 8).to_string();
        if dport != 0 && !server_ports.contains_key(&stream) {
            server_ports.insert(stream, dport);
        }
    }
    for (row, item) in rows.iter().zip(parsed.iter_mut()) {
        let sport = int_or(cell(row, 6)).unwrap_or(0);
        let dport = int_or(cell(row, 7)).unwrap_or(0);
        let server = *server_ports.get(cell(row, 8)).unwrap_or(&502);
        item.is_request = dport == server && sport != server;
    }
    if !parsed.iter().any(|item| item.is_request) {
        for item in parsed.iter_mut() {
            item.is_request = true;
        }
    }
}

fn modbus_stego_findings(ctx: &mut FeatureContext, segments: &[ModbusSegment]) {
    for seg in segments.iter().take(MODBUS_MAX_STEGO_SEGMENTS) {
        let label = modbus_stego_label(seg.encoding);
        let source = seg.source.as_deref().unwrap_or("寄存器");
        let frame_span = frame_range(&seg.frame, &seg.frame_end);
        let ref_range = frame_range(&seg.reference.to_string(), &seg.ref_end.to_string());
        let flags = find_flags(&seg.text);
        let mark = if flags.is_empty() { "" } else { "（疑似 flag）" };
        let detail = format!(
            "帧 {frame_span} {source} 寄存器 {ref_range} 连续 {} 个值按{label}拼接，可打印率 {}\n解码文本: {}{mark}",
            seg.count,
            format_percent0(seg.ratio),
            seg.text
        );
        ctx.report(
            &format!(
                "疑似 Modbus 寄存器隐写: 帧 {frame_span} {source} 寄存器 {ref_range} ({label}) 解码: {}{mark}",
                seg.text
            ),
            "good",
        );
        ctx.add_finding(
            "protocol",
            "疑似 Modbus 寄存器隐写",
            &seg.frame,
            &detail,
            "good",
            None,
        );
        for flag in flags {
            ctx.add_finding(
                "flag",
                &format!("Modbus 寄存器隐写 flag: {flag}"),
                &seg.frame,
                &format!(
                    "来源: {source} 寄存器 {ref_range}（{label}）\n解码文本: {}",
                    seg.text
                ),
                "good",
                None,
            );
        }
    }
}

fn modbus_findings(ctx: &mut FeatureContext, rows: &[Vec<String>]) {
    let mut parsed = parse_modbus_rows(rows);
    assign_directions(&mut parsed, rows);
    let requests = parsed.iter().filter(|item| item.is_request).count();
    let responses = parsed.len() - requests;

    let units: Vec<String> = parsed
        .iter()
        .filter(|item| !item.unit.is_empty())
        .map(|item| item.unit.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let stream_ids: HashSet<String> = rows
        .iter()
        .map(|row| cell(row, 8).to_string())
        .collect();
    let stream_count = if stream_ids.iter().any(|stream| !stream.is_empty()) {
        stream_ids.iter().filter(|stream| !stream.is_empty()).count()
    } else {
        rows.iter()
            .filter(|row| !cell(row, 6).is_empty() || !cell(row, 7).is_empty())
            .map(|row| (cell(row, 6).to_string(), cell(row, 7).to_string()))
            .collect::<HashSet<_>>()
            .len()
    };
    let mut codes: OrderedCounter<i64> = OrderedCounter::new();
    for item in &parsed {
        if let Some(code) = item.code {
            codes.add(code);
        }
    }
    let distribution = codes
        .most_common(None)
        .iter()
        .map(|(code, count)| {
            let masked = code & 0x7F;
            let label = MODBUS_CODE_NAMES
                .iter()
                .find(|(value, _)| *value == masked)
                .map(|(_, name)| name.to_string())
                .unwrap_or_else(|| format!("功能码 {code}"));
            format!("{count}×{label}({code})")
        })
        .collect::<Vec<_>>()
        .join("、");
    let mut details = vec![format!(
        "功能码分布: {}",
        if distribution.is_empty() {
            "无".to_string()
        } else {
            distribution
        }
    )];
    if !units.is_empty() {
        details.push(format!("Unit ID: {}", units.join(", ")));
    }
    details.push(format!("TCP 流数: {stream_count}"));
    let summary = format!(
        "Modbus 流量概览: {} 帧 (请求 {requests} / 响应 {responses})",
        parsed.len()
    );
    ctx.report(&summary, "good");
    for line in &details {
        ctx.report(&format!("  {line}"), "info");
    }
    ctx.add_finding("protocol", &summary, "", &details.join("\n"), "info", None);

    let writes: Vec<&ModbusRow> = parsed
        .iter()
        .filter(|item| {
            item.is_request
                && item
                    .code
                    .map(|code| MODBUS_WRITE_CODES.contains(&code))
                    .unwrap_or(false)
                && !item.values.is_empty()
        })
        .collect();
    struct RefStat {
        count: usize,
        first: String,
        last: String,
    }
    let mut by_ref: HashMap<i64, RefStat> = HashMap::new();
    for item in &writes {
        for offset in 0..item.values.len() {
            let reference = item.reference.unwrap_or(0) + offset as i64;
            let stat = by_ref.entry(reference).or_insert_with(|| RefStat {
                count: 0,
                first: item.frame.clone(),
                last: item.frame.clone(),
            });
            stat.count += 1;
            stat.last = item.frame.clone();
        }
    }
    if !writes.is_empty() {
        let mut top: Vec<(i64, &RefStat)> = by_ref
            .iter()
            .map(|(&reference, stat)| (reference, stat))
            .collect();
        top.sort_by(|left, right| {
            right
                .1
                .count
                .cmp(&left.1.count)
                .then(left.0.cmp(&right.0))
        });
        let lines: Vec<String> = top
            .iter()
            .take(15)
            .map(|(reference, stat)| {
                format!(
                    "寄存器 {reference}: {} 次 (帧 {})",
                    stat.count,
                    frame_range(&stat.first, &stat.last)
                )
            })
            .collect();
        ctx.report(
            &format!(
                "写操作统计: 共 {} 次写请求，覆盖 {} 个寄存器",
                writes.len(),
                by_ref.len()
            ),
            "info",
        );
        for line in &lines {
            ctx.report(&format!("  {line}"), "info");
        }
        ctx.add_finding(
            "protocol",
            &format!(
                "Modbus 写操作统计: {} 次写 / {} 个寄存器",
                writes.len(),
                by_ref.len()
            ),
            &writes[0].frame,
            &lines.join("\n"),
            "info",
            None,
        );
        for item in writes.iter().take(MODBUS_MAX_WRITE_FINDINGS) {
            let text = if item.code == Some(6) {
                let value = item.values[0];
                format!(
                    "帧 {} 写寄存器 {} = {value} (0x{value:04X})",
                    item.frame,
                    py_opt_i64(item.reference)
                )
            } else {
                format!(
                    "帧 {} 写寄存器 {}-{} 共 {} 个值",
                    item.frame,
                    py_opt_i64(item.reference),
                    item.reference.unwrap_or(0) + item.values.len() as i64 - 1,
                    item.values.len()
                )
            };
            ctx.add_finding(
                "protocol",
                &format!("Modbus 写操作: {text}"),
                &item.frame,
                "",
                "info",
                None,
            );
        }
    }

    let anomalies: Vec<(i64, usize)> = codes
        .most_common(None)
        .into_iter()
        .filter(|(code, _count)| !MODBUS_NORMAL_CODES.contains(&(code & 0x7F)))
        .collect();
    if !anomalies.is_empty() {
        let first = parsed
            .iter()
            .find(|item| {
                item.code
                    .map(|code| anomalies.iter().any(|(anomaly, _)| *anomaly == code))
                    .unwrap_or(false)
            })
            .map(|item| item.frame.clone())
            .unwrap_or_default();
        let mut sorted = anomalies.clone();
        sorted.sort_by_key(|(code, _)| *code);
        let detail = sorted
            .iter()
            .map(|(code, count)| format!("{count}×功能码 {code}"))
            .collect::<Vec<_>>()
            .join("、");
        ctx.report(
            &format!("发现异常功能码（非标准读写码）: {detail}"),
            "warn",
        );
        ctx.add_finding(
            "protocol",
            "Modbus 异常功能码",
            &first,
            &detail,
            "warn",
            None,
        );
    }

    let mut write_entries: Vec<(String, i64, i64)> = Vec::new();
    let mut read_entries: Vec<(String, i64, i64)> = Vec::new();
    for item in &parsed {
        if item.values.is_empty() {
            continue;
        }
        let base = item.reference.unwrap_or(0);
        if item.is_request
            && item
                .code
                .map(|code| MODBUS_WRITE_CODES.contains(&code))
                .unwrap_or(false)
        {
            for (offset, &value) in item.values.iter().enumerate() {
                write_entries.push((item.frame.clone(), base + offset as i64, value));
            }
        } else if !item.is_request && item.code == Some(4) {
            for (offset, &value) in item.values.iter().enumerate() {
                read_entries.push((item.frame.clone(), base + offset as i64, value));
            }
        }
    }
    let mut segments: Vec<ModbusSegment> = Vec::new();
    for (source, entries) in [
        ("写寄存器", &write_entries),
        ("FC4 读寄存器", &read_entries),
    ] {
        if entries.len() < 4 {
            continue;
        }
        for mut segment in modbus_register_stego(entries) {
            segment.source = Some(source.to_string());
            segments.push(segment);
        }
    }
    segments.sort_by_key(|segment| parse_py_int10(&segment.frame).unwrap_or(0));
    modbus_stego_findings(ctx, &segments);
}

pub fn modbus(ctx: &mut FeatureContext) {
    let fields = string_fields(&[
        "frame.number",
        "ip.src",
        "ip.dst",
        "modbus.func_code",
        "modbus.reference_num",
        "modbus.word_cnt",
        "modbus.exception_code",
    ]);
    let rows = summary_rows(ctx, "Modbus", "modbus", &fields, 300);
    let mut codes: OrderedCounter<String> = OrderedCounter::new();
    for row in &rows {
        let value = cell(row, 3);
        if !value.is_empty() {
            codes.add(value.to_string());
        }
    }
    if !codes.is_empty() {
        let text = codes
            .most_common(None)
            .iter()
            .map(|(key, count)| format!("{key}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        ctx.report(&format!("功能码统计: {text}"), "info");
        for (code, label) in [
            ("5", "写单线圈"),
            ("6", "写单寄存器"),
            ("15", "写多线圈"),
            ("16", "写多寄存器"),
        ] {
            let padded = if code.len() < 2 {
                format!("0{code}")
            } else {
                code.to_string()
            };
            if codes.contains_key(&padded) || codes.contains_key(&code.to_string()) {
                ctx.report(&format!("包含写操作: 功能码 {code} ({label})"), "warn");
            }
        }
    }
    let exceptions: Vec<&Vec<String>> = rows
        .iter()
        .filter(|row| !cell(row, 6).is_empty())
        .collect();
    if !exceptions.is_empty() {
        ctx.report(
            &format!("发现 {} 个 Modbus 异常响应", exceptions.len()),
            "warn",
        );
        for row in exceptions.iter().take(20) {
            let joined = row
                .iter()
                .take(7)
                .cloned()
                .collect::<Vec<_>>()
                .join(" | ");
            ctx.report(&format!("  {joined}"), "warn");
        }
    }
    if rows.is_empty() {
        return;
    }
    let ext_fields = string_fields(MODBUS_EXT_FIELDS);
    let ext_rows = query_cache::rows(ctx, &ext_fields, "modbus", 50_000, None);
    let use_rows = if ext_rows.is_empty() { &rows } else { &ext_rows };
    modbus_findings(ctx, use_rows);
}

pub fn s7comm(ctx: &mut FeatureContext) {
    let fields = string_fields(&[
        "frame.number",
        "ip.src",
        "ip.dst",
        "s7comm.header.rosctr",
        "s7comm.param.func",
        "s7comm.resp.data",
        "s7comm.item.db",
        "s7comm.item.addr",
    ]);
    let rows = summary_rows(ctx, "S7comm", "s7comm", &fields, 300);
    let mut funcs: OrderedCounter<String> = OrderedCounter::new();
    for row in &rows {
        let value = cell(row, 4);
        if !value.is_empty() {
            funcs.add(value.to_string());
        }
    }
    if !funcs.is_empty() {
        let text = funcs
            .most_common(None)
            .iter()
            .map(|(key, count)| format!("{key}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        ctx.report(&format!("功能统计: {text}"), "info");
    }
    let writes = rows
        .iter()
        .filter(|row| matches!(cell(row, 4), "5" | "6" | "0x05" | "0x06"))
        .count();
    if writes > 0 {
        ctx.report(
            &format!("发现 {writes} 个写请求（功能码 5/6）"),
            "warn",
        );
    }
    if !rows.is_empty() {
        let funcs_text = funcs
            .most_common(None)
            .iter()
            .map(|(key, count)| format!("{key}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut detail = format!(
            "功能统计: {}",
            if funcs.is_empty() {
                "无".to_string()
            } else {
                funcs_text
            }
        );
        if writes > 0 {
            detail.push_str(&format!("\n写请求: {writes} 条"));
        }
        ctx.add_finding(
            "protocol",
            &format!("S7comm 流量概览: {} 帧", rows.len()),
            "",
            &detail,
            "info",
            None,
        );
    }
}

pub fn mqtt(ctx: &mut FeatureContext) {
    let fields = string_fields(&[
        "frame.number",
        "ip.src",
        "ip.dst",
        "mqtt.msgtype",
        "mqtt.topic",
        "mqtt.msg",
        "mqtt.conack.flags",
    ]);
    let rows = summary_rows(ctx, "MQTT", "mqtt", &fields, 300);
    let mut topics: OrderedCounter<String> = OrderedCounter::new();
    for row in &rows {
        let value = cell(row, 4);
        if !value.is_empty() {
            topics.add(value.to_string());
        }
    }
    if !topics.is_empty() {
        ctx.report("主题统计:", "info");
        for (topic, count) in topics.most_common(Some(50)) {
            ctx.report(&format!("  {topic} ({count})"), "info");
        }
    }
    let messages: Vec<&Vec<String>> = rows
        .iter()
        .filter(|row| row.len() > 5 && !row[5].is_empty())
        .collect();
    if !messages.is_empty() {
        ctx.report("消息内容示例:", "good");
        for row in messages.iter().take(50) {
            ctx.report(&format!("  [{}] {}", row[4], row[5]), "info");
        }
    }
    if rows.is_empty() {
        return;
    }
    let topics_text = topics
        .most_common(Some(10))
        .iter()
        .map(|(topic, count)| format!("{topic} ({count})"))
        .collect::<Vec<_>>()
        .join(", ");
    let detail = format!(
        "主题统计: {}\n含内容消息: {} 条",
        if topics.is_empty() {
            "无".to_string()
        } else {
            topics_text
        },
        messages.len()
    );
    ctx.add_finding(
        "protocol",
        &format!("MQTT 流量概览: {} 帧", rows.len()),
        "",
        &detail,
        "info",
        None,
    );
    let mut emitted = 0usize;
    let mut seen: HashSet<String> = HashSet::new();
    for row in &rows {
        if emitted >= 10 {
            break;
        }
        if row.len() < 6 || row[5].is_empty() {
            continue;
        }
        let mut candidates = vec![row[5].clone()];
        let data = hex_to_bytes(&row[5]);
        if !data.is_empty() {
            candidates.push(payload_text_bytes(&data));
        }
        for candidate in candidates {
            for flag in find_flags(&candidate) {
                if !seen.insert(flag.clone()) {
                    continue;
                }
                ctx.add_finding(
                    "flag",
                    &format!("MQTT 消息 flag: {flag}"),
                    &row[0],
                    &format!(
                        "主题 {} 消息: {}",
                        cell(row, 4),
                        truncate_chars(&candidate, 200)
                    ),
                    "good",
                    None,
                );
                emitted += 1;
            }
        }
    }
}

pub fn iecd(ctx: &mut FeatureContext) {
    let fields = string_fields(&[
        "frame.number",
        "ip.src",
        "ip.dst",
        "iec60870_asdu.typeid",
        "iec60870_asdu.co",
        "iec60870_asdu.addr",
        "iec60870_asdu.pn",
        "iec60870_asdu.ioa",
    ]);
    let rows = summary_rows(ctx, "IEC 60870-5-104", "iec60870_asdu", &fields, 300);
    let mut types: OrderedCounter<String> = OrderedCounter::new();
    for row in &rows {
        let value = cell(row, 3);
        if !value.is_empty() {
            types.add(value.to_string());
        }
    }
    if !types.is_empty() {
        let text = types
            .most_common(None)
            .iter()
            .map(|(key, count)| format!("{key}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        ctx.report(&format!("类型标识统计: {text}"), "info");
    }
    let control = rows
        .iter()
        .filter(|row| {
            matches!(
                cell(row, 3),
                "45" | "46"
                    | "47"
                    | "48"
                    | "49"
                    | "50"
                    | "51"
                    | "58"
                    | "59"
                    | "60"
                    | "61"
                    | "62"
                    | "63"
                    | "64"
            )
        })
        .count();
    if control > 0 {
        ctx.report(
            &format!("发现 {control} 个控制方向报文（C_SC/C_DC 等）"),
            "warn",
        );
    }
    if !rows.is_empty() {
        let text = types
            .most_common(None)
            .iter()
            .map(|(key, count)| format!("{key}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        ctx.add_finding(
            "protocol",
            &format!("IEC 60870-5-104 流量概览: {} 帧", rows.len()),
            "",
            &format!(
                "类型标识统计: {}",
                if types.is_empty() {
                    "无".to_string()
                } else {
                    text
                }
            ),
            "info",
            None,
        );
    }
}

pub fn mms(ctx: &mut FeatureContext) {
    let fields = string_fields(&[
        "frame.number",
        "ip.src",
        "ip.dst",
        "mms.confirmedServiceRequest",
        "mms.service",
        "mms.domainId",
        "mms.itemId",
    ]);
    let rows = summary_rows(ctx, "MMS", "mms", &fields, 300);
    let mut services: OrderedCounter<String> = OrderedCounter::new();
    for row in &rows {
        if row.len() <= 4 {
            continue;
        }
        let first = cell(row, 3);
        let second = cell(row, 4);
        let key = if !first.is_empty() { first } else { second };
        if !key.is_empty() {
            services.add(key.to_string());
        }
    }
    if !services.is_empty() {
        let text = services
            .most_common(None)
            .iter()
            .map(|(key, count)| format!("{key}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        ctx.report(&format!("服务统计: {text}"), "info");
    }
    if !rows.is_empty() {
        let text = services
            .most_common(None)
            .iter()
            .map(|(key, count)| format!("{key}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        ctx.add_finding(
            "protocol",
            &format!("MMS 流量概览: {} 帧", rows.len()),
            "",
            &format!(
                "服务统计: {}",
                if services.is_empty() {
                    "无".to_string()
                } else {
                    text
                }
            ),
            "info",
            None,
        );
    }
}

pub fn omron(ctx: &mut FeatureContext) {
    let fields = string_fields(&[
        "frame.number",
        "ip.src",
        "ip.dst",
        "_ws.col.protocol",
        "_ws.col.info",
    ]);
    let mut rows = query_cache::rows(ctx, &fields, "omron", 50_000, None);
    if rows.is_empty() {
        rows = query_cache::derived_rows(
            ctx,
            "ip",
            "ip.addr && (_ws.col.protocol contains \"FINS\" || _ws.col.protocol contains \"OMRON\")",
            &fields,
            50_000,
            None,
            |row| {
                let protocol = row.get("_ws.col.protocol");
                protocol.contains("FINS") || protocol.contains("OMRON")
            },
        );
    }
    common::table(ctx, "OMRON FINS", &fields, &rows, 300, 160);
    if !rows.is_empty() {
        let mut protos: OrderedCounter<String> = OrderedCounter::new();
        for row in &rows {
            let value = if row.len() > 3 { cell(row, 3) } else { "" };
            let key = if value.is_empty() { "未知" } else { value };
            protos.add(key.to_string());
        }
        let detail = protos
            .most_common(Some(5))
            .iter()
            .map(|(key, count)| format!("{key}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        ctx.add_finding(
            "protocol",
            &format!("OMRON FINS 流量概览: {} 帧", rows.len()),
            "",
            &format!("协议分布: {detail}"),
            "info",
            None,
        );
    }
}

pub fn goose(ctx: &mut FeatureContext) {
    let fields = string_fields(&[
        "frame.number",
        "eth.src",
        "goose.appid",
        "goose.gocbRef",
        "goose.stNum",
        "goose.t",
        "goose.goosePdu",
    ]);
    let rows = summary_rows(ctx, "GOOSE", "goose", &fields, 300);
    let mut appids: OrderedCounter<String> = OrderedCounter::new();
    for row in &rows {
        let value = cell(row, 2);
        if !value.is_empty() {
            appids.add(value.to_string());
        }
    }
    if !appids.is_empty() {
        let text = appids
            .most_common(None)
            .iter()
            .map(|(key, count)| format!("{key}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        ctx.report(&format!("APPID 统计: {text}"), "info");
    }
    let refs: Vec<String> = rows
        .iter()
        .filter_map(|row| {
            let value = cell(row, 3);
            if value.is_empty() {
                None
            } else {
                Some(value.to_string())
            }
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !refs.is_empty() {
        let listed = refs.iter().take(20).cloned().collect::<Vec<_>>().join(", ");
        ctx.report(&format!("gocbRef: {listed}"), "info");
    }
    if !rows.is_empty() {
        let appid_text = appids
            .most_common(None)
            .iter()
            .map(|(key, count)| format!("{key}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut detail = format!(
            "APPID 统计: {}",
            if appids.is_empty() {
                "无".to_string()
            } else {
                appid_text
            }
        );
        if !refs.is_empty() {
            detail.push_str(&format!(
                "\ngocbRef: {}",
                refs.iter().take(20).cloned().collect::<Vec<_>>().join(", ")
            ));
        }
        ctx.add_finding(
            "protocol",
            &format!("GOOSE 报文概览: {} 帧", rows.len()),
            "",
            &detail,
            "info",
            None,
        );
    }
}

pub fn summary(ctx: &mut FeatureContext) {
    mms(ctx);
    iecd(ctx);
    goose(ctx);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regs_big(text: &str) -> Vec<i64> {
        let mut padded = text.to_string();
        if padded.len() % 2 == 1 {
            padded.push('\0');
        }
        let bytes = padded.as_bytes();
        bytes
            .chunks(2)
            .map(|pair| ((pair[0] as i64) << 8) | pair[1] as i64)
            .collect()
    }

    fn regs_little(text: &str) -> Vec<i64> {
        let mut padded = text.to_string();
        if padded.len() % 2 == 1 {
            padded.push('\0');
        }
        let bytes = padded.as_bytes();
        bytes
            .chunks(2)
            .map(|pair| ((pair[1] as i64) << 8) | pair[0] as i64)
            .collect()
    }

    fn entries(regs: &[i64], frame_start: i64, ref_start: i64) -> Vec<(String, i64, i64)> {
        regs.iter()
            .enumerate()
            .map(|(index, &value)| {
                (
                    (frame_start + index as i64).to_string(),
                    ref_start + index as i64,
                    value,
                )
            })
            .collect()
    }

    #[test]
    fn big_endian_flag_segment() {
        let text = "flag{modbus_stego}";
        let regs = regs_big(text);
        let segments = modbus_register_stego(&entries(&regs, 100, 1));
        assert_eq!(segments.len(), 1, "{segments:?}");
        let seg = &segments[0];
        assert_eq!(seg.encoding, "big");
        assert_eq!(seg.text, text);
        assert_eq!(seg.count, 9);
        assert_eq!(seg.frame, "100");
        assert_eq!(seg.frame_end, "108");
        assert_eq!((seg.reference, seg.ref_end), (1, 9));
        assert!(seg.ratio >= 0.8);
    }

    #[test]
    fn little_endian_wins_by_flag_shape_and_dedup() {
        let text = "flag{modbus_stego}";
        let regs = regs_little(text);
        let segments = modbus_register_stego(&entries(&regs, 200, 5));
        assert_eq!(segments.len(), 1, "{segments:?}");
        assert_eq!(segments[0].encoding, "little");
        assert_eq!(segments[0].text, text);
    }

    #[test]
    fn dedup_prefers_big_when_no_flag_shape() {
        let regs = regs_little("abcdefgh");
        let segments = modbus_register_stego(&entries(&regs, 300, 1));
        assert_eq!(segments.len(), 1, "{segments:?}");
        assert_eq!(segments[0].encoding, "big");
    }

    #[test]
    fn low8_ascii_stream() {
        let payload = b"secret1";
        let regs: Vec<i64> = payload.iter().map(|&b| 0x0100 | b as i64).collect();
        let segments = modbus_register_stego(&entries(&regs, 400, 10));
        assert_eq!(segments.len(), 1, "{segments:?}");
        assert_eq!(segments[0].encoding, "low8");
        assert_eq!(segments[0].text, "secret1");
        assert_eq!((segments[0].reference, segments[0].ref_end), (10, 16));
    }

    #[test]
    fn short_segments_do_not_trigger() {
        let noise = (9i64, 99i64, 0x0102i64);
        let big2 = entries(&regs_big("ab"), 1, 1);
        let low5: Vec<(String, i64, i64)> = b"hello"
            .iter()
            .enumerate()
            .map(|(i, &b)| ((2 + i).to_string(), 1 + i as i64, 0x0100 | b as i64))
            .collect();
        assert!(modbus_register_stego(&big2).is_empty());
        assert!(modbus_register_stego(&low5).is_empty());
        let mut combined = big2.clone();
        combined.push((noise.0.to_string(), noise.1, noise.2));
        combined.extend(low5);
        assert!(modbus_register_stego(&combined).is_empty());
    }

    #[test]
    fn noise_registers_do_not_trigger() {
        let entries = vec![
            ("1".to_string(), 1, 0x0102),
            ("2".to_string(), 2, 0x0304),
            ("3".to_string(), 3, 0xFFFF),
            ("4".to_string(), 4, 0x7F7F),
            ("5".to_string(), 5, 0x0001),
        ];
        assert!(modbus_register_stego(&entries).is_empty());
    }

    #[test]
    fn segment_limit() {
        let mut entries: Vec<(String, i64, i64)> = Vec::new();
        let mut frame = 1i64;
        for _ in 0..10 {
            for value in regs_big("secret12") {
                entries.push((frame.to_string(), 1, value));
                frame += 1;
            }
            entries.push((frame.to_string(), 1, 0x0102));
            frame += 1;
        }
        let segments = modbus_register_stego(&entries);
        assert_eq!(segments.len(), MODBUS_MAX_STEGO_SEGMENTS);
    }

    #[test]
    fn modbus_rows_parse_and_direction() {
        let rows = vec![
            vec![
                "10".to_string(),
                "1".to_string(),
                "6".to_string(),
                "1".to_string(),
                "100".to_string(),
                "".to_string(),
                "50000".to_string(),
                "502".to_string(),
                "0".to_string(),
            ],
            vec![
                "11".to_string(),
                "1".to_string(),
                "6".to_string(),
                "1".to_string(),
                "100".to_string(),
                "".to_string(),
                "502".to_string(),
                "50000".to_string(),
                "0".to_string(),
            ],
        ];
        let mut parsed = parse_modbus_rows(&rows);
        assign_directions(&mut parsed, &rows);
        assert!(parsed[0].is_request);
        assert!(!parsed[1].is_request);
        assert_eq!(parsed[0].values, vec![100]);
    }
}
