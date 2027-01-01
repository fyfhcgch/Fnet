//! Log-file analysis features (``checkBox_61`` … ``checkBox_64``).
//!
//! Port of ``fnet/features/logs.py``: overview/timeline, entity profiles,
//! failure/anomaly detection and IOC extraction.  Everything runs on the
//! shared parsed-log cache in [`fnet_core::logfile`] and never calls tshark.


use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};

use fnet_core::context::FeatureContext;
use fnet_core::logfile::{self, FxHashMap, FxHashSet, LogFile, LogRecord};
use regex::{Regex, RegexBuilder, RegexSet};
use serde_json::Value;

use crate::common::clean_cell;

pub const MAX_FINDINGS_TOTAL: usize = 80;
const MAX_IOC_VALUES: usize = 5_000;
const MAX_FINDINGS_PER_IOC: usize = 30;
const PROFILE_DIMENSIONS: usize = 4;
const PROFILE_TOP_ENTITIES: usize = 3;
const MAX_FAIL_SAMPLES: usize = 10;
const MAX_FAIL_FALLBACK_SAMPLES: usize = 3;
const MAX_DIST_ITEMS: usize = 8;
const SUBNET_TOP_ITEMS: usize = 8;
const DEFAULT_SUBNET_PREFIX: u8 = 24;

const PREFERRED_ENTITIES: &[&str] = &[
    "client_id", "user", "username", "account", "client_ip", "src_ip", "remote_ip", "ip", "网段",
    "host", "program", "source", "service", "operation", "action", "status", "auth_result", "key",
];

const SOURCE_KEYS: &[&str] = &[
    "logger", "service", "component", "program", "facility", "module", "source", "app",
    "application", "process",
];

// ---------------------------------------------------------------------------
// Python-compatible value helpers
// ---------------------------------------------------------------------------

pub fn py_str_repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(text.len() + 2);
    out.push(quote);
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

pub fn py_float_repr(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value.is_sign_negative() {
            "-inf".to_string()
        } else {
            "inf".to_string()
        };
    }
    if value.fract() == 0.0 && value.abs() < 1e16 {
        return format!("{:.1}", value);
    }
    format!("{}", value)
}

pub fn py_value_str(value: &Value) -> String {
    match value {
        Value::Null => "None".to_string(),
        Value::Bool(flag) => {
            if *flag {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Value::Number(number) => {
            if let Some(int) = number.as_i64() {
                int.to_string()
            } else if let Some(float) = number.as_f64() {
                py_float_repr(float)
            } else {
                number.to_string()
            }
        }
        Value::String(text) => text.clone(),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(py_repr_value).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Object(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(key, item)| format!("{}: {}", py_str_repr(key), py_repr_value(item)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

pub fn py_repr_value(value: &Value) -> String {
    match value {
        Value::String(text) => py_str_repr(text),
        other => py_value_str(other),
    }
}

/// Python ``str(value or "")`` for parameter values.
pub fn py_truthy_str(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    let truthy = match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().map(|f| f != 0.0).unwrap_or(true),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    };
    if truthy {
        py_value_str(value)
    } else {
        String::new()
    }
}

fn repr_int_map(entries: &[(String, i64)]) -> String {
    let parts: Vec<String> = entries
        .iter()
        .map(|(key, value)| format!("{}: {}", py_str_repr(key), value))
        .collect();
    format!("{{{}}}", parts.join(", "))
}

fn repr_str_map(entries: &[(String, String)]) -> String {
    let parts: Vec<String> = entries
        .iter()
        .map(|(key, value)| format!("{}: {}", py_str_repr(key), py_str_repr(value)))
        .collect();
    format!("{{{}}}", parts.join(", "))
}

fn py_round_str(value: f64, digits: usize) -> String {
    if !value.is_finite() {
        return py_float_repr(value);
    }
    let mut text = format!("{:.*}", digits, value);
    if text.contains('.') {
        while text.ends_with('0') && !text.ends_with(".0") {
            text.pop();
        }
    }
    text
}

fn py_round_int(value: f64) -> i64 {
    let floor = value.floor();
    let diff = value - floor;
    if (diff - 0.5).abs() < 1e-12 {
        let base = floor as i64;
        if base % 2 == 0 {
            base
        } else {
            base + 1
        }
    } else {
        value.round() as i64
    }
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
        Some(value) => value.max(1),
        None => default,
    }
}

fn float_param(value: Option<&Value>, default: f64) -> f64 {
    let parsed = match value {
        None | Some(Value::Null) => None,
        Some(Value::Bool(flag)) => Some(if *flag { 1.0 } else { 0.0 }),
        Some(Value::Number(number)) => number.as_f64(),
        Some(Value::String(text)) => text.trim().parse::<f64>().ok(),
        _ => None,
    };
    let Some(value) = parsed else {
        return default;
    };
    if value.is_nan() {
        return 0.0;
    }
    value.clamp(0.0, 1.0)
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn default_fail_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(
            r"invalid key|invalid|failed|failure|denied|unauthori[sz]ed|forbidden|error|exception|timeout|timed out|refused|rejected|panic|fatal|critical|corrupt|unreachable|out of memory|\boom\b|killed|reset by peer|disconnect(?:ed|ion)",
        )
        .case_insensitive(true)
        .build()
        .unwrap()
    })
}

fn auth_fail_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(
            r"invalid key|failed password|authentication failure|auth(?:entication)? failed|access denied|unauthori[sz]ed|invalid user|permission denied|login failed|bad password",
        )
        .case_insensitive(true)
        .build()
        .unwrap()
    })
}

struct IocPattern {
    name: &'static str,
    regex: Regex,
    group1: bool,
}

fn ioc_patterns() -> &'static Vec<IocPattern> {
    static PATTERNS: OnceLock<Vec<IocPattern>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let defs: [(&'static str, &'static str, bool); 12] = [
            ("URL", r#"https?://[^\s"'<>]+"#, false),
            (
                "邮箱",
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                false,
            ),
            (
                "域名",
                r"(?i)\b(?:[A-Za-z0-9-]+\.)+(?:com|net|org|cn|io|ru|xyz|top|info|biz|site|online|club|pw|cc|me|dev|cloud|local)\b",
                false,
            ),
            ("MD5", r"\b[a-fA-F0-9]{32}\b", false),
            ("SHA1", r"\b[a-fA-F0-9]{40}\b", false),
            ("SHA256", r"\b[a-fA-F0-9]{64}\b", false),
            (
                "JWT",
                r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b",
                false,
            ),
            ("云访问密钥", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", false),
            ("私钥", r"-----BEGIN [A-Z ]*PRIVATE KEY-----", false),
            (
                "Flag",
                r"(?i)\b(?:flag|ctf|ctfshow|hgame|begin)\{[^}\r\n]{1,200}\}",
                false,
            ),
            (
                "凭据",
                r#"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*["']?([^\s"';,]{3,80})"#,
                true,
            ),
            ("Key 标识", r"\bkey_[A-Za-z0-9]{4,}\b", false),
        ];
        defs.iter()
            .map(|(name, pattern, group1)| IocPattern {
                name,
                regex: Regex::new(pattern).unwrap(),
                group1: *group1,
            })
            .collect()
    })
}

fn ioc_set() -> &'static RegexSet {
    static SET: OnceLock<RegexSet> = OnceLock::new();
    SET.get_or_init(|| {
        let patterns: Vec<&str> = ioc_patterns().iter().map(|p| p.regex.as_str()).collect();
        RegexSet::new(patterns).unwrap()
    })
}

fn load(ctx: &FeatureContext) -> Option<Arc<LogFile>> {
    let kind = if ctx.input_kind.is_empty() {
        "pcap"
    } else {
        ctx.input_kind.as_str()
    };
    if kind != "log" && !logfile::is_log_input(&ctx.pcap) {
        ctx.report("当前输入不是日志文件，跳过日志分析功能", "warn");
        return None;
    }
    let log = logfile::parse_path_shared(&ctx.pcap, logfile::MAX_RECORDS);
    if log.records.is_empty() {
        ctx.report(
            &format!("日志中没有可解析的记录: {}", ctx.pcap),
            "warn",
        );
        return None;
    }
    Some(log)
}

fn worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .clamp(1, 8)
}

fn parallel_bool_map<T, F>(items: &[T], threshold: usize, predicate: F) -> Vec<bool>
where
    T: Sync,
    F: Fn(&T) -> bool + Sync,
{
    if items.is_empty() || items.len() < threshold {
        return items.iter().map(predicate).collect();
    }
    let threads = worker_count();
    if threads <= 1 {
        return items.iter().map(predicate).collect();
    }
    let chunk_size = (items.len() + threads - 1) / threads;
    let chunks: Vec<&[T]> = items.chunks(chunk_size).collect();
    let parts: Vec<Vec<bool>> = std::thread::scope(|scope| {
        let handles: Vec<_> = chunks
            .into_iter()
            .map(|chunk| {
                let predicate = &predicate;
                scope.spawn(move || chunk.iter().map(predicate).collect::<Vec<bool>>())
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| match handle.join() {
                Ok(result) => result,
                Err(payload) => std::panic::resume_unwind(payload),
            })
            .collect()
    });
    let mut out = Vec::with_capacity(items.len());
    for part in parts {
        out.extend(part);
    }
    out
}

fn fmt_size(size: u64) -> String {
    let mut value = size as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        if value < 1024.0 || unit == "GB" {
            if unit == "B" {
                return format!("{} B", value as i64);
            }
            return format!("{:.1} {}", value, unit);
        }
        value /= 1024.0;
    }
    format!("{:.1} GB", value)
}

fn fmt_duration(seconds: f64) -> String {
    let seconds = if seconds > 0.0 { seconds as i64 } else { 0 };
    if seconds < 60 {
        format!("{seconds} 秒")
    } else if seconds < 3600 {
        format!("{} 分 {} 秒", seconds / 60, seconds % 60)
    } else if seconds < 86400 {
        format!("{} 小时 {} 分", seconds / 3600, (seconds % 3600) / 60)
    } else {
        format!("{} 天 {} 小时", seconds / 86400, (seconds % 86400) / 3600)
    }
}

fn log_table(
    ctx: &FeatureContext,
    title: &str,
    headers: &[&str],
    rows: &[Vec<String>],
    limit: usize,
) {
    if rows.is_empty() {
        ctx.report(&format!("{title}: 没有匹配的日志记录"), "warn");
        return;
    }
    ctx.report(&format!("===== {title} ({} 条) =====", rows.len()), "good");
    ctx.report(&headers.join(" | "), "debug");
    for row in rows.iter().take(limit) {
        let cells: Vec<String> = row.iter().map(|cell| clean_cell(cell, 160)).collect();
        ctx.report(&cells.join(" | "), "info");
    }
    if rows.len() > limit {
        ctx.report(
            &format!("仅显示前 {limit} 条（共 {} 条）", rows.len()),
            "warn",
        );
    }
}

pub fn csv_line(cells: &[String]) -> String {
    let mut out = String::new();
    for (index, cell) in cells.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let needs_quote = cell.contains(',')
            || cell.contains('"')
            || cell.contains('\r')
            || cell.contains('\n');
        if needs_quote {
            out.push('"');
            for ch in cell.chars() {
                if ch == '"' {
                    out.push('"');
                }
                out.push(ch);
            }
            out.push('"');
        } else {
            out.push_str(cell);
        }
    }
    out.push_str("\r\n");
    out
}

fn write_csv_text(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    let header_cells: Vec<String> = headers.iter().map(|item| item.to_string()).collect();
    out.push_str(&csv_line(&header_cells));
    for row in rows {
        let cells: Vec<String> = row.iter().map(|cell| clean_cell(cell, 500)).collect();
        out.push_str(&csv_line(&cells));
    }
    out
}

fn subnet_label(ip_text: &str, prefix: u8) -> String {
    let text = ip_text.trim();
    if text.is_empty() {
        return String::new();
    }
    match text.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => {
            let p = prefix.min(32);
            let mask = if p == 0 {
                0u32
            } else {
                u32::MAX << (32 - p as u32)
            };
            let network = Ipv4Addr::from(u32::from(address) & mask);
            format!("{network}/{p}")
        }
        Ok(IpAddr::V6(address)) => {
            let mask = u128::MAX << (128 - 64u32);
            let network = Ipv6Addr::from(u128::from(address) & mask);
            format!("{network}/64")
        }
        Err(_) => String::new(),
    }
}


const RECORD_SOURCE_KEYS: &[&str] = &[
    "source", "logger", "service", "component", "program", "facility", "module", "source",
    "app", "application", "process",
];

fn compute_entity_dimensions(log: &LogFile) -> Vec<String> {
    let fields = log.fields_ref();
    let available: FxHashSet<&str> = fields.iter().map(|item| item.as_str()).collect();
    let has_ips = log.records.iter().any(|record| !record.ips.is_empty());
    let mut dimensions: Vec<String> = Vec::new();
    for name in PREFERRED_ENTITIES {
        if available.contains(name) || ((*name == "ip" || *name == "网段") && has_ips) {
            dimensions.push((*name).to_string());
        }
    }
    if dimensions.len() < 8 {
        let mut distinct: FxHashMap<&str, FxHashSet<&str>> = FxHashMap::default();
        for record in &log.records {
            for (key, value) in record.fields.iter() {
                match distinct.get_mut(key) {
                    Some(values) => {
                        if values.len() <= 30 {
                            let trimmed = value.trim();
                            if !trimmed.is_empty() {
                                values.insert(trimmed);
                            }
                        }
                    }
                    None => {
                        let trimmed = value.trim();
                        if !trimmed.is_empty() {
                            let mut values = FxHashSet::default();
                            values.insert(trimmed);
                            distinct.insert(key, values);
                        }
                    }
                }
            }
        }
        for name in fields {
            if dimensions.iter().any(|item| item == name) {
                continue;
            }
            let key = logfile::norm_key(name);
            if let Some(values) = distinct.get(key.as_str()) {
                if values.len() >= 2 && values.len() <= 30 {
                    dimensions.push(name.clone());
                }
            }
            if dimensions.len() >= 10 {
                break;
            }
        }
    }
    dimensions.truncate(10);
    dimensions
}

fn entity_dimensions(log: &LogFile) -> Vec<String> {
    log.cached_entity_dimensions(compute_entity_dimensions).to_vec()
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub value: String,
    pub count: usize,
    pub fail: usize,
    pub success: usize,
    pub first: String,
    pub last: String,
    pub first_epoch: Option<f64>,
    pub last_epoch: Option<f64>,
    pub raw: String,
    pub raw_line: usize,
    pub fail_raw: String,
    pub fail_line: usize,
}

impl Entry {
    fn representative(&self) -> (&str, usize) {
        if !self.fail_raw.is_empty() {
            (&self.fail_raw, self.fail_line)
        } else {
            (&self.raw, self.raw_line)
        }
    }
}

const IP_DIM_KEYS: &[&str] = &["ip", "client_ip", "src_ip", "remote_ip", "source_ip"];
const SUBNET_DIM_KEYS: &[&str] = &["client_ip", "ip", "src_ip", "remote_ip", "source_ip"];

fn can_match_normalized_key(name: &str) -> bool {
    name.bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn first_value_for_keys<'a>(record: &'a LogRecord, keys: &[&str]) -> Option<&'a str> {
    let mut best: Option<(usize, &'a str)> = None;
    for (field_name, raw_value) in record.fields.iter() {
        let Some(position) = keys.iter().position(|key| *key == field_name) else {
            continue;
        };
        if best.map_or(false, |(best_position, _)| best_position <= position) {
            continue;
        }
        let trimmed = raw_value.trim();
        if trimmed.is_empty() {
            continue;
        }
        best = Some((position, trimmed));
        if position == 0 {
            break;
        }
    }
    best.map(|(_, value)| value)
}

fn add_aggregate_value(
    entries: &mut Vec<Entry>,
    index: &mut FxHashMap<String, usize>,
    record: &LogRecord,
    is_failed: bool,
    is_success: bool,
    value: &str,
) {
    let position = match index.get(value) {
        Some(position) => *position,
        None => {
            let position = entries.len();
            index.insert(value.to_string(), position);
            entries.push(Entry {
                value: value.to_string(),
                count: 0,
                fail: 0,
                success: 0,
                first: record.time.clone(),
                last: record.time.clone(),
                first_epoch: record.epoch,
                last_epoch: record.epoch,
                raw: record.raw.clone(),
                raw_line: record.line,
                fail_raw: String::new(),
                fail_line: 0,
            });
            position
        }
    };
    let entry = &mut entries[position];
    entry.count += 1;
    if is_failed {
        entry.fail += 1;
        if entry.fail_raw.is_empty() {
            entry.fail_raw = record.raw.clone();
            entry.fail_line = record.line;
        }
    }
    if is_success {
        entry.success += 1;
    }
    if !record.time.is_empty() {
        let before_first = entry.first_epoch.is_none()
            || (record.epoch.is_some() && record.epoch.unwrap() < entry.first_epoch.unwrap());
        if before_first {
            entry.first = record.time.clone();
            entry.first_epoch = record.epoch;
        }
        let after_last = entry.last_epoch.is_none()
            || (record.epoch.is_some() && record.epoch.unwrap() > entry.last_epoch.unwrap());
        if after_last {
            entry.last = record.time.clone();
            entry.last_epoch = record.epoch;
        }
    }
}

fn aggregate_with_flags(
    log: &LogFile,
    dimension: &str,
    failed: &[bool],
    succeeded: &[bool],
    subnet_prefix: u8,
) -> Vec<Entry> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut index: FxHashMap<String, usize> = FxHashMap::default();
    let mut subnet_cache: FxHashMap<String, String> = FxHashMap::default();
    let normalized_dimension = logfile::norm_key(dimension);
    for (record_index, record) in log.records.iter().enumerate() {
        let is_failed = failed.get(record_index).copied().unwrap_or(false);
        let is_success = succeeded.get(record_index).copied().unwrap_or(false);
        match dimension {
            "ip" => {
                if let Some(value) = first_value_for_keys(record, IP_DIM_KEYS) {
                    add_aggregate_value(
                        &mut entries,
                        &mut index,
                        record,
                        is_failed,
                        is_success,
                        value,
                    );
                } else {
                    for value in &record.ips {
                        add_aggregate_value(
                            &mut entries,
                            &mut index,
                            record,
                            is_failed,
                            is_success,
                            value.as_str(),
                        );
                    }
                }
            }
            "网段" => {
                let ip_text = first_value_for_keys(record, SUBNET_DIM_KEYS)
                    .or_else(|| record.ips.first().map(|item| item.as_str()));
                if let Some(ip_text) = ip_text {
                    if !ip_text.is_empty() {
                        let ip = ip_text.trim();
                        if !ip.is_empty() {
                            if let Some(label) = subnet_cache.get(ip) {
                                if !label.is_empty() {
                                    add_aggregate_value(
                                        &mut entries,
                                        &mut index,
                                        record,
                                        is_failed,
                                        is_success,
                                        label.as_str(),
                                    );
                                }
                            } else {
                                let label = subnet_label(ip, subnet_prefix);
                                if !label.is_empty() {
                                    add_aggregate_value(
                                        &mut entries,
                                        &mut index,
                                        record,
                                        is_failed,
                                        is_success,
                                        label.as_str(),
                                    );
                                }
                                subnet_cache.insert(ip.to_string(), label);
                            }
                        }
                    }
                }
            }
            "source" => {
                if let Some(value) = first_value_for_keys(record, RECORD_SOURCE_KEYS) {
                    add_aggregate_value(
                        &mut entries,
                        &mut index,
                        record,
                        is_failed,
                        is_success,
                        value,
                    );
                } else if !record.source.is_empty() {
                    add_aggregate_value(
                        &mut entries,
                        &mut index,
                        record,
                        is_failed,
                        is_success,
                        record.source.as_str(),
                    );
                }
            }
            _ => {
                if let Some(value) = record.value_for_key(&normalized_dimension) {
                    add_aggregate_value(
                        &mut entries,
                        &mut index,
                        record,
                        is_failed,
                        is_success,
                        value,
                    );
                }
            }
        }
    }
    entries.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.value.cmp(&b.value))
    });
    entries
}

fn default_failed_flags(log: &LogFile) -> Vec<bool> {
    let pattern = default_fail_re();
    parallel_bool_map(&log.records, 4_000, |record| {
        pattern.is_match(&record.raw)
    })
}

fn aggregate(
    log: &LogFile,
    dimension: &str,
    fail_re: &Regex,
    success_re: Option<&Regex>,
    subnet_prefix: u8,
) -> Vec<Entry> {
    let failed: Vec<bool> = log
        .records
        .iter()
        .map(|record| fail_re.is_match(&record.raw))
        .collect();
    let succeeded: Vec<bool> = log
        .records
        .iter()
        .enumerate()
        .map(|(index, record)| match success_re {
            Some(regex) => regex.is_match(&record.raw),
            None => !failed[index],
        })
        .collect();
    aggregate_with_flags(log, dimension, &failed, &succeeded, subnet_prefix)
}

#[derive(Debug, Clone)]
pub struct ShapedEntry {
    pub value: String,
    pub count: usize,
    pub share: f64,
    pub fail: usize,
    pub fail_rate: f64,
    pub success: usize,
    pub success_rate: f64,
    pub first: String,
    pub last: String,
    pub line: usize,
    pub sample: String,
}

fn round_digits(value: f64, digits: usize) -> f64 {
    format!("{:.*}", digits, value).parse::<f64>().unwrap_or(value)
}

fn shape_entries(entries: Vec<Entry>, total: f64, limit: Option<usize>) -> Vec<ShapedEntry> {
    let mut shaped: Vec<ShapedEntry> = Vec::with_capacity(entries.len());
    for entry in entries {
        let (raw, line) = entry.representative();
        let sample = raw.to_string();
        let count = entry.count.max(1);
        shaped.push(ShapedEntry {
            value: entry.value,
            count: entry.count,
            share: round_digits(entry.count as f64 / total, 4),
            fail: entry.fail,
            fail_rate: round_digits(entry.fail as f64 / count as f64, 4),
            success: entry.success,
            success_rate: round_digits(entry.success as f64 / count as f64, 4),
            first: entry.first,
            last: entry.last,
            line,
            sample,
        });
    }
    if let Some(limit) = limit {
        shaped.truncate(limit);
    }
    shaped
}

fn entity_stats_with_flags(
    log: &LogFile,
    dimension: &str,
    failed: &[bool],
    succeeded: &[bool],
    subnet_prefix: u8,
    limit: Option<usize>,
) -> Vec<ShapedEntry> {
    let total = log.records.len().max(1) as f64;
    let entries = aggregate_with_flags(log, dimension, failed, succeeded, subnet_prefix);
    shape_entries(entries, total, limit)
}

pub fn entity_stats(
    log: &LogFile,
    dimension: &str,
    fail_re: Option<&Regex>,
    success_re: Option<&Regex>,
    subnet_prefix: u8,
    limit: Option<usize>,
) -> Vec<ShapedEntry> {
    let total = log.records.len().max(1) as f64;
    let entries = match fail_re {
        None => {
            let failed = log.cached_failed_flags(default_failed_flags);
            let succeeded: Vec<bool> = match success_re {
                Some(regex) => log
                    .records
                    .iter()
                    .map(|record| regex.is_match(&record.raw))
                    .collect(),
                None => failed.iter().map(|value| !*value).collect(),
            };
            aggregate_with_flags(log, dimension, failed, &succeeded, subnet_prefix)
        }
        Some(pattern) => aggregate(log, dimension, pattern, success_re, subnet_prefix),
    };
    shape_entries(entries, total, limit)
}

fn buckets(log: &LogFile, max_buckets: usize) -> Vec<(f64, usize)> {
    if let Some(cached) = log.cached_buckets(max_buckets) {
        return cached.to_vec();
    }
    let computed = compute_buckets(log, max_buckets);
    log.cache_buckets(max_buckets, computed.clone());
    computed
}

fn compute_buckets(log: &LogFile, max_buckets: usize) -> Vec<(f64, usize)> {
    let mut stamped = 0usize;
    let mut start = f64::INFINITY;
    let mut end = f64::NEG_INFINITY;
    for record in &log.records {
        let Some(epoch) = record.epoch else { continue };
        stamped += 1;
        if epoch < start {
            start = epoch;
        }
        if epoch > end {
            end = epoch;
        }
    }
    if stamped < 2 {
        return Vec::new();
    }
    let span = (end - start).max(0.0);
    let widths = [
        1.0, 5.0, 10.0, 30.0, 60.0, 300.0, 600.0, 900.0, 1800.0, 3600.0, 10800.0, 21600.0,
        43200.0, 86400.0, 604800.0,
    ];
    let width = widths
        .iter()
        .copied()
        .find(|width| span / width <= max_buckets as f64)
        .unwrap_or(widths[widths.len() - 1]);
    if start.is_finite() && end.is_finite() && span / width <= max_buckets as f64 {
        let mut counts = vec![0usize; max_buckets + 2];
        let mut overflow = false;
        for record in &log.records {
            let Some(epoch) = record.epoch else { continue };
            let index = ((epoch - start) / width).floor() as i64;
            if index < 0 || index as usize >= counts.len() {
                overflow = true;
                break;
            }
            counts[index as usize] += 1;
        }
        if !overflow {
            return counts
                .into_iter()
                .enumerate()
                .filter(|(_, count)| *count > 0)
                .map(|(index, count)| (start + index as f64 * width, count))
                .collect();
        }
    }
    let mut counts: std::collections::BTreeMap<i64, usize> = std::collections::BTreeMap::new();
    for record in &log.records {
        let Some(epoch) = record.epoch else { continue };
        let index = ((epoch - start) / width).floor() as i64;
        *counts.entry(index).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .map(|(index, count)| (start + index as f64 * width, count))
        .collect()
}

fn bucket_label(epoch: f64) -> String {
    if epoch.is_finite() {
        let seconds = epoch.floor() as i64;
        if let Some(stamp) = chrono::DateTime::from_timestamp(seconds, 0) {
            return stamp.format("%Y-%m-%d %H:%M:%S").to_string();
        }
    }
    format!("{}", epoch.trunc() as i64)
}

fn dist_lines(counts: &[(String, usize)], total: usize, limit: usize) -> String {
    let mut sorted: Vec<(String, usize)> = counts.to_vec();
    sorted.sort_by(|a, b| b.1.cmp(&a.1));
    sorted.truncate(limit);
    let total = total.max(1) as f64;
    sorted
        .iter()
        .map(|(name, count)| {
            format!(
                "{name} {count}（{:.1}%）",
                *count as f64 * 100.0 / total
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn success_re(ctx: &FeatureContext) -> Option<Regex> {
    let raw = py_truthy_str(ctx.param("log_success_regex"));
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    match RegexBuilder::new(raw).case_insensitive(true).build() {
        Ok(regex) => Some(regex),
        Err(err) => {
            ctx.report(
                &format!(
                    "log_success_regex 无效（{err}），回退为“未命中失败关键字即成功”口径"
                ),
                "warn",
            );
            None
        }
    }
}

fn subnet_prefix(ctx: &FeatureContext) -> u8 {
    let raw = ctx.param("log_subnet_prefix");
    let text = match raw {
        None => String::new(),
        Some(value) => py_value_str(value).trim().to_string(),
    };
    if text.is_empty() {
        return DEFAULT_SUBNET_PREFIX;
    }
    let parsed = text.parse::<i64>();
    match parsed {
        Ok(value) => {
            if !(8..=32).contains(&value) {
                ctx.report(
                    &format!("log_subnet_prefix 超出范围 8-32（{value}），回退 /24"),
                    "warn",
                );
                return DEFAULT_SUBNET_PREFIX;
            }
            value as u8
        }
        Err(_) => {
            ctx.report(
                &format!(
                    "log_subnet_prefix 无效（{}），回退 /24",
                    py_str_repr(&text)
                ),
                "warn",
            );
            DEFAULT_SUBNET_PREFIX
        }
    }
}

fn budget_left(ctx: &FeatureContext) -> usize {
    MAX_FINDINGS_TOTAL.saturating_sub(ctx.findings.len())
}

fn entity_finding(ctx: &mut FeatureContext, dimension: &str, entry: &ShapedEntry, total: usize) {
    let raw = entry.sample.clone();
    let line = entry.line;
    let count = entry.count.max(1);
    let total = total.max(1);
    let mut extra = std::collections::BTreeMap::new();
    extra.insert("dimension".to_string(), dimension.to_string());
    extra.insert("value".to_string(), entry.value.clone());
    extra.insert("count".to_string(), entry.count.to_string());
    extra.insert("fail".to_string(), entry.fail.to_string());
    extra.insert(
        "fail_rate".to_string(),
        py_round_str(entry.fail as f64 / count as f64, 4),
    );
    extra.insert("first".to_string(), entry.first.clone());
    extra.insert("last".to_string(), entry.last.clone());
    extra.insert("line".to_string(), line.to_string());
    let detail = format!(
        "占比 {:.1}%；记录 {} 条；失败 {} 次（{:.1}%）；{} ~ {}；第 {} 行: {}",
        entry.count as f64 * 100.0 / total as f64,
        entry.count,
        entry.fail,
        entry.fail as f64 * 100.0 / count as f64,
        if entry.first.is_empty() { "-" } else { &entry.first },
        if entry.last.is_empty() { "-" } else { &entry.last },
        line,
        clean_cell(&raw, 160)
    );
    ctx.add_finding(
        "log",
        &format!(
            "实体画像（{dimension}）：{} ×{}",
            clean_cell(&entry.value, 80),
            entry.count
        ),
        "",
        &detail,
        "info",
        Some(extra),
    );
}

fn entity_label(record: &LogRecord) -> String {
    let ident = record.value(&["client_id", "user", "username", "account"]);
    let mut ip = record.value(&["client_ip", "ip", "src_ip", "remote_ip", "source_ip"]);
    if ip.is_empty() {
        if let Some(first) = record.ips.first() {
            ip = first.clone();
        }
    }
    if !ident.is_empty() && !ip.is_empty() && ip != ident {
        return format!("{} @ {ip}", clean_cell(&ident, 60));
    }
    if !ident.is_empty() || !ip.is_empty() {
        let value = if !ident.is_empty() { ident } else { ip };
        return clean_cell(&value, 80);
    }
    if !record.source.is_empty() {
        return clean_cell(&record.source, 60);
    }
    format!("行 {}", record.line)
}

// ---------------------------------------------------------------------------
// checkBox_61 — overview and timeline
// ---------------------------------------------------------------------------

struct SummaryData<'a> {
    first: Option<(&'a str, f64)>,
    last: Option<(&'a str, f64)>,
    levels: Vec<(String, usize)>,
    sources: Vec<(String, usize)>,
    first_source_time: FxHashMap<&'a str, &'a str>,
    fields: Vec<String>,
    field_rows: Vec<Vec<String>>,
}

struct FieldAcc<'a> {
    counts: FxHashMap<&'a str, (u32, u32)>,
    total: usize,
    sequence: u32,
}

fn summarize_acc(acc: FieldAcc<'_>) -> (usize, usize, &str, u32) {
    let mut best_value = "";
    let mut best_count = 0u32;
    let mut best_seq = u32::MAX;
    for (value, (count, seq)) in &acc.counts {
        if *count > best_count || (*count == best_count && *seq < best_seq) {
            best_value = *value;
            best_count = *count;
            best_seq = *seq;
        }
    }
    (acc.total, acc.counts.len(), best_value, best_count)
}

fn collect_summary_data<'a>(log: &'a LogFile) -> SummaryData<'a> {
    let mut first: Option<(&'a str, f64)> = None;
    let mut last: Option<(&'a str, f64)> = None;
    let mut levels: Vec<(String, usize)> = Vec::new();
    let mut level_index: FxHashMap<&'a str, usize> = FxHashMap::default();
    let mut sources: Vec<(String, usize)> = Vec::new();
    let mut source_index: FxHashMap<&'a str, usize> = FxHashMap::default();
    let mut source_keys: Vec<&'a str> = Vec::new();
    let mut source_first_times: Vec<&'a str> = Vec::new();
    let mut fields: Vec<String> = Vec::new();
    let mut field_index: FxHashMap<&'a str, usize> = FxHashMap::default();
    let mut field_can_match: Vec<bool> = Vec::new();
    let mut field_accs: Vec<Option<FieldAcc<'a>>> = Vec::new();
    let mut single_pass_fields = true;
    for record in &log.records {
        if let Some(epoch) = record.epoch {
            match first {
                Some((_, current)) if epoch < current => {
                    first = Some((record.time.as_str(), epoch))
                }
                None => first = Some((record.time.as_str(), epoch)),
                _ => {}
            }
            match last {
                Some((_, current)) if epoch >= current => {
                    last = Some((record.time.as_str(), epoch))
                }
                None => last = Some((record.time.as_str(), epoch)),
                _ => {}
            }
        }
        let level_name = if record.level.is_empty() {
            "info"
        } else {
            record.level.as_str()
        };
        if let Some(position) = level_index.get(level_name) {
            levels[*position].1 += 1;
        } else {
            level_index.insert(level_name, levels.len());
            levels.push((level_name.to_string(), 1));
        }
        let source_name = if !record.source.is_empty() {
            record.source.as_str()
        } else {
            record.value_ref(SOURCE_KEYS).unwrap_or("unknown")
        };
        if let Some(position) = source_index.get(source_name) {
            sources[*position].1 += 1;
        } else {
            let position = sources.len();
            source_index.insert(source_name, position);
            sources.push((source_name.to_string(), 1));
            source_keys.push(source_name);
            source_first_times.push(record.time.as_str());
        }
        for (field_name, raw_value) in record.fields.iter() {
            let position = match field_index.get(field_name) {
                Some(&position) => position,
                None => {
                    let position = fields.len();
                    if position >= 40 {
                        single_pass_fields = false;
                        field_accs.clear();
                    }
                    fields.push(field_name.to_string());
                    field_index.insert(field_name, position);
                    if single_pass_fields {
                        let can_match = can_match_normalized_key(field_name);
                        field_can_match.push(can_match);
                        field_accs.push(if can_match {
                            Some(FieldAcc {
                                counts: FxHashMap::default(),
                                total: 0,
                                sequence: 0,
                            })
                        } else {
                            None
                        });
                    }
                    position
                }
            };
            if single_pass_fields {
                if let Some(Some(acc)) = field_accs.get_mut(position) {
                    let trimmed = raw_value.trim();
                    if !trimmed.is_empty() {
                        let FieldAcc {
                            counts,
                            total,
                            sequence,
                        } = acc;
                        *total += 1;
                        match counts.entry(trimmed) {
                            std::collections::hash_map::Entry::Occupied(mut entry) => {
                                entry.get_mut().0 += 1;
                            }
                            std::collections::hash_map::Entry::Vacant(entry) => {
                                let seq = *sequence;
                                *sequence += 1;
                                entry.insert((1, seq));
                            }
                        }
                    }
                }
            }
        }
    }
    let first_source_time: FxHashMap<&'a str, &'a str> =
        source_keys.into_iter().zip(source_first_times).collect();
    let top_fields: Vec<&str> = fields.iter().take(40).map(String::as_str).collect();
    let mut field_rows: Vec<Vec<String>> = Vec::new();
    if !top_fields.is_empty() {
        let keys: Vec<String> = top_fields
            .iter()
            .map(|name| logfile::norm_key(name))
            .collect();
        let mut summaries: Vec<Option<(usize, usize, &'a str, u32)>> =
            vec![None; top_fields.len()];
        if single_pass_fields {
            for index in 0..top_fields.len() {
                if let Some(previous) = keys[..index].iter().position(|key| *key == keys[index]) {
                    summaries[index] = summaries[previous];
                } else if let Some(&position) = field_index.get(keys[index].as_str()) {
                    if field_can_match.get(position).copied().unwrap_or(false) {
                        if let Some(acc) = field_accs.get_mut(position).and_then(Option::take) {
                            summaries[index] = Some(summarize_acc(acc));
                        }
                    }
                }
            }
        } else {
            let mut values_per_field: Vec<Vec<&'a str>> =
                (0..top_fields.len()).map(|_| Vec::new()).collect();
            let mut key_indices: FxHashMap<String, Vec<usize>> = FxHashMap::default();
            for (index, key) in keys.iter().enumerate() {
                key_indices.entry(key.clone()).or_default().push(index);
            }
            for record in &log.records {
                for (field_name, raw_value) in record.fields.iter() {
                    let trimmed = raw_value.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some(indices) = key_indices.get(field_name) {
                        for &index in indices {
                            values_per_field[index].push(trimmed);
                        }
                    }
                }
            }
            let summarize = |values: Vec<&'a str>| -> (usize, usize, &'a str, u32) {
                let nonempty = values.len();
                let mut unique: FxHashMap<&'a str, (u32, u32)> = FxHashMap::default();
                let mut sequence = 0u32;
                for value in values {
                    match unique.entry(value) {
                        std::collections::hash_map::Entry::Occupied(mut entry) => {
                            entry.get_mut().0 += 1;
                        }
                        std::collections::hash_map::Entry::Vacant(entry) => {
                            entry.insert((1, sequence));
                            sequence += 1;
                        }
                    }
                }
                let mut best_value = "";
                let mut best_count = 0u32;
                let mut best_seq = u32::MAX;
                for (value, (count, seq)) in &unique {
                    if *count > best_count || (*count == best_count && *seq < best_seq) {
                        best_value = *value;
                        best_count = *count;
                        best_seq = *seq;
                    }
                }
                (nonempty, unique.len(), best_value, best_count)
            };
            let threads = worker_count().min(top_fields.len());
            if threads <= 1 || log.records.len() < 4_000 {
                for (index, values) in values_per_field.into_iter().enumerate() {
                    summaries[index] = Some(summarize(values));
                }
            } else {
                let mut buckets: Vec<Vec<(usize, Vec<&'a str>)>> =
                    (0..threads).map(|_| Vec::new()).collect();
                for (index, values) in values_per_field.into_iter().enumerate() {
                    buckets[index % threads].push((index, values));
                }
                let summarize_ref = &summarize;
                let parts: Vec<Vec<(usize, (usize, usize, &'a str, u32))>> =
                    std::thread::scope(|scope| {
                        let handles: Vec<_> = buckets
                            .into_iter()
                            .map(|bucket| {
                                scope.spawn(move || {
                                    bucket
                                        .into_iter()
                                        .map(|(index, values)| (index, summarize_ref(values)))
                                        .collect::<Vec<_>>()
                                })
                            })
                            .collect();
                        handles
                            .into_iter()
                            .map(|handle| match handle.join() {
                                Ok(result) => result,
                                Err(payload) => std::panic::resume_unwind(payload),
                            })
                            .collect()
                    });
                for part in parts {
                    for (index, summary) in part {
                        summaries[index] = Some(summary);
                    }
                }
            }
        }
        for (index, name) in top_fields.iter().enumerate() {
            let Some((nonempty, unique, best_value, best_count)) = summaries[index] else {
                continue;
            };
            if nonempty == 0 {
                continue;
            }
            field_rows.push(vec![
                (*name).to_string(),
                nonempty.to_string(),
                unique.to_string(),
                format!("{} ×{}", clean_cell(best_value, 80), best_count),
            ]);
        }
    }
    SummaryData {
        first,
        last,
        levels,
        sources,
        first_source_time,
        fields,
        field_rows,
    }
}

pub fn summary(ctx: &mut FeatureContext) {
    let Some(log) = load(ctx) else { return };
    ctx.report(&format!("日志文件: {}", log.path), "info");
    ctx.report(&format!("日志格式: {}", log.format_name()), "good");
    ctx.report(
        &format!(
            "文件大小: {}；总行数 {}；解析记录 {} 条；跳过 {} 行",
            fmt_size(log.size),
            log.total_lines,
            log.records.len(),
            log.skipped
        ),
        "info",
    );
    if log.truncated {
        ctx.report(
            &format!(
                "日志超过解析上限，仅分析前 {} 条记录",
                log.records.len()
            ),
            "warn",
        );
    }
    let data = collect_summary_data(&log);
    let (first, last, duration) = match (data.first, data.last) {
        (Some((first, first_epoch)), Some((last, last_epoch))) => (
            first.to_string(),
            last.to_string(),
            (last_epoch - first_epoch).max(0.0),
        ),
        _ => (String::new(), String::new(), 0.0),
    };
    if !first.is_empty() {
        ctx.report(
            &format!(
                "时间范围: {first} ~ {last}（持续 {}）",
                fmt_duration(duration)
            ),
            "info",
        );
    } else {
        ctx.report("日志中没有可识别的时间戳，时间线统计不可用", "warn");
    }
    if ctx.check_cancel().is_err() {
        return;
    }
    let total = log.records.len();
    let levels = data.levels;
    let level_rows: Vec<Vec<String>> = {
        let mut sorted = levels.clone();
        sorted.sort_by(|a, b| b.1.cmp(&a.1));
        sorted
            .iter()
            .map(|(name, count)| {
                vec![
                    name.clone(),
                    count.to_string(),
                    format!("{:.1}%", *count as f64 * 100.0 / total as f64),
                ]
            })
            .collect()
    };
    log_table(
        ctx,
        "日志级别分布",
        &["级别", "数量", "占比"],
        &level_rows,
        20,
    );

    let sources = data.sources;
    let first_source_time = data.first_source_time;
    let source_rows: Vec<Vec<String>> = {
        let mut sorted = sources.clone();
        sorted.sort_by(|a, b| b.1.cmp(&a.1));
        sorted.truncate(15);
        sorted
            .iter()
            .map(|(name, count)| {
                let first_time = first_source_time
                    .get(name.as_str())
                    .copied()
                    .unwrap_or("-")
                    .to_string();
                vec![
                    name.clone(),
                    count.to_string(),
                    format!("{:.1}%", *count as f64 * 100.0 / total as f64),
                    first_time,
                ]
            })
            .collect()
    };
    log_table(
        ctx,
        "日志来源 / 组件 Top 15",
        &["来源", "数量", "占比", "首次记录"],
        &source_rows,
        20,
    );

    let fields = data.fields;
    let field_rows = data.field_rows;
    log_table(
        ctx,
        "字段覆盖率（Top 40）",
        &["字段", "非空记录", "唯一值", "最常见值"],
        &field_rows,
        40,
    );
    if !fields.is_empty() {
        let shown: Vec<&str> = fields.iter().take(60).map(String::as_str).collect();
        ctx.report(&format!("可用字段: {}", shown.join("、")), "debug");
    }
    log.seed_fields_cache(fields);
    if !field_rows.is_empty() {
        let detail: String = field_rows
            .iter()
            .take(12)
            .map(|row| format!("{} {}/{}", row[0], row[1], row[2]))
            .collect::<Vec<_>>()
            .join("\n");
        let fields_repr: Vec<(String, String)> = field_rows
            .iter()
            .map(|row| (row[0].clone(), format!("{}/{}", row[1], row[2])))
            .collect();
        let top_repr: Vec<(String, String)> = field_rows
            .iter()
            .map(|row| (row[0].clone(), row[3].clone()))
            .collect();
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("fields".to_string(), repr_str_map(&fields_repr));
        extra.insert("top_values".to_string(), repr_str_map(&top_repr));
        ctx.add_finding("log", "日志字段覆盖率", "", &detail, "info", Some(extra));
    }

    if ctx.check_cancel().is_err() {
        return;
    }
    let buckets = buckets(&log, 60);
    if !buckets.is_empty() {
        let peak = buckets.iter().map(|(_, count)| *count).max().unwrap_or(0);
        ctx.report(
            &format!(
                "===== 事件时间线（{} 个时间桶，峰值 {peak} 条）=====",
                buckets.len()
            ),
            "good",
        );
        for (start, count) in &buckets {
            let bar_len = py_round_int(*count as f64 * 30.0 / peak.max(1) as f64).max(1) as usize;
            let bar = "█".repeat(bar_len);
            ctx.report(&format!("{} {bar} {count}", bucket_label(*start)), "info");
        }
    } else {
        ctx.report("时间线: 日志缺少可解析时间戳，已跳过", "warn");
    }

    let mut top_sources_sorted = sources.clone();
    top_sources_sorted.sort_by(|a, b| b.1.cmp(&a.1));
    top_sources_sorted.truncate(10);
    let top_sources_repr: Vec<(String, i64)> = top_sources_sorted
        .iter()
        .map(|(name, count)| (name.clone(), *count as i64))
        .collect();
    let levels_repr: Vec<(String, i64)> = levels
        .iter()
        .map(|(name, count)| (name.clone(), *count as i64))
        .collect();
    let detail = format!(
        "格式 {}；记录 {} 条；来源 {} 个；级别 {}",
        log.format_name(),
        total,
        sources.len(),
        dist_lines(&levels, total, 4)
    );
    let mut extra = std::collections::BTreeMap::new();
    extra.insert("log_format".to_string(), log.format.clone());
    extra.insert("records".to_string(), total.to_string());
    extra.insert("first".to_string(), first.clone());
    extra.insert("last".to_string(), last.clone());
    extra.insert("duration_seconds".to_string(), (duration as i64).to_string());
    extra.insert("top_sources".to_string(), repr_int_map(&top_sources_repr));
    extra.insert("levels".to_string(), repr_int_map(&levels_repr));
    ctx.add_finding(
        "log",
        &format!("日志概览：{total} 条记录 / {} 个来源", sources.len()),
        "",
        &detail,
        "info",
        Some(extra),
    );
    let mut extra = std::collections::BTreeMap::new();
    extra.insert("levels".to_string(), repr_int_map(&levels_repr));
    extra.insert("total".to_string(), total.to_string());
    ctx.add_finding(
        "log",
        "日志级别分布",
        "",
        &dist_lines(&levels, total, MAX_DIST_ITEMS),
        "info",
        Some(extra),
    );
    let mut extra = std::collections::BTreeMap::new();
    extra.insert(
        "top_sources".to_string(),
        repr_int_map(&top_sources_repr),
    );
    extra.insert("total".to_string(), total.to_string());
    ctx.add_finding(
        "log",
        "日志来源分布",
        "",
        &dist_lines(&sources, total, MAX_DIST_ITEMS),
        "info",
        Some(extra),
    );
    if log.truncated {
        ctx.add_finding(
            "log",
            &format!("日志解析达到上限 {total} 条"),
            "",
            &format!("文件 {} 未完整分析", log.path),
            "warn",
            None,
        );
    }
    let csv_rows: Vec<Vec<String>> = field_rows
        .iter()
        .map(|row| {
            let (left, right) = match row[3].rsplit_once(" ×") {
                Some((left, right)) => (left.to_string(), right.to_string()),
                None => (row[3].clone(), row[3].clone()),
            };
            vec![row[0].clone(), row[1].clone(), row[2].clone(), left, right]
        })
        .collect();
    let csv = write_csv_text(
        &["字段", "非空记录", "唯一值", "最常见值", "次数"],
        &csv_rows,
    );
    let _ = ctx.write_output_text("log_fields.csv", &csv);
    ctx.set_progress(100);
}

// ---------------------------------------------------------------------------
// checkBox_62 — entity profiles
// ---------------------------------------------------------------------------

pub fn entities(ctx: &mut FeatureContext) {
    let Some(log) = load(ctx) else { return };
    let success = success_re(ctx);
    let prefix = subnet_prefix(ctx);
    if success.is_some() {
        ctx.report("成功口径: 命中 log_success_regex 的记录计一次成功", "info");
    } else {
        ctx.report(
            "成功口径: 未提供 log_success_regex，未命中失败关键字（log_fail_regex 默认规则）的记录视为成功",
            "info",
        );
    }
    ctx.report(
        &format!(
            "网段口径: IPv4 按前缀 /{prefix} 归组（IPv6 固定 /64），多 IP 记录取第一个客户端 IP"
        ),
        "info",
    );
    let dimensions = entity_dimensions(&log);
    if dimensions.is_empty() {
        ctx.report("日志中没有适合做实体统计的字段", "warn");
        ctx.set_progress(100);
        return;
    }
    ctx.report(
        &format!("实体维度: {}", dimensions.join("、")),
        "info",
    );
    let total = log.records.len();
    let failed = log.cached_failed_flags(default_failed_flags);
    let succeeded_storage: Vec<bool> = match success.as_ref() {
        Some(regex) => parallel_bool_map(&log.records, 4_000, |record| {
            regex.is_match(&record.raw)
        }),
        None => failed.iter().map(|value| !*value).collect(),
    };
    let computed_entries: Vec<Vec<ShapedEntry>> = {
        let threads = worker_count().min(dimensions.len());
        if threads <= 1 {
            dimensions
                .iter()
                .map(|dimension| {
                    entity_stats_with_flags(
                        &log,
                        dimension,
                        failed,
                        &succeeded_storage,
                        prefix,
                        None,
                    )
                })
                .collect()
        } else {
            let chunk_size = (dimensions.len() + threads - 1) / threads;
            let log_ref: &LogFile = &log;
            let failed_ref = failed;
            let succeeded_ref = &succeeded_storage;
            let parts: Vec<Vec<Vec<ShapedEntry>>> = std::thread::scope(|scope| {
                let handles: Vec<_> = dimensions
                    .chunks(chunk_size)
                    .map(|chunk| {
                        scope.spawn(move || {
                            chunk
                                .iter()
                                .map(|dimension| {
                                    entity_stats_with_flags(
                                        log_ref,
                                        dimension,
                                        failed_ref,
                                        succeeded_ref,
                                        prefix,
                                        None,
                                    )
                                })
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| match handle.join() {
                        Ok(result) => result,
                        Err(payload) => std::panic::resume_unwind(payload),
                    })
                    .collect()
            });
            parts.into_iter().flatten().collect()
        }
    };
    let mut aggregated: FxHashMap<String, Vec<ShapedEntry>> = FxHashMap::default();
    let mut artifact_rows: Vec<Vec<String>> = Vec::new();
    for (dimension, entries) in dimensions.iter().zip(computed_entries.into_iter()) {
        if ctx.check_cancel().is_err() {
            return;
        }
        let rows: Vec<Vec<String>> = entries
            .iter()
            .take(15)
            .map(|entry| {
                vec![
                    entry.value.clone(),
                    entry.count.to_string(),
                    format!("{:.1}%", entry.count as f64 * 100.0 / total as f64),
                    entry.fail.to_string(),
                    format!("{:.1}%", entry.fail as f64 * 100.0 / entry.count as f64),
                    if entry.first.is_empty() {
                        "-".to_string()
                    } else {
                        entry.first.clone()
                    },
                    if entry.last.is_empty() {
                        "-".to_string()
                    } else {
                        entry.last.clone()
                    },
                    entry.success.to_string(),
                    format!(
                        "{:.1}%",
                        entry.success as f64 * 100.0 / entry.count as f64
                    ),
                ]
            })
            .collect();
        log_table(
            ctx,
            &format!("实体统计 · {dimension}"),
            &[
                "值", "次数", "占比", "失败次数", "失败率", "首次", "末次", "成功次数", "成功率",
            ],
            &rows,
            15,
        );
        for entry in &entries {
            artifact_rows.push(vec![
                dimension.clone(),
                entry.value.clone(),
                entry.count.to_string(),
                format!("{:.2}%", entry.count as f64 * 100.0 / total as f64),
                entry.fail.to_string(),
                format!("{:.2}%", entry.fail as f64 * 100.0 / entry.count as f64),
                entry.first.clone(),
                entry.last.clone(),
                entry.success.to_string(),
                format!(
                    "{:.2}%",
                    entry.success as f64 * 100.0 / entry.count as f64
                ),
            ]);
        }
        aggregated.insert(dimension.clone(), entries);
    }
    for dimension in dimensions.iter().take(PROFILE_DIMENSIONS) {
        if let Some(entries) = aggregated.get(dimension) {
            for entry in entries.iter().take(PROFILE_TOP_ENTITIES) {
                if budget_left(ctx) == 0 {
                    break;
                }
                entity_finding(ctx, dimension, entry, total);
            }
        }
    }
    let subnet_entries = aggregated.get("网段").cloned().unwrap_or_default();
    if subnet_entries.len() >= 2 && budget_left(ctx) > 0 {
        let mut top = subnet_entries.clone();
        top.sort_by(|a, b| {
            b.success
                .cmp(&a.success)
                .then_with(|| b.count.cmp(&a.count))
        });
        top.truncate(SUBNET_TOP_ITEMS);
        ctx.report(
            &format!(
                "===== 网段成功统计（成功最多的前 {} 个网段）=====",
                top.len()
            ),
            "good",
        );
        let mut lines: Vec<String> = Vec::new();
        for item in &top {
            let line = format!(
                "{} 成功 {} / 共 {}（{:.1}%）",
                item.value,
                item.success,
                item.count,
                item.success as f64 * 100.0 / item.count.max(1) as f64
            );
            ctx.report(&line, "info");
            lines.push(line);
        }
        let repr_items: Vec<String> = top
            .iter()
            .map(|item| {
                format!(
                    "{{'subnet': {}, 'success': {}, 'total': {}}}",
                    py_str_repr(&item.value),
                    item.success,
                    item.count
                )
            })
            .collect();
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("top".to_string(), format!("[{}]", repr_items.join(", ")));
        ctx.add_finding(
            "log",
            "网段成功统计",
            "",
            &lines.join("\n"),
            "info",
            Some(extra),
        );
    }
    let csv = write_csv_text(
        &[
            "维度", "值", "次数", "占比", "失败次数", "失败率", "首次", "末次", "成功次数",
            "成功率",
        ],
        &artifact_rows,
    );
    let _ = ctx.write_output_text("log_entities.csv", &csv);
    ctx.set_progress(100);
}

// ---------------------------------------------------------------------------
// checkBox_63 — failures, bursts and rare values
// ---------------------------------------------------------------------------

fn sample_evenly<'a>(records: &[&'a LogRecord], limit: usize) -> Vec<&'a LogRecord> {
    if records.len() <= limit {
        return records.to_vec();
    }
    let step = (records.len() / limit).max(1);
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < records.len() && out.len() < limit {
        out.push(records[index]);
        index += step;
    }
    out
}

pub fn anomalies(ctx: &mut FeatureContext) {
    let Some(log) = load(ctx) else { return };
    let raw_regex = py_truthy_str(ctx.param("log_fail_regex"));
    let raw_regex = raw_regex.trim().to_string();
    let custom_fail: Option<Regex> = if raw_regex.is_empty() {
        None
    } else {
        match RegexBuilder::new(&raw_regex).case_insensitive(true).build() {
            Ok(regex) => Some(regex),
            Err(err) => {
                ctx.report(
                    &format!("log_fail_regex 无效（{err}），使用默认规则"),
                    "warn",
                );
                None
            }
        }
    };
    let fail_threshold = int_param(ctx.param("log_fail_threshold"), 3) as usize;
    let fail_ratio = float_param(ctx.param("log_fail_ratio"), 0.5);
    let min_events = int_param(ctx.param("log_min_events"), 5) as usize;
    let total = log.records.len();

    let custom_failed: Vec<bool>;
    let failed: &[bool] = match custom_fail.as_ref() {
        Some(regex) => {
            custom_failed = parallel_bool_map(&log.records, 4_000, |record| {
                regex.is_match(&record.raw)
            });
            &custom_failed
        }
        None => log.cached_failed_flags(default_failed_flags),
    };
    let failures: Vec<&LogRecord> = log
        .records
        .iter()
        .enumerate()
        .filter(|(index, _)| failed[*index])
        .map(|(_, record)| record)
        .collect();
    let auth_flags = parallel_bool_map(&failures, 2_000, |record: &&LogRecord| {
        auth_fail_re().is_match(&record.raw)
    });
    let auth_failures: Vec<&LogRecord> = failures
        .iter()
        .zip(auth_flags)
        .filter_map(|(record, matched)| matched.then_some(*record))
        .collect();
    ctx.report(
        &format!(
            "失败/异常关键字命中 {} 条（{:.1}%），其中认证类 {} 条",
            failures.len(),
            failures.len() as f64 * 100.0 / total.max(1) as f64,
            auth_failures.len()
        ),
        if failures.is_empty() { "info" } else { "warn" },
    );
    for record in failures.iter().take(20) {
        ctx.report(
            &format!("[行 {}] {}", record.line, clean_cell(&record.raw, 200)),
            "warn",
        );
    }
    if failures.len() > 20 {
        ctx.report(
            &format!("仅显示前 20 条失败记录（共 {} 条）", failures.len()),
            "debug",
        );
    }
    if !failures.is_empty() {
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("failures".to_string(), failures.len().to_string());
        extra.insert(
            "auth_failures".to_string(),
            auth_failures.len().to_string(),
        );
        ctx.add_finding(
            "log",
            &format!(
                "日志失败/异常事件 {} 条（认证类 {} 条）",
                failures.len(),
                auth_failures.len()
            ),
            "",
            &clean_cell(&failures[0].raw, 300),
            "warn",
            Some(extra),
        );
    }

    let dimensions = entity_dimensions(&log);
    let dimension = dimensions
        .iter()
        .find(|name| {
            matches!(
                name.as_str(),
                "client_id" | "user" | "client_ip" | "ip" | "host" | "source"
            )
        })
        .cloned()
        .unwrap_or_default();
    let mut artifact_rows: Vec<Vec<String>> = Vec::new();
    if !dimension.is_empty() {
        let succeeded: Vec<bool> = failed.iter().map(|value| !*value).collect();
        let mut entries = aggregate_with_flags(
            &log,
            &dimension,
            failed,
            &succeeded,
            DEFAULT_SUBNET_PREFIX,
        );
        let mut suspect: Vec<Entry> = entries
            .drain(..)
            .filter(|entry| entry.fail >= fail_threshold && entry.count >= min_events)
            .collect();
        suspect.sort_by(|a, b| b.fail.cmp(&a.fail).then_with(|| b.count.cmp(&a.count)));
        let rows: Vec<Vec<String>> = suspect
            .iter()
            .take(20)
            .map(|entry| {
                vec![
                    entry.value.clone(),
                    entry.count.to_string(),
                    entry.fail.to_string(),
                    format!("{:.1}%", entry.fail as f64 * 100.0 / entry.count as f64),
                    if entry.first.is_empty() {
                        "-".to_string()
                    } else {
                        entry.first.clone()
                    },
                    if entry.last.is_empty() {
                        "-".to_string()
                    } else {
                        entry.last.clone()
                    },
                ]
            })
            .collect();
        log_table(
            ctx,
            &format!("失败最多的实体 · {dimension}"),
            &["值", "次数", "失败次数", "失败率", "首次", "末次"],
            &rows,
            20,
        );
        for entry in &suspect {
            let ratio = entry.fail as f64 / entry.count.max(1) as f64;
            artifact_rows.push(vec![
                "实体失败".to_string(),
                entry.value.clone(),
                entry.fail.to_string(),
                format!("{:.1}%", ratio * 100.0),
            ]);
        }
        for entry in suspect.iter().take(5) {
            let ratio = entry.fail as f64 / entry.count.max(1) as f64;
            let (raw, line) = entry.representative();
            let level = if ratio >= fail_ratio { "warn" } else { "info" };
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("dimension".to_string(), dimension.clone());
            extra.insert("value".to_string(), entry.value.clone());
            extra.insert("count".to_string(), entry.count.to_string());
            extra.insert("fail".to_string(), entry.fail.to_string());
            extra.insert("fail_rate".to_string(), py_round_str(ratio, 4));
            extra.insert("line".to_string(), line.to_string());
            let detail = format!(
                "共 {} 条记录（占比 {:.1}%），失败率 {:.1}%；{} ~ {}；第 {} 行: {}",
                entry.count,
                entry.count as f64 * 100.0 / total.max(1) as f64,
                ratio * 100.0,
                entry.first,
                entry.last,
                line,
                clean_cell(raw, 160)
            );
            ctx.add_finding(
                "log",
                &format!(
                    "实体 {} 失败 {} 次（{dimension}）",
                    clean_cell(&entry.value, 80),
                    entry.fail
                ),
                "",
                &detail,
                level,
                Some(extra),
            );
        }
        if suspect.len() > 5 {
            ctx.report(
                &format!(
                    "另有 {} 个实体存在失败记录，详见 log_anomalies.csv",
                    suspect.len() - 5
                ),
                "info",
            );
        }
    }

    let (samples, sample_limit, prefix_label): (Vec<&LogRecord>, usize, &str) =
        if !auth_failures.is_empty() {
            (auth_failures.clone(), MAX_FAIL_SAMPLES, "认证失败样本")
        } else {
            (failures.clone(), MAX_FAIL_FALLBACK_SAMPLES, "失败样本")
        };
    for record in sample_evenly(&samples, sample_limit) {
        if budget_left(ctx) == 0 {
            break;
        }
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("line".to_string(), record.line.to_string());
        extra.insert("time".to_string(), record.time.clone());
        let detail = format!(
            "第 {} 行；{}；{}",
            record.line,
            if record.time.is_empty() {
                "无时间戳"
            } else {
                &record.time
            },
            clean_cell(&record.raw, 200)
        );
        ctx.add_finding(
            "log",
            &format!("{prefix_label}：{}", entity_label(record)),
            "",
            &detail,
            "warn",
            Some(extra),
        );
    }

    let buckets = buckets(&log, 60);
    if buckets.len() >= 5 {
        let counts: Vec<usize> = buckets.iter().map(|(_, count)| *count).collect();
        let mean = counts.iter().sum::<usize>() as f64 / counts.len() as f64;
        let deviation = if counts.len() > 1 {
            let variance = counts
                .iter()
                .map(|count| {
                    let diff = *count as f64 - mean;
                    diff * diff
                })
                .sum::<f64>()
                / counts.len() as f64;
            variance.sqrt()
        } else {
            0.0
        };
        let threshold = 5.0_f64.max(mean + 3.0 * deviation).max(mean * 2.0);
        let spikes: Vec<(f64, usize)> = buckets
            .iter()
            .copied()
            .filter(|(_, count)| *count as f64 >= threshold)
            .collect();
        if !spikes.is_empty() {
            let rows: Vec<Vec<String>> = spikes
                .iter()
                .take(15)
                .map(|(start, count)| {
                    vec![
                        bucket_label(*start),
                        count.to_string(),
                        format!("{mean:.1}"),
                    ]
                })
                .collect();
            log_table(
                ctx,
                "事件突增时间桶",
                &["时间", "数量", "平均值"],
                &rows,
                15,
            );
            for (start, count) in spikes.iter().take(5) {
                if budget_left(ctx) == 0 {
                    break;
                }
                let label = bucket_label(*start);
                artifact_rows.push(vec![
                    "事件突增".to_string(),
                    label.clone(),
                    count.to_string(),
                    format!("均值 {mean:.1}"),
                ]);
                let mut extra = std::collections::BTreeMap::new();
                extra.insert("bucket".to_string(), label.clone());
                extra.insert("count".to_string(), count.to_string());
                extra.insert("mean".to_string(), py_round_str(mean, 2));
                ctx.add_finding(
                    "log",
                    &format!("事件突增：{label} 共 {count} 条"),
                    "",
                    &format!("时间桶均值 {mean:.1}，阈值 {threshold:.1}"),
                    "warn",
                    Some(extra),
                );
            }
        } else {
            ctx.report("时间线未发现明显的事件突增", "info");
        }
    }

    let mut rare_rows: Vec<Vec<String>> = Vec::new();
    let all_fields = log.fields_ref();
    if !all_fields.is_empty() {
        struct RareAcc<'a> {
            counts: FxHashMap<&'a str, usize>,
            order: Vec<&'a str>,
            total: usize,
            overflow: bool,
        }
        let keys: Vec<String> = all_fields
            .iter()
            .map(|name| logfile::norm_key(name))
            .collect();
        let mut key_indices: FxHashMap<&str, Vec<usize>> = FxHashMap::default();
        for (index, key) in keys.iter().enumerate() {
            key_indices.entry(key.as_str()).or_default().push(index);
        }
        let mut accs: Vec<RareAcc<'_>> = (0..keys.len())
            .map(|_| RareAcc {
                counts: FxHashMap::default(),
                order: Vec::new(),
                total: 0,
                overflow: false,
            })
            .collect();
        for (record_index, record) in log.records.iter().enumerate() {
            if record_index % 4096 == 0 && ctx.check_cancel().is_err() {
                return;
            }
            for (field_name, raw_value) in record.fields.iter() {
                let Some(indices) = key_indices.get(field_name) else {
                    continue;
                };
                let value = raw_value.trim();
                if value.is_empty() {
                    continue;
                }
                for &index in indices {
                    let acc = &mut accs[index];
                    if acc.overflow {
                        continue;
                    }
                    acc.total += 1;
                    if let Some(count) = acc.counts.get_mut(value) {
                        *count += 1;
                    } else {
                        acc.counts.insert(value, 1);
                        acc.order.push(value);
                        if acc.counts.len() > 40 {
                            acc.overflow = true;
                        }
                    }
                }
            }
        }
        for (name, acc) in all_fields.iter().zip(accs.into_iter()) {
            if acc.overflow || acc.total < 20 || acc.counts.len() < 2 || acc.counts.len() > 40 {
                continue;
            }
            let limit = ((acc.total as f64 * 0.005) as i64).max(1) as usize;
            for value in acc.order {
                let count = acc.counts[value];
                if count <= limit {
                    rare_rows.push(vec![name.clone(), value.to_string(), count.to_string()]);
                }
            }
        }
    }
    if !rare_rows.is_empty() {
        log_table(
            ctx,
            "低频字段值（可能是一次性操作/异常值）",
            &["字段", "值", "次数"],
            &rare_rows,
            20,
        );
        for row in rare_rows.iter().take(10) {
            if budget_left(ctx) == 0 {
                break;
            }
            artifact_rows.push(vec![
                "低频值".to_string(),
                format!("{}={}", row[0], row[1]),
                row[2].clone(),
                String::new(),
            ]);
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("field".to_string(), row[0].clone());
            extra.insert("value".to_string(), row[1].clone());
            extra.insert("count".to_string(), row[2].clone());
            ctx.add_finding(
                "log",
                &format!(
                    "低频字段值：{}={}（{} 次）",
                    row[0],
                    clean_cell(&row[1], 80),
                    row[2]
                ),
                "",
                "该值在低基数字段中出现次数异常偏少",
                "info",
                Some(extra),
            );
        }
    } else {
        ctx.report("未发现明显的低频异常字段值", "info");
    }
    let csv = write_csv_text(&["类型", "对象", "计数", "详情"], &artifact_rows);
    let _ = ctx.write_output_text("log_anomalies.csv", &csv);
    ctx.set_progress(100);
}

// ---------------------------------------------------------------------------
// checkBox_64 — IOC and sensitive information
// ---------------------------------------------------------------------------

fn ipv4_in(address: u32, network: [u8; 4], prefix: u32) -> bool {
    let net = u32::from(Ipv4Addr::new(network[0], network[1], network[2], network[3]));
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    (address & mask) == (net & mask)
}

fn ipv6_in(address: u128, network: [u16; 8], prefix: u32) -> bool {
    let net = u128::from(Ipv6Addr::new(
        network[0], network[1], network[2], network[3], network[4], network[5], network[6],
        network[7],
    ));
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    (address & mask) == (net & mask)
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let value = u32::from(address);
    let private = [
        ([0, 0, 0, 0], 8),
        ([10, 0, 0, 0], 8),
        ([127, 0, 0, 0], 8),
        ([169, 254, 0, 0], 16),
        ([172, 16, 0, 0], 12),
        ([192, 0, 0, 0], 24),
        ([192, 0, 0, 170], 31),
        ([192, 0, 2, 0], 24),
        ([192, 168, 0, 0], 16),
        ([198, 18, 0, 0], 15),
        ([198, 51, 100, 0], 24),
        ([203, 0, 113, 0], 24),
        ([240, 0, 0, 0], 4),
        ([255, 255, 255, 255], 32),
    ];
    let private_hit = private
        .iter()
        .any(|(network, prefix)| ipv4_in(value, *network, *prefix))
        && !ipv4_in(value, [192, 0, 0, 9], 32)
        && !ipv4_in(value, [192, 0, 0, 10], 32);
    let loopback = ipv4_in(value, [127, 0, 0, 0], 8);
    let link_local = ipv4_in(value, [169, 254, 0, 0], 16);
    let multicast = ipv4_in(value, [224, 0, 0, 0], 4);
    let reserved = ipv4_in(value, [240, 0, 0, 0], 4);
    !(private_hit || loopback || link_local || multicast || reserved)
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_public_v4(mapped);
    }
    let value = u128::from(address);
    let private = [
        ([0, 0, 0, 0, 0, 0, 0, 1], 128),
        ([0, 0, 0, 0, 0, 0, 0, 0], 128),
        ([0, 0, 0, 0, 0, 0xffff, 0, 0], 96),
        ([0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48),
        ([0x100, 0, 0, 0, 0, 0, 0, 0], 64),
        ([0x2001, 0, 0, 0, 0, 0, 0, 0], 23),
        ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32),
        ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16),
        ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20),
        ([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
        ([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
    ];
    let exceptions = [
        ([0x2001, 1, 0, 0, 0, 0, 0, 1], 128),
        ([0x2001, 1, 0, 0, 0, 0, 0, 2], 128),
        ([0x2001, 3, 0, 0, 0, 0, 0, 0], 32),
        ([0x2001, 4, 0x112, 0, 0, 0, 0, 0], 48),
        ([0x2001, 0x20, 0, 0, 0, 0, 0, 0], 28),
        ([0x2001, 0x30, 0, 0, 0, 0, 0, 0], 28),
    ];
    let private_hit = private
        .iter()
        .any(|(network, prefix)| ipv6_in(value, *network, *prefix))
        && !exceptions
            .iter()
            .any(|(network, prefix)| ipv6_in(value, *network, *prefix));
    let reserved_nets = [
        ([0, 0, 0, 0, 0, 0, 0, 0], 8),
        ([0x100, 0, 0, 0, 0, 0, 0, 0], 8),
        ([0x200, 0, 0, 0, 0, 0, 0, 0], 7),
        ([0x400, 0, 0, 0, 0, 0, 0, 0], 6),
        ([0x800, 0, 0, 0, 0, 0, 0, 0], 5),
        ([0x1000, 0, 0, 0, 0, 0, 0, 0], 4),
        ([0x4000, 0, 0, 0, 0, 0, 0, 0], 3),
        ([0x6000, 0, 0, 0, 0, 0, 0, 0], 3),
        ([0x8000, 0, 0, 0, 0, 0, 0, 0], 3),
        ([0xa000, 0, 0, 0, 0, 0, 0, 0], 3),
        ([0xc000, 0, 0, 0, 0, 0, 0, 0], 3),
        ([0xe000, 0, 0, 0, 0, 0, 0, 0], 4),
        ([0xf000, 0, 0, 0, 0, 0, 0, 0], 5),
        ([0xf800, 0, 0, 0, 0, 0, 0, 0], 6),
        ([0xfe00, 0, 0, 0, 0, 0, 0, 0], 9),
    ];
    let reserved = reserved_nets
        .iter()
        .any(|(network, prefix)| ipv6_in(value, *network, *prefix));
    let loopback = value == 1;
    let link_local = ipv6_in(value, [0xfe80, 0, 0, 0, 0, 0, 0, 0], 10);
    let multicast = ipv6_in(value, [0xff00, 0, 0, 0, 0, 0, 0, 0], 8);
    !(private_hit || loopback || link_local || multicast || reserved)
}

fn is_public_ip(value: &str) -> bool {
    match value.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => is_public_v4(address),
        Ok(IpAddr::V6(address)) => is_public_v6(address),
        Err(_) => false,
    }
}

#[derive(Clone)]
struct IocEntry {
    count: usize,
    line: usize,
    time: String,
    raw: String,
}

struct IocChunkResult {
    hits: Vec<FxHashMap<String, IocEntry>>,
    hit_order: Vec<Vec<String>>,
    overflow: Vec<bool>,
    public_counts: Vec<(String, usize)>,
    private_counts: Vec<(String, usize)>,
}

fn scan_ioc_chunk(
    records: &[LogRecord],
    patterns: &[IocPattern],
    set: &RegexSet,
    cancel: &fnet_core::context::CancelToken,
) -> IocChunkResult {
    let pattern_count = patterns.len();
    let mut hits: Vec<FxHashMap<String, IocEntry>> = vec![FxHashMap::default(); pattern_count];
    let mut hit_order: Vec<Vec<String>> = vec![Vec::new(); pattern_count];
    let mut overflow = vec![false; pattern_count];
    let mut public_counts: Vec<(String, usize)> = Vec::new();
    let mut private_counts: Vec<(String, usize)> = Vec::new();
    let mut ip_index: FxHashMap<String, (bool, usize)> = FxHashMap::default();
    for record in records {
        if cancel.is_set() {
            break;
        }
        for address in &record.ips {
            if let Some(&(is_public, position)) = ip_index.get(address) {
                if is_public {
                    public_counts[position].1 += 1;
                } else {
                    private_counts[position].1 += 1;
                }
            } else {
                let is_public = is_public_ip(address);
                if is_public {
                    let position = public_counts.len();
                    public_counts.push((address.clone(), 1));
                    ip_index.insert(address.clone(), (true, position));
                } else {
                    let position = private_counts.len();
                    private_counts.push((address.clone(), 1));
                    ip_index.insert(address.clone(), (false, position));
                }
            }
        }
        for index in set.matches(&record.raw).iter() {
            let pattern = &patterns[index];
            let bucket = &mut hits[index];
            let order = &mut hit_order[index];
            let overflow_flag = &mut overflow[index];
            let mut accept = |matched: &str| {
                let value = matched.trim();
                if value.is_empty() {
                    return;
                }
                if let Some(entry) = bucket.get_mut(value) {
                    entry.count += 1;
                } else {
                    if bucket.len() >= MAX_IOC_VALUES {
                        *overflow_flag = true;
                        return;
                    }
                    bucket.insert(
                        value.to_string(),
                        IocEntry {
                            count: 1,
                            line: record.line,
                            time: record.time.clone(),
                            raw: record.raw.clone(),
                        },
                    );
                    order.push(value.to_string());
                }
            };
            if pattern.group1 {
                for captures in pattern.regex.captures_iter(&record.raw) {
                    accept(captures.get(1).map(|item| item.as_str()).unwrap_or(""));
                }
            } else {
                for matched in pattern.regex.find_iter(&record.raw) {
                    accept(matched.as_str());
                }
            }
        }
    }
    IocChunkResult {
        hits,
        hit_order,
        overflow,
        public_counts,
        private_counts,
    }
}

fn scan_ioc_pattern_sequential(
    log: &LogFile,
    index: usize,
    patterns: &[IocPattern],
    hits: &mut Vec<FxHashMap<String, IocEntry>>,
    hit_order: &mut Vec<Vec<String>>,
    cancel: &fnet_core::context::CancelToken,
) {
    hits[index].clear();
    hit_order[index].clear();
    let pattern = &patterns[index];
    for record in &log.records {
        if cancel.is_set() {
            break;
        }
        let bucket = &mut hits[index];
        let order = &mut hit_order[index];
        let mut accept = |matched: &str| {
            let value = matched.trim();
            if value.is_empty() {
                return;
            }
            if let Some(entry) = bucket.get_mut(value) {
                entry.count += 1;
            } else {
                if bucket.len() >= MAX_IOC_VALUES {
                    return;
                }
                bucket.insert(
                    value.to_string(),
                    IocEntry {
                        count: 1,
                        line: record.line,
                        time: record.time.clone(),
                        raw: record.raw.clone(),
                    },
                );
                order.push(value.to_string());
            }
        };
        if pattern.group1 {
            for captures in pattern.regex.captures_iter(&record.raw) {
                accept(captures.get(1).map(|item| item.as_str()).unwrap_or(""));
            }
        } else {
            for matched in pattern.regex.find_iter(&record.raw) {
                accept(matched.as_str());
            }
        }
    }
}

struct IocData {
    hits: Vec<FxHashMap<String, IocEntry>>,
    hit_order: Vec<Vec<String>>,
    public_counts: Vec<(String, usize)>,
    private_counts: Vec<(String, usize)>,
}

fn merge_ioc_parts(
    parts: Vec<IocChunkResult>,
    log: &LogFile,
    patterns: &[IocPattern],
    cancel: &fnet_core::context::CancelToken,
) -> IocData {
    let pattern_count = patterns.len();
    let mut hits: Vec<FxHashMap<String, IocEntry>> = vec![FxHashMap::default(); pattern_count];
    let mut hit_order: Vec<Vec<String>> = vec![Vec::new(); pattern_count];
    let mut public_counts: Vec<(String, usize)> = Vec::new();
    let mut private_counts: Vec<(String, usize)> = Vec::new();
    let mut ip_index: FxHashMap<String, (bool, usize)> = FxHashMap::default();
    let mut redo = vec![false; pattern_count];
    for mut part in parts {
        for (value, count) in part.public_counts.drain(..) {
            if let Some(&(is_public, position)) = ip_index.get(&value) {
                if is_public {
                    public_counts[position].1 += count;
                } else {
                    private_counts[position].1 += count;
                }
            } else {
                let position = public_counts.len();
                public_counts.push((value.clone(), count));
                ip_index.insert(value, (true, position));
            }
        }
        for (value, count) in part.private_counts.drain(..) {
            if let Some(&(is_public, position)) = ip_index.get(&value) {
                if is_public {
                    public_counts[position].1 += count;
                } else {
                    private_counts[position].1 += count;
                }
            } else {
                let position = private_counts.len();
                private_counts.push((value.clone(), count));
                ip_index.insert(value, (false, position));
            }
        }
        for index in 0..pattern_count {
            if part.overflow[index] {
                redo[index] = true;
                continue;
            }
            let local_order = std::mem::take(&mut part.hit_order[index]);
            let mut local_map = std::mem::take(&mut part.hits[index]);
            let global_map = &mut hits[index];
            let global_order = &mut hit_order[index];
            for value in local_order {
                if let Some(local_entry) = local_map.remove(&value) {
                    if let Some(entry) = global_map.get_mut(&value) {
                        entry.count += local_entry.count;
                    } else if global_map.len() < MAX_IOC_VALUES {
                        global_map.insert(value.clone(), local_entry);
                        global_order.push(value);
                    }
                }
            }
        }
    }
    for (index, needs_redo) in redo.iter().copied().enumerate() {
        if needs_redo {
            scan_ioc_pattern_sequential(
                log,
                index,
                patterns,
                &mut hits,
                &mut hit_order,
                cancel,
            );
        }
    }
    IocData {
        hits,
        hit_order,
        public_counts,
        private_counts,
    }
}

fn collect_ioc_data(
    log: &LogFile,
    cancel: &fnet_core::context::CancelToken,
    threads: usize,
    min_records: usize,
) -> Option<IocData> {
    let patterns = ioc_patterns();
    let set = ioc_set();
    let threads = threads.clamp(1, 8);
    let parts: Vec<IocChunkResult> = if threads > 1 && log.records.len() >= min_records {
        let chunk_size = (log.records.len() + threads - 1) / threads;
        let patterns_ref = patterns.as_slice();
        let records_ref: &[LogRecord] = &log.records;
        std::thread::scope(|scope| {
            let handles: Vec<_> = records_ref
                .chunks(chunk_size)
                .map(|chunk| {
                    scope.spawn(move || scan_ioc_chunk(chunk, patterns_ref, set, cancel))
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| match handle.join() {
                    Ok(result) => result,
                    Err(payload) => std::panic::resume_unwind(payload),
                })
                .collect()
        })
    } else {
        vec![scan_ioc_chunk(&log.records, patterns, set, cancel)]
    };
    if cancel.is_set() {
        return None;
    }
    let data = if parts.len() == 1 {
        let part = parts.into_iter().next().unwrap();
        IocData {
            hits: part.hits,
            hit_order: part.hit_order,
            public_counts: part.public_counts,
            private_counts: part.private_counts,
        }
    } else {
        merge_ioc_parts(parts, log, patterns, cancel)
    };
    if cancel.is_set() {
        return None;
    }
    Some(data)
}

pub fn iocs(ctx: &mut FeatureContext) {
    let Some(log) = load(ctx) else { return };
    let patterns = ioc_patterns();
    let Some(IocData {
        hits,
        hit_order,
        public_counts,
        private_counts,
    }) = collect_ioc_data(&log, &ctx.cancel, worker_count(), 2_000)
    else {
        return;
    };
    let mut counts: Vec<(String, usize, usize)> = Vec::new();
    for (index, pattern) in patterns.iter().enumerate() {
        if hits[index].is_empty() {
            continue;
        }
        let total: usize = hits[index].values().map(|entry| entry.count).sum();
        counts.push((pattern.name.to_string(), hits[index].len(), total));
    }
    let mut sorted_counts = counts.clone();
    sorted_counts.sort_by(|a, b| b.2.cmp(&a.2));
    let count_rows: Vec<Vec<String>> = sorted_counts
        .iter()
        .map(|(name, unique, total)| {
            vec![name.clone(), unique.to_string(), total.to_string()]
        })
        .collect();
    log_table(
        ctx,
        "IOC 类型统计",
        &["类型", "唯一值", "出现次数"],
        &count_rows,
        20,
    );
    if !counts.is_empty() && budget_left(ctx) > 0 {
        let detail = sorted_counts
            .iter()
            .map(|(name, unique, total)| format!("{name} {unique}/{total}"))
            .collect::<Vec<_>>()
            .join("\n");
        let repr_entries: Vec<(String, String)> = sorted_counts
            .iter()
            .map(|(name, unique, total)| (name.clone(), format!("{unique}/{total}")))
            .collect();
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("counts".to_string(), repr_str_map(&repr_entries));
        ctx.add_finding("log", "日志IOC统计", "", &detail, "info", Some(extra));
    }
    let ordered_names = [
        "Flag", "凭据", "云访问密钥", "私钥", "JWT", "URL", "域名", "邮箱", "MD5", "SHA1",
        "SHA256", "Key 标识",
    ];
    for name in ordered_names {
        let Some(index) = patterns.iter().position(|pattern| pattern.name == name) else {
            continue;
        };
        if hits[index].is_empty() {
            continue;
        }
        let mut entries: Vec<(&String, &IocEntry)> = hit_order[index]
            .iter()
            .map(|value| (value, &hits[index][value]))
            .collect();
        entries.sort_by(|a, b| b.1.count.cmp(&a.1.count));
        entries.truncate(15);
        let rows: Vec<Vec<String>> = entries
            .iter()
            .map(|(value, entry)| {
                vec![
                    (*value).clone(),
                    entry.count.to_string(),
                    entry.line.to_string(),
                    if entry.time.is_empty() {
                        "-".to_string()
                    } else {
                        entry.time.clone()
                    },
                ]
            })
            .collect();
        log_table(
            ctx,
            &format!("IOC · {name}"),
            &["值", "次数", "首次行号", "时间"],
            &rows,
            15,
        );
    }
    let mut public_top = public_counts.clone();
    public_top.sort_by(|a, b| b.1.cmp(&a.1));
    public_top.truncate(20);
    let mut private_top = private_counts.clone();
    private_top.sort_by(|a, b| b.1.cmp(&a.1));
    private_top.truncate(20);
    let mut ip_rows: Vec<Vec<String>> = Vec::new();
    for (value, count) in &public_top {
        ip_rows.push(vec![
            value.clone(),
            count.to_string(),
            if is_public_ip(value) {
                "公网".to_string()
            } else {
                "内网".to_string()
            },
        ]);
    }
    for (value, count) in &private_top {
        ip_rows.push(vec![
            value.clone(),
            count.to_string(),
            if is_public_ip(value) {
                "公网".to_string()
            } else {
                "内网".to_string()
            },
        ]);
    }
    log_table(
        ctx,
        "IP 地址（公网优先）",
        &["IP", "次数", "类型"],
        &ip_rows,
        40,
    );
    ctx.report(
        &format!(
            "IP 统计: 公网 {} 个，内网 {} 个",
            public_counts.len(),
            private_counts.len()
        ),
        "info",
    );
    let mut flagged = 0usize;
    if let Some(flag_index) = patterns.iter().position(|pattern| pattern.name == "Flag") {
        let mut flag_values: Vec<(&String, &IocEntry)> = hit_order[flag_index]
            .iter()
            .map(|value| (value, &hits[flag_index][value]))
            .collect();
        flag_values.sort_by(|a, b| b.1.count.cmp(&a.1.count));
        for (value, item) in flag_values {
            if budget_left(ctx) == 0 {
                break;
            }
            ctx.report(&format!("发现 Flag: {value}"), "good");
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("line".to_string(), item.line.to_string());
            extra.insert("time".to_string(), item.time.clone());
            ctx.add_finding(
                "flag",
                &format!("日志中发现 Flag: {value}"),
                "",
                &clean_cell(&item.raw, 300),
                "good",
                Some(extra),
            );
            flagged += 1;
            if flagged >= MAX_FINDINGS_PER_IOC {
                break;
            }
        }
    }
    let mut written = 0usize;
    for name in ["凭据", "云访问密钥", "私钥", "JWT"] {
        let Some(index) = patterns.iter().position(|pattern| pattern.name == name) else {
            continue;
        };
        for value in &hit_order[index] {
            if written >= MAX_FINDINGS_PER_IOC || budget_left(ctx) == 0 {
                break;
            }
            let item = &hits[index][value];
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("type".to_string(), name.to_string());
            extra.insert("line".to_string(), item.line.to_string());
            extra.insert("time".to_string(), item.time.clone());
            extra.insert("count".to_string(), item.count.to_string());
            let detail = format!(
                "{}；出现 {} 次；第 {} 行",
                clean_cell(value, 120),
                item.count,
                item.line
            );
            ctx.add_finding(
                "credential",
                &format!("日志中发现敏感信息（{name}）"),
                "",
                &detail,
                "warn",
                Some(extra),
            );
            written += 1;
        }
    }
    written = 0;
    for name in ["MD5", "SHA1", "SHA256"] {
        let Some(index) = patterns.iter().position(|pattern| pattern.name == name) else {
            continue;
        };
        for value in &hit_order[index] {
            if written >= MAX_FINDINGS_PER_IOC || budget_left(ctx) == 0 {
                break;
            }
            let item = &hits[index][value];
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("type".to_string(), name.to_string());
            extra.insert("line".to_string(), item.line.to_string());
            ctx.add_finding(
                "hash",
                &format!("日志中发现 {name} 哈希"),
                "",
                &format!("{value}；第 {} 行", item.line),
                "info",
                Some(extra),
            );
            written += 1;
        }
    }
    if !public_counts.is_empty() {
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("public_ips".to_string(), public_counts.len().to_string());
        extra.insert("private_ips".to_string(), private_counts.len().to_string());
        let detail = public_top
            .iter()
            .take(10)
            .map(|(value, _)| value.clone())
            .collect::<Vec<_>>()
            .join("、");
        ctx.add_finding(
            "log",
            &format!("日志中包含 {} 个公网 IP", public_counts.len()),
            "",
            &detail,
            "info",
            Some(extra),
        );
    }
    let mut artifact_rows: Vec<Vec<String>> = Vec::new();
    for (index, pattern) in patterns.iter().enumerate() {
        for value in &hit_order[index] {
            let item = &hits[index][value];
            artifact_rows.push(vec![
                pattern.name.to_string(),
                value.clone(),
                item.count.to_string(),
                item.line.to_string(),
                item.time.clone(),
            ]);
        }
    }
    for (value, count) in &public_counts {
        artifact_rows.push(vec![
            "公网IP".to_string(),
            value.clone(),
            count.to_string(),
            String::new(),
            String::new(),
        ]);
    }
    for (value, count) in &private_counts {
        artifact_rows.push(vec![
            "内网IP".to_string(),
            value.clone(),
            count.to_string(),
            String::new(),
            String::new(),
        ]);
    }
    let csv = write_csv_text(&["类型", "值", "次数", "首次行号", "时间"], &artifact_rows);
    let _ = ctx.write_output_text("log_iocs.csv", &csv);
    ctx.set_progress(100);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_repr_helpers() {
        assert_eq!(py_str_repr("abc"), "'abc'");
        assert_eq!(py_str_repr("a'b"), "\"a'b\"");
        assert_eq!(py_round_str(0.5, 4), "0.5");
        assert_eq!(py_round_str(1.0, 4), "1.0");
        assert_eq!(py_round_str(0.3333333, 4), "0.3333");
        assert_eq!(py_round_int(2.5), 2);
        assert_eq!(py_round_int(3.5), 4);
        assert_eq!(fmt_size(5734), "5.6 KB");
        assert_eq!(fmt_duration(58.0), "58 秒");
        assert_eq!(fmt_duration(125.0), "2 分 5 秒");
    }

    #[test]
    fn ip_classification_matches_python() {
        assert!(!is_public_ip("10.0.0.5"));
        assert!(!is_public_ip("192.168.1.1"));
        assert!(!is_public_ip("172.17.0.3"));
        assert!(!is_public_ip("203.0.113.7"));
        assert!(!is_public_ip("198.51.100.23"));
        assert!(!is_public_ip("192.0.2.1"));
        assert!(!is_public_ip("0.0.0.0"));
        assert!(!is_public_ip("255.255.255.255"));
        assert!(!is_public_ip("224.0.0.1"));
        assert!(is_public_ip("8.8.8.8"));
        assert!(is_public_ip("100.64.0.1"));
        assert!(!is_public_ip("2001:db8::1"));
        assert!(is_public_ip("2001:4860:4860::8888"));
        assert!(!is_public_ip("fc00::1"));
        assert!(!is_public_ip("fe80::1"));
        assert!(!is_public_ip("::1"));
    }

    #[test]
    fn subnet_labels() {
        assert_eq!(subnet_label("10.1.1.5", 24), "10.1.1.0/24");
        assert_eq!(subnet_label("10.1.1.5", 16), "10.1.0.0/16");
        assert_eq!(subnet_label("2001:db8::1", 24), "2001:db8::/64");
        assert_eq!(subnet_label("nope", 24), "");
    }

    #[test]
    fn ip_entities_include_all_extracted_addresses() {
        let log = fnet_core::logfile::parse_text(
            "2026-01-02T03:04:05Z failed connection from 10.0.0.1 to 10.0.0.2\n",
            "x.log",
        );
        let entries = aggregate_with_flags(&log, "ip", &[true], &[false], 24);
        let mut values: Vec<&str> = entries.iter().map(|item| item.value.as_str()).collect();
        values.sort_unstable();
        assert_eq!(values, vec!["10.0.0.1", "10.0.0.2"]);
        assert!(entries.iter().all(|item| item.fail == 1));
    }

    #[test]
    fn aggregate_handles_normalized_dimension_and_source() {
        let log = fnet_core::logfile::parse_text(
            "2026-01-02T03:04:05Z Client IP: 10.0.0.9\n",
            "x.log",
        );
        let entries = aggregate_with_flags(&log, "Client IP", &[false], &[true], 24);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].value, "10.0.0.9");
        assert_eq!(entries[0].success, 1);
        let sshd = fnet_core::logfile::parse_text(
            "Jan  2 03:04:05 host sshd[1]: Failed password for root from 10.0.0.7 port 22 ssh2\n",
            "auth.log",
        );
        let source = aggregate_with_flags(&sshd, "source", &[true], &[false], 24);
        assert_eq!(source.len(), 1);
        assert_eq!(source[0].value, "sshd");
    }

    #[test]
    fn handlers_cover_borrowed_field_stats_rare_values_and_ioc_ips() {
        use fnet_core::config::Config;
        use fnet_core::context::{CancelToken, FeatureContext};
        use fnet_core::logger::NullLog;

        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("sample.log");
        let mut content = String::new();
        for index in 0..50 {
            let user = if index == 0 { "bob" } else { "alice" };
            content.push_str(&format!(
                "2026-01-02T03:04:05Z high=value{index} user={user} ip=10.0.0.1 failed from 8.8.8.8\n"
            ));
        }
        std::fs::write(&log_path, content).unwrap();
        let config = Arc::new(Config::new(Some(dir.path().join("config.ini"))));
        let output_dir = dir.path().join("out");
        std::fs::create_dir_all(&output_dir).unwrap();
        let make_ctx = |pcap: &str| {
            FeatureContext::new(
                config.clone(),
                Arc::new(NullLog),
                None,
                pcap.to_string(),
                serde_json::Map::new(),
                None,
                CancelToken::new(),
                output_dir.clone(),
                "log".to_string(),
            )
        };
        let path = log_path.to_string_lossy().to_string();

        let mut ctx = make_ctx(&path);
        summary(&mut ctx);
        let fields_csv = std::fs::read_to_string(output_dir.join("log_fields.csv")).unwrap();
        assert!(fields_csv.contains("user,50,2,alice,49"), "{fields_csv}");
        assert!(fields_csv.contains("high,50,50,"), "{fields_csv}");

        let mut ctx = make_ctx(&path);
        entities(&mut ctx);
        let entities_csv = std::fs::read_to_string(output_dir.join("log_entities.csv")).unwrap();
        assert!(entities_csv.contains("user,alice,49,"), "{entities_csv}");
        assert!(entities_csv.contains("user,bob,1,"), "{entities_csv}");
        assert!(entities_csv.contains("ip,10.0.0.1,50,"), "{entities_csv}");

        let mut ctx = make_ctx(&path);
        anomalies(&mut ctx);
        let anomalies_csv = std::fs::read_to_string(output_dir.join("log_anomalies.csv")).unwrap();
        assert!(anomalies_csv.contains("低频值,user=bob,1"), "{anomalies_csv}");
        assert!(!anomalies_csv.contains("high="), "{anomalies_csv}");

        let mut ctx = make_ctx(&path);
        iocs(&mut ctx);
        let iocs_csv = std::fs::read_to_string(output_dir.join("log_iocs.csv")).unwrap();
        assert!(iocs_csv.contains("公网IP,8.8.8.8,50"), "{iocs_csv}");
        assert!(iocs_csv.contains("内网IP,10.0.0.1,50"), "{iocs_csv}");
    }

    #[test]
    fn cached_dimensions_and_failed_flags_are_reused() {
        let log = fnet_core::logfile::parse_text(
            "2026-01-02T03:04:05Z user=alice ip=10.0.0.1 failed\n2026-01-02T03:04:06Z user=bob ip=10.0.0.2 ok\n",
            "x.log",
        );
        let dimensions = entity_dimensions(&log);
        assert!(dimensions.contains(&"user".to_string()));
        assert!(dimensions.contains(&"ip".to_string()));
        assert!(dimensions.contains(&"网段".to_string()));
        let cached = log.cached_entity_dimensions(|_| panic!("dimension cache should be reused"));
        assert_eq!(cached, dimensions.as_slice());
        let failed = log.cached_failed_flags(default_failed_flags);
        assert_eq!(failed, &[true, false]);
        let reused = log.cached_failed_flags(|_| panic!("failed flag cache should be reused"));
        assert_eq!(reused, failed);
    }
    #[test]
    fn parallel_bool_map_preserves_order_and_values() {
        let items: Vec<usize> = (0..5000).collect();
        let predicate = |value: &usize| value % 7 == 0 || value % 13 == 0;
        let expected: Vec<bool> = items.iter().map(predicate).collect();
        assert_eq!(parallel_bool_map(&items, 0, predicate), expected);
        assert_eq!(parallel_bool_map(&items, 4000, predicate), expected);
        let empty: Vec<usize> = Vec::new();
        assert!(parallel_bool_map(&empty, 0, predicate).is_empty());
    }

    #[test]
    fn default_failed_flags_parallel_matches_sequential() {
        let mut content = String::new();
        for index in 0..4200usize {
            let tag = match index % 7 {
                0 => "Failed password for root",
                1 => "error connection refused",
                2 => "denied access",
                _ => "ok request completed",
            };
            content.push_str(&format!(
                "2026-01-02T03:04:{:02}Z user=u{} {}\n",
                index % 60,
                index % 11,
                tag
            ));
        }
        let log = fnet_core::logfile::parse_text(&content, "auth.log");
        let pattern = default_fail_re();
        let expected: Vec<bool> = log
            .records
            .iter()
            .map(|record| pattern.is_match(&record.raw))
            .collect();
        assert!(expected.iter().any(|flag| *flag));
        assert!(expected.iter().any(|flag| !*flag));
        assert_eq!(default_failed_flags(&log), expected);
    }

    #[test]
    fn summary_parallel_matches_reference_on_large_log() {
        let mut content = String::new();
        for index in 0..4100usize {
            let user = if index % 2 == 0 { "alice" } else { "bob" };
            let code = index % 3;
            let region = match index % 5 {
                0 => "east",
                1 => "west",
                2 => "north",
                3 => "south",
                _ => "center",
            };
            let second = (index * 7 + 13) % 500;
            content.push_str(&format!(
                "2026-01-02T03:{:02}:{:02}Z user={} code={} region={} source=svc{} level={}\n",
                second / 60,
                second % 60,
                user,
                code,
                region,
                index % 3,
                if index % 11 == 0 { "warn" } else { "info" },
            ));
        }
        let log = fnet_core::logfile::parse_text(&content, "bench.log");
        assert_eq!(log.records.len(), 4100);
        let data = collect_summary_data(&log);
        let (first, last, span) = log.timespan();
        assert_eq!(data.first.map(|item| item.0), Some(first.as_str()));
        assert_eq!(data.last.map(|item| item.0), Some(last.as_str()));
        assert!((data.last.unwrap().1 - data.first.unwrap().1 - span).abs() < 1e-6);
        assert_eq!(data.levels, log.levels_ordered());
        assert_eq!(data.sources, log.sources_ordered());
        assert_eq!(data.fields, log.fields_ref());

        let mut expected_first_source: FxHashMap<&str, &str> = FxHashMap::default();
        for record in &log.records {
            let name = if !record.source.is_empty() {
                record.source.as_str()
            } else {
                record.value_ref(SOURCE_KEYS).unwrap_or("unknown")
            };
            expected_first_source.entry(name).or_insert(record.time.as_str());
        }
        assert_eq!(data.first_source_time, expected_first_source);

        let top_fields: Vec<&str> = log
            .fields_ref()
            .iter()
            .take(40)
            .map(String::as_str)
            .collect();
        let mut expected_rows: Vec<Vec<String>> = Vec::new();
        for name in &top_fields {
            let key = logfile::norm_key(name);
            let mut nonempty = 0usize;
            let mut counts: FxHashMap<&str, (usize, usize)> = FxHashMap::default();
            let mut sequence = 0usize;
            for record in &log.records {
                let Some(value) = record.value_for_key(&key) else {
                    continue;
                };
                nonempty += 1;
                if let Some(entry) = counts.get_mut(value) {
                    entry.0 += 1;
                } else {
                    counts.insert(value, (1, sequence));
                    sequence += 1;
                }
            }
            if nonempty == 0 {
                continue;
            }
            let mut best_value = "";
            let mut best_count = 0usize;
            let mut best_seq = usize::MAX;
            for (value, (count, seq)) in &counts {
                if *count > best_count || (*count == best_count && *seq < best_seq) {
                    best_value = *value;
                    best_count = *count;
                    best_seq = *seq;
                }
            }
            expected_rows.push(vec![
                (*name).to_string(),
                nonempty.to_string(),
                counts.len().to_string(),
                format!("{} ×{}", clean_cell(best_value, 80), best_count),
            ]);
        }
        assert_eq!(data.field_rows, expected_rows);
        let user_row = data
            .field_rows
            .iter()
            .find(|row| row[0] == "user")
            .expect("user field row");
        assert_eq!(user_row[3], "alice ×2050");
    }

    #[test]
    fn buckets_fast_path_matches_reference() {
        fn reference(log: &LogFile, max_buckets: usize) -> Vec<(f64, usize)> {
            let mut stamped = 0usize;
            let mut start = f64::INFINITY;
            let mut end = f64::NEG_INFINITY;
            for record in &log.records {
                let Some(epoch) = record.epoch else { continue };
                stamped += 1;
                if epoch < start {
                    start = epoch;
                }
                if epoch > end {
                    end = epoch;
                }
            }
            if stamped < 2 {
                return Vec::new();
            }
            let span = (end - start).max(0.0);
            let widths = [
                1.0, 5.0, 10.0, 30.0, 60.0, 300.0, 600.0, 900.0, 1800.0, 3600.0, 10800.0,
                21600.0, 43200.0, 86400.0, 604800.0,
            ];
            let width = widths
                .iter()
                .copied()
                .find(|width| span / width <= max_buckets as f64)
                .unwrap_or(widths[widths.len() - 1]);
            let mut counts: std::collections::BTreeMap<i64, usize> =
                std::collections::BTreeMap::new();
            for record in &log.records {
                let Some(epoch) = record.epoch else { continue };
                let index = ((epoch - start) / width).floor() as i64;
                *counts.entry(index).or_insert(0) += 1;
            }
            counts
                .into_iter()
                .map(|(index, count)| (start + index as f64 * width, count))
                .collect()
        }

        let mut content = String::new();
        for index in 0..240usize {
            let second = (index * 13 + (index % 5) * 7) % 1800;
            content.push_str(&format!(
                "2026-01-02T{:02}:{:02}:{:02}Z event {}\n",
                second / 3600,
                (second / 60) % 60,
                second % 60,
                index
            ));
        }
        let log = fnet_core::logfile::parse_text(&content, "timeline.log");
        for max_buckets in [5usize, 60] {
            assert_eq!(buckets(&log, max_buckets), reference(&log, max_buckets));
        }
        let wide = fnet_core::logfile::parse_text(
            "2026-01-02T03:04:05Z old\n2028-06-07T08:09:10Z new\n",
            "wide.log",
        );
        assert_eq!(buckets(&wide, 60), reference(&wide, 60));
        let single = fnet_core::logfile::parse_text("2026-01-02T03:04:05Z only\n", "one.log");
        assert!(buckets(&single, 60).is_empty());
    }

    fn assert_ioc_data_eq(left: &IocData, right: &IocData) {
        assert_eq!(left.hits.len(), right.hits.len());
        for (index, (left_map, right_map)) in left.hits.iter().zip(right.hits.iter()).enumerate() {
            assert_eq!(left_map.len(), right_map.len(), "pattern {index} map len");
            for (value, left_entry) in left_map {
                let right_entry = right_map
                    .get(value)
                    .unwrap_or_else(|| panic!("pattern {index} missing {value}"));
                assert_eq!(left_entry.count, right_entry.count, "pattern {index} {value} count");
                assert_eq!(left_entry.line, right_entry.line, "pattern {index} {value} line");
                assert_eq!(left_entry.time, right_entry.time, "pattern {index} {value} time");
                assert_eq!(left_entry.raw, right_entry.raw, "pattern {index} {value} raw");
            }
            assert_eq!(left.hit_order[index], right.hit_order[index], "pattern {index} order");
        }
        assert_eq!(left.public_counts, right.public_counts);
        assert_eq!(left.private_counts, right.private_counts);
    }

    #[test]
    fn ioc_parallel_matches_sequential() {
        let mut content = String::new();
        for index in 0..1200usize {
            let host = index % 7;
            let line = match index % 5 {
                0 => format!(
                    "2026-01-02T03:04:{:02}Z user=u{} visit http://site{}.example.com/path/{}?q=flag{{v{}}}",
                    index % 60,
                    index % 11,
                    host,
                    index % 9,
                    index % 17
                ),
                1 => format!(
                    "2026-01-02T03:04:{:02}Z login password=secret{} from 8.8.8.{}",
                    index % 60,
                    index % 13,
                    host
                ),
                2 => format!(
                    "2026-01-02T03:04:{:02}Z mail user{}@example{}.com token=abc{}",
                    index % 60,
                    index % 11,
                    host,
                    index % 7
                ),
                3 => format!(
                    "2026-01-02T03:04:{:02}Z key_{:04} ip 10.0.{}.{} failed",
                    index % 60,
                    index % 23,
                    host,
                    index % 19
                ),
                _ => format!(
                    "2026-01-02T03:04:{:02}Z flag{{shared{}}} user=u{} from 192.168.1.{}",
                    index % 60,
                    index % 5,
                    index % 11,
                    host
                ),
            };
            content.push_str(&line);
            content.push('\n');
        }
        let log = fnet_core::logfile::parse_text(&content, "ioc.log");
        assert_eq!(log.records.len(), 1200);
        let cancel = fnet_core::context::CancelToken::new();
        let sequential = collect_ioc_data(&log, &cancel, 1, 0).unwrap();
        let parallel = collect_ioc_data(&log, &cancel, 4, 0).unwrap();
        assert_ioc_data_eq(&parallel, &sequential);
        assert!(sequential.hits.iter().any(|map| !map.is_empty()));
        assert!(!sequential.public_counts.is_empty());
        assert!(!sequential.private_counts.is_empty());
    }

    #[test]
    fn ioc_parallel_cap_and_overflow_redo_match_sequential() {
        let mut content = String::new();
        for index in 0..5200usize {
            content.push_str(&format!(
                "2026-01-02T03:04:05Z marker flag{{u{:05}}} item {}\n",
                index, index
            ));
        }
        let log = fnet_core::logfile::parse_text(&content, "flags.log");
        assert_eq!(log.records.len(), 5200);
        let cancel = fnet_core::context::CancelToken::new();
        let patterns = ioc_patterns();
        let set = ioc_set();
        let sequential = collect_ioc_data(&log, &cancel, 1, 0).unwrap();
        let parallel = collect_ioc_data(&log, &cancel, 4, 0).unwrap();
        assert_ioc_data_eq(&parallel, &sequential);
        let flag_index = patterns
            .iter()
            .position(|pattern| pattern.name == "Flag")
            .unwrap();
        assert_eq!(sequential.hits[flag_index].len(), MAX_IOC_VALUES);
        assert_eq!(sequential.hit_order[flag_index].len(), MAX_IOC_VALUES);
        assert_eq!(sequential.hit_order[flag_index][0], "flag{u00000}");

        let overflow_part = scan_ioc_chunk(&log.records, patterns, set, &cancel);
        assert!(overflow_part.overflow[flag_index]);
        let redone = merge_ioc_parts(vec![overflow_part], &log, patterns, &cancel);
        assert_ioc_data_eq(&redone, &sequential);
    }

    #[test]
    fn first_value_for_keys_prefers_key_order_and_skips_empty() {
        let mut fields = fnet_core::logfile::FieldMap::new();
        fields.insert("src_ip", " 10.0.0.2 ");
        fields.insert("ip", "10.0.0.1");
        let record = LogRecord {
            raw: "x".to_string(),
            fields,
            ..Default::default()
        };
        assert_eq!(
            first_value_for_keys(&record, IP_DIM_KEYS),
            Some("10.0.0.1")
        );

        let mut fields = fnet_core::logfile::FieldMap::new();
        fields.insert("ip", "   ");
        fields.insert("client_ip", " 10.0.0.9 ");
        let record = LogRecord {
            raw: "x".to_string(),
            fields,
            ..Default::default()
        };
        assert_eq!(
            first_value_for_keys(&record, IP_DIM_KEYS),
            Some("10.0.0.9")
        );

        let mut fields = fnet_core::logfile::FieldMap::new();
        fields.insert("remote_ip", "\u{3000}2001:db8::1\u{3000}");
        let record = LogRecord {
            raw: "x".to_string(),
            fields,
            ..Default::default()
        };
        assert_eq!(
            first_value_for_keys(&record, IP_DIM_KEYS),
            Some("2001:db8::1")
        );
        let empty = LogRecord::default();
        assert_eq!(first_value_for_keys(&empty, IP_DIM_KEYS), None);
    }

    #[test]
    fn summary_single_pass_matches_reference_for_duplicate_and_wide_fields() {
        let content = "{\"Foo\":\"x\",\"foo\":\"y\"}\n{\"Foo\":\"z\",\"foo\":\"w\"}\n";
        let log = fnet_core::logfile::parse_text(content, "dup.jsonl");
        let data = collect_summary_data(&log);
        assert_eq!(data.fields, vec!["Foo".to_string(), "foo".to_string()]);
        assert_eq!(data.field_rows.len(), 2);
        assert_eq!(data.field_rows[0][0], "Foo");
        assert_eq!(data.field_rows[0][1], "2");
        assert_eq!(data.field_rows[0][2], "2");
        assert_eq!(data.field_rows[0][3], "y ×1");
        assert_eq!(data.field_rows[1][0], "foo");
        assert_eq!(data.field_rows[1][1], "2");
        assert_eq!(data.field_rows[1][3], "y ×1");

        let mut wide = String::new();
        for line in 0..3usize {
            let mut object = String::from("{");
            for field in 0..45usize {
                if field > 0 {
                    object.push(',');
                }
                object.push_str(&format!("\"f{field:02}\":\"v{line}\""));
            }
            object.push_str("}\n");
            wide.push_str(&object);
        }
        let log = fnet_core::logfile::parse_text(&wide, "wide.jsonl");
        assert_eq!(log.format, "jsonl");
        let data = collect_summary_data(&log);
        assert_eq!(data.fields.len(), 45);
        assert_eq!(data.field_rows.len(), 40);
        assert_eq!(data.field_rows[0][0], "f00");
        assert_eq!(data.field_rows[0][1], "3");
        assert_eq!(data.field_rows[0][2], "3");
        assert_eq!(data.field_rows[0][3], "v0 ×1");
        assert_eq!(data.field_rows[39][0], "f39");
    }

    #[test]
    fn buckets_cache_handles_repeated_and_different_widths() {
        let mut content = String::new();
        for index in 0..240usize {
            let second = (index * 13 + (index % 5) * 7) % 1800;
            content.push_str(&format!(
                "2026-01-02T{:02}:{:02}:{:02}Z event {}\n",
                second / 3600,
                (second / 60) % 60,
                second % 60,
                index
            ));
        }
        let log = fnet_core::logfile::parse_text(&content, "cache.log");
        let first = buckets(&log, 60);
        assert_eq!(buckets(&log, 60), first);
        assert_eq!(buckets(&log, 60), compute_buckets(&log, 60));
        assert_eq!(buckets(&log, 5), compute_buckets(&log, 5));
        assert_eq!(buckets(&log, 60), first);
        let empty = fnet_core::logfile::parse_text("", "empty.log");
        assert!(buckets(&empty, 60).is_empty());
    }

    #[test]
    fn can_match_normalized_key_matches_norm_key_output_shapes() {
        assert!(can_match_normalized_key(""));
        assert!(can_match_normalized_key("client_ip"));
        assert!(can_match_normalized_key("field2"));
        assert!(!can_match_normalized_key("Client_IP"));
        assert!(!can_match_normalized_key("client ip"));
        assert!(!can_match_normalized_key("client.ip"));
        assert!(!can_match_normalized_key("用户名"));
    }

    #[test]
    fn first_value_for_keys_matches_reference_for_all_field_orders() {
        fn reference<'a>(record: &'a LogRecord, keys: &[&str]) -> Option<&'a str> {
            for key in keys {
                if let Some(value) = record.value_for_key(key) {
                    return Some(value);
                }
            }
            None
        }
        let keys = ["ip", "client_ip", "src_ip"];
        let candidates = [
            None,
            Some(""),
            Some("   "),
            Some(" 10.0.0.1 "),
            Some("\u{3000}2001:db8::1\t"),
        ];
        let orders = [
            [0usize, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for order in orders {
            for a in candidates {
                for b in candidates {
                    for c in candidates {
                        let values = [a, b, c];
                        let mut fields = fnet_core::logfile::FieldMap::new();
                        for &index in &order {
                            if let Some(value) = values[index] {
                                fields.insert(keys[index], value);
                            }
                        }
                        let record = LogRecord {
                            raw: "x".to_string(),
                            fields,
                            ..Default::default()
                        };
                        assert_eq!(
                            first_value_for_keys(&record, &keys),
                            reference(&record, &keys),
                            "order={order:?} values={values:?}"
                        );
                    }
                }
            }
        }
    }

    fn reference_summary_field_rows(log: &LogFile) -> (Vec<String>, Vec<Vec<String>>) {
        let mut fields: Vec<String> = Vec::new();
        let mut known_fields: FxHashSet<&str> = FxHashSet::default();
        for record in &log.records {
            for (field_name, _) in record.fields.iter() {
                if known_fields.insert(field_name) {
                    fields.push(field_name.to_string());
                }
            }
        }
        let top_fields: Vec<&str> = fields.iter().take(40).map(String::as_str).collect();
        let mut field_rows: Vec<Vec<String>> = Vec::new();
        if !top_fields.is_empty() {
            let mut key_indices: FxHashMap<String, Vec<usize>> = FxHashMap::default();
            for (index, name) in top_fields.iter().enumerate() {
                key_indices
                    .entry(logfile::norm_key(name))
                    .or_default()
                    .push(index);
            }
            let mut values_per_field: Vec<Vec<&str>> =
                (0..top_fields.len()).map(|_| Vec::new()).collect();
            for record in &log.records {
                for (field_name, raw_value) in record.fields.iter() {
                    let trimmed = raw_value.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some(indices) = key_indices.get(field_name) {
                        for &index in indices {
                            values_per_field[index].push(trimmed);
                        }
                    }
                }
            }
            for (index, values) in values_per_field.into_iter().enumerate() {
                let nonempty = values.len();
                let mut unique: FxHashMap<&str, (u32, u32)> = FxHashMap::default();
                let mut sequence = 0u32;
                for value in values {
                    if let Some(entry) = unique.get_mut(value) {
                        entry.0 += 1;
                    } else {
                        unique.insert(value, (1, sequence));
                        sequence += 1;
                    }
                }
                let mut best_value = "";
                let mut best_count = 0u32;
                let mut best_seq = u32::MAX;
                for (value, (count, seq)) in &unique {
                    if *count > best_count || (*count == best_count && *seq < best_seq) {
                        best_value = *value;
                        best_count = *count;
                        best_seq = *seq;
                    }
                }
                if nonempty == 0 {
                    continue;
                }
                field_rows.push(vec![
                    top_fields[index].to_string(),
                    nonempty.to_string(),
                    unique.len().to_string(),
                    format!("{} ×{}", clean_cell(best_value, 80), best_count),
                ]);
            }
        }
        (fields, field_rows)
    }

    #[test]
    fn summary_single_pass_matches_two_pass_reference() {
        let cases: Vec<(&str, String)> = vec![
            (
                "mixed_case_and_empty",
                "{\"User\":\"alice\",\"user\":\"bob\",\"IP\":\" 10.0.0.1 \",\"note\":\"你好\"}\n\
                 {\"User\":\"\",\"user\":\"carol\",\"IP\":\"\",\"note\":\"  \"}\n\
                 {\"user\":\"dave\",\"IP\":\"10.0.0.2\",\"extra\":\"x\"}\n"
                    .to_string(),
            ),
            (
                "sparse_unicode",
                "{\"client_ip\":\" 10.0.0.1 \",\"msg\":\"登录失败\",\"empty\":\"\"}\n\
                 {\"client_ip\":\"\u{3000}10.0.0.2\",\"msg\":\"ok\",\"nested\":{\"a\":1}}\n"
                    .to_string(),
            ),
        ];
        for (name, content) in cases {
            let log = fnet_core::logfile::parse_text(&content, &format!("{name}.jsonl"));
            let data = collect_summary_data(&log);
            let (fields, rows) = reference_summary_field_rows(&log);
            assert_eq!(data.fields, fields, "{name}");
            assert_eq!(data.field_rows, rows, "{name}");
        }

        for width in [40usize, 41] {
            let mut content = String::new();
            for line in 0..4usize {
                let mut object = String::from("{");
                for field in 0..width {
                    if field > 0 {
                        object.push(',');
                    }
                    let name = if field % 7 == 0 {
                        format!("Field{field}")
                    } else {
                        format!("f{field}")
                    };
                    let value = if (line + field) % 5 == 0 {
                        " ".to_string()
                    } else {
                        format!("v{}_{}", line, field)
                    };
                    object.push_str(&format!("\"{name}\":\"{value}\""));
                }
                object.push_str("}\n");
                content.push_str(&object);
            }
            let log = fnet_core::logfile::parse_text(&content, &format!("w{width}.jsonl"));
            let data = collect_summary_data(&log);
            let (fields, rows) = reference_summary_field_rows(&log);
            assert_eq!(data.fields, fields, "width={width}");
            assert_eq!(data.field_rows, rows, "width={width}");
        }
    }
}
