//! Plain-text log ingestion for Fnet.
//!
//! Mirrors the core of ``fnet/utils/logfile.py``: input classification
//! (capture vs. text log), format detection (Ceph, syslog, sshd, Apache,
//! JSON Lines, CSV/TSV, key:value, plain) and a forgiving record model.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, OnceLock};

use chrono::{DateTime, Datelike, FixedOffset, NaiveDateTime, TimeZone, Utc};
use parking_lot::Mutex;
use regex::Regex;
use serde_json::Value;

pub const PCAP_SUFFIXES: &[&str] = &[".pcap", ".pcapng", ".cap", ".dmp", ".etl"];
pub const LOG_SUFFIXES: &[&str] = &[
    ".log", ".txt", ".out", ".jsonl", ".ndjson", ".json", ".csv", ".tsv",
];
pub const MAX_RECORDS: usize = 200_000;
pub const MAX_LINE: usize = 16_384;
pub const MAX_CSV_FIELDS: usize = 128;

const PCAP_MAGIC: &[&[u8]] = &[
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
];

pub fn format_name(format: &str) -> String {
    match format {
        "ceph" => "Ceph 审计日志",
        "syslog" => "Syslog",
        "sshd" => "SSH 认证日志",
        "apache" => "HTTP 访问日志",
        "jsonl" => "JSON Lines",
        "csv" => "CSV/TSV 表格",
        "kv" => "结构化文本（key: value）",
        "plain" => "纯文本",
        other => other,
    }
    .to_string()
}

/// Classify an input file as ``"pcap"``, ``"log"`` or ``None``.
pub fn classify_input<P: AsRef<Path>>(path: P) -> Option<&'static str> {
    let target = path.as_ref();
    let expanded = crate::paths::expanduser(&target.to_string_lossy());
    let suffix = expanded
        .extension()
        .map(|ext| format!(".{}", ext.to_string_lossy().to_lowercase()))
        .unwrap_or_default();
    if PCAP_SUFFIXES.contains(&suffix.as_str()) {
        return Some("pcap");
    }
    if LOG_SUFFIXES.contains(&suffix.as_str()) {
        return Some("log");
    }
    let head = match fs::File::open(&expanded) {
        Ok(file) => {
            let mut buf = [0u8; 32];
            match file.take(32).read(&mut buf) {
                Ok(read) => buf[..read].to_vec(),
                Err(_) => return None,
            }
        }
        Err(_) => return None,
    };
    if head.is_empty() {
        return None;
    }
    if head.len() >= 4 && PCAP_MAGIC.iter().any(|magic| head.starts_with(magic)) {
        return Some("pcap");
    }
    if !head.contains(&0) {
        if std::str::from_utf8(&head).is_ok() {
            return Some("log");
        }
        return if head.is_ascii() { Some("log") } else { None };
    }
    None
}

pub fn is_log_input<P: AsRef<Path>>(path: P) -> bool {
    classify_input(path) == Some("log")
}

// ---------------------------------------------------------------------------
// Ordered field map
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldMap {
    entries: Vec<(String, String)>,
}

impl FieldMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.entries.iter().any(|(name, _)| name == key)
    }

    pub fn insert(&mut self, key: &str, value: &str) {
        if let Some((_, existing)) = self.entries.iter_mut().find(|(name, _)| name == key) {
            *existing = value.to_string();
        } else {
            self.entries.push((key.to_string(), value.to_string()));
        }
    }

    pub fn setdefault(&mut self, key: &str, value: &str) {
        if !self.contains_key(key) {
            self.entries.push((key.to_string(), value.to_string()));
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn keys(&self) -> Vec<String> {
        self.entries.iter().map(|(k, _)| k.clone()).collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Record model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct LogRecord {
    pub line: usize,
    pub raw: String,
    pub time: String,
    pub epoch: Option<f64>,
    pub level: String,
    pub source: String,
    pub message: String,
    pub fields: FieldMap,
    pub ips: Vec<String>,
}

impl LogRecord {
    /// First non-empty trimmed value for an already-normalised field key.
    pub fn value_for_key(&self, key: &str) -> Option<&str> {
        for (field_name, value) in self.fields.iter() {
            if field_name == key {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed);
                }
            }
        }
        None
    }

    fn lookup_name(&self, name: &str) -> Option<&str> {
        if is_normalized_key(name) {
            self.value_for_key(name)
        } else {
            let key = norm_key(name);
            self.value_for_key(&key)
        }
    }

    /// First non-empty trimmed value among ``names`` (borrowed).
    pub fn value_ref(&self, names: &[&str]) -> Option<&str> {
        for name in names {
            if let Some(value) = self.lookup_name(name) {
                return Some(value);
            }
        }
        None
    }

    /// First non-empty value among ``names`` (case/format tolerant).
    pub fn value(&self, names: &[&str]) -> String {
        self.value_ref(names).map(str::to_string).unwrap_or_default()
    }

    /// Source/component name used by the report (``unknown`` fallback).
    pub fn source_name(&self) -> String {
        if !self.source.is_empty() {
            return self.source.clone();
        }
        let value = self.value(SOURCE_KEYS);
        if value.is_empty() {
            "unknown".to_string()
        } else {
            value
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct LogFile {
    pub path: String,
    pub format: String,
    pub records: Vec<LogRecord>,
    pub total_lines: usize,
    pub skipped: usize,
    pub truncated: bool,
    pub size: u64,
    fields_cache: OnceLock<Vec<String>>,
    failed_cache: OnceLock<Vec<bool>>,
    dimensions_cache: OnceLock<Vec<String>>,
}

impl LogFile {
    pub fn format_name(&self) -> String {
        format_name(&self.format)
    }

    fn compute_fields(&self) -> Vec<String> {
        let mut seen: Vec<String> = Vec::new();
        let mut known: HashSet<&str> = HashSet::new();
        for record in &self.records {
            for (key, _) in record.fields.iter() {
                if known.insert(key) {
                    seen.push(key.to_string());
                }
            }
        }
        seen
    }

    pub fn fields_ref(&self) -> &[String] {
        self.fields_cache.get_or_init(|| self.compute_fields())
    }

    pub fn fields(&self) -> Vec<String> {
        self.fields_ref().to_vec()
    }

    /// Cached failure flags shared between the log feature handlers.
    pub fn cached_failed_flags(&self, compute: impl FnOnce(&Self) -> Vec<bool>) -> &[bool] {
        self.failed_cache.get_or_init(|| compute(self))
    }

    /// Cached entity dimension list shared between the log feature handlers.
    pub fn cached_entity_dimensions(
        &self,
        compute: impl FnOnce(&Self) -> Vec<String>,
    ) -> &[String] {
        self.dimensions_cache.get_or_init(|| compute(self))
    }

    pub fn timespan(&self) -> (String, String, f64) {
        let mut first: Option<&LogRecord> = None;
        let mut last: Option<&LogRecord> = None;
        for record in &self.records {
            let Some(epoch) = record.epoch else { continue };
            match first {
                Some(current) if epoch < current.epoch.unwrap() => first = Some(record),
                None => first = Some(record),
                _ => {}
            }
            match last {
                Some(current) if epoch >= current.epoch.unwrap() => last = Some(record),
                None => last = Some(record),
                _ => {}
            }
        }
        match (first, last) {
            (Some(first), Some(last)) => (
                first.time.clone(),
                last.time.clone(),
                (last.epoch.unwrap() - first.epoch.unwrap()).max(0.0),
            ),
            _ => (String::new(), String::new(), 0.0),
        }
    }

    pub fn levels(&self) -> BTreeMap<String, usize> {
        self.levels_ordered().into_iter().collect()
    }

    /// Level counts in first-seen order (matches Python's dict order).
    pub fn levels_ordered(&self) -> Vec<(String, usize)> {
        let mut counts: Vec<(String, usize)> = Vec::new();
        let mut index: HashMap<&str, usize> = HashMap::new();
        for record in &self.records {
            let name = if record.level.is_empty() {
                "info"
            } else {
                record.level.as_str()
            };
            if let Some(pos) = index.get(name) {
                counts[*pos].1 += 1;
            } else {
                index.insert(name, counts.len());
                counts.push((name.to_string(), 1));
            }
        }
        counts
    }

    pub fn sources(&self) -> BTreeMap<String, usize> {
        self.sources_ordered().into_iter().collect()
    }

    /// Source counts in first-seen order (matches Python's dict order).
    pub fn sources_ordered(&self) -> Vec<(String, usize)> {
        let mut counts: Vec<(String, usize)> = Vec::new();
        let mut index: HashMap<&str, usize> = HashMap::new();
        for record in &self.records {
            let name = if !record.source.is_empty() {
                record.source.as_str()
            } else {
                record.value_ref(SOURCE_KEYS).unwrap_or("unknown")
            };
            if let Some(pos) = index.get(name) {
                counts[*pos].1 += 1;
            } else {
                index.insert(name, counts.len());
                counts.push((name.to_string(), 1));
            }
        }
        counts
    }
}

// ---------------------------------------------------------------------------
// Regexes
// ---------------------------------------------------------------------------

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("valid regex"))
}

fn ipv4_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, r"(?:\d{1,3}\.){3}\d{1,3}")
}

fn ipv6_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, r"(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}")
}

fn iso_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(
        &RE,
        r"^\s*\[?(\d{4}[-/]\d{2}[-/]\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,](\d{1,6}))?(Z|[+-]\d{2}:?\d{2})?\]?",
    )
}

fn epoch_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, r"^\s*\[?(\d{10}(?:\.\d+)?)(?:\]|\s)")
}

fn syslog_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(
        &RE,
        r"^(?:<(?P<pri>\d{1,3})>)?(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^\s:\[\]]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$",
    )
}

fn rfc5424_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(
        &RE,
        r"^<(?P<pri>\d{1,3})>(?P<ver>\d)\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<pid>\S+)\s+(?P<msgid>\S+)\s+(?P<sd>-|\[[^\]]*\])\s*(?P<msg>.*)$",
    )
}

fn apache_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(
        &RE,
        r#"^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?"#,
    )
}

fn ceph_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, r"^\s*\[?\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?\]?\s+ceph:\s*")
}

fn sshd_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(
        &RE,
        r"(?i)(?:Failed|Accepted)\s+(?:password|publickey|keyboard-interactive)|Invalid user|Connection (?:closed|reset)|Disconnected from user",
    )
}

fn ssh_fail_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(
        &RE,
        r"(?i)Failed\s+(?P<method>password|publickey|keyboard-interactive/pam)(?:\s+for\s+(?:invalid user\s+)?(?P<user>\S+))?(?:\s+from\s+(?P<ip>\S+))?(?:\s+port\s+(?P<port>\d+))?",
    )
}

fn ssh_accept_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(
        &RE,
        r"(?i)Accepted\s+(?P<method>password|publickey|keyboard-interactive/pam)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?",
    )
}

fn ssh_invalid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(
        &RE,
        r"(?i)Invalid user\s+(?P<user>\S+)(?:\s+from\s+(?P<ip>\S+))?",
    )
}

fn eq_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(
        &RE,
        r#"([A-Za-z_][A-Za-z0-9_.-]{0,32})=("[^"]*"|'[^']*'|\S+)"#,
    )
}

fn apache_time_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(
        &RE,
        r"^(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2})(?:\s+([+-]\d{4}))?",
    )
}

fn syslog_time_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})")
}

fn generic_source_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, r"^([A-Za-z][\w.-]{0,40})(?:\[\d+\])?:\s+")
}

fn ceph_detect_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(&RE, r"(?:^|\s)ceph:\s")
}

const URL_LABELS: &[&str] = &["http", "https", "ftp", "file", "s3", "hdfs"];

const LEVEL_WORDS: &[(&str, &str)] = &[
    ("fatal", "error"),
    ("critical", "error"),
    ("crit", "error"),
    ("panic", "error"),
    ("emerg", "error"),
    ("alert", "error"),
    ("error", "error"),
    ("err", "error"),
    ("failed", "warn"),
    ("failure", "warn"),
    ("denied", "warn"),
    ("invalid", "warn"),
    ("unauthorized", "warn"),
    ("forbidden", "warn"),
    ("warn", "warn"),
    ("timeout", "warn"),
    ("timed out", "warn"),
    ("debug", "debug"),
    ("trace", "debug"),
];

const TIME_KEYS: &[&str] = &[
    "time", "timestamp", "datetime", "date", "@timestamp", "ts", "event_time", "eventtime",
    "logged_at",
];
const LEVEL_KEYS: &[&str] = &[
    "level", "severity", "loglevel", "log_level", "priority", "levelname",
];
const SOURCE_KEYS: &[&str] = &[
    "logger", "service", "component", "program", "facility", "module", "source", "app",
    "application", "process",
];
const MESSAGE_KEYS: &[&str] = &[
    "message", "msg", "event", "log", "text", "description", "summary",
];
const IP_KEYS: &[&str] = &[
    "client_ip", "src_ip", "source_ip", "remote_ip", "ip", "ip_address", "clientip",
];

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn is_normalized_key(key: &str) -> bool {
    !key.is_empty()
        && !key.starts_with('_')
        && !key.ends_with('_')
        && !key.contains("__")
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// ``"Client IP"`` / ``"ClientID"`` -> ``"client_ip"`` / ``"client_id"``.
pub fn norm_key(label: &str) -> String {
    let mut text = String::new();
    let mut prev_sep = false;
    for ch in label.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() {
                let prev = text.chars().last();
                if matches!(prev, Some(p) if p.is_ascii_lowercase() || p.is_ascii_digit()) {
                    text.push('_');
                }
            }
            text.push(ch);
            prev_sep = false;
        } else if !prev_sep {
            text.push('_');
            prev_sep = true;
        }
    }
    text.trim_matches('_').to_lowercase()
}

fn boundary_ok(text: &str, start: usize, end: usize, is_bad: impl Fn(char) -> bool) -> bool {
    let before = text[..start].chars().next_back();
    let after = text[end..].chars().next();
    !before.map(&is_bad).unwrap_or(false) && !after.map(&is_bad).unwrap_or(false)
}

/// Ordered, de-duplicated IP addresses found in ``text``.
pub fn extract_ips(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    if text.contains('.') {
        for mat in ipv4_re().find_iter(text) {
            let value = mat.as_str();
            if !boundary_ok(text, mat.start(), mat.end(), |ch| ch.is_ascii_digit() || ch == '.') {
                continue;
            }
            if value.parse::<Ipv4Addr>().is_ok() && seen.insert(value) {
                found.push(value.to_string());
            }
        }
    }
    let colon_count = text.bytes().filter(|&b| b == b':').count();
    if colon_count >= 2 && (text.contains("::") || colon_count >= 6) {
        for mat in ipv6_re().find_iter(text) {
            let value = mat.as_str();
            if value.matches(':').count() < 2 {
                continue;
            }
            let bad = |ch: char| ch == ':' || ch.is_ascii_hexdigit();
            if !boundary_ok(text, mat.start(), mat.end(), bad) {
                continue;
            }
            if value.parse::<Ipv6Addr>().is_ok() && seen.insert(value) {
                found.push(value.to_string());
            }
        }
    }
    found
}

fn level_candidates(first: u8) -> &'static [usize] {
    match first {
        b'f' => &[0, 8, 9, 13],
        b'c' => &[1, 2],
        b'p' => &[3],
        b'e' => &[4, 6, 7],
        b'a' => &[5],
        b'd' => &[10, 17],
        b'i' => &[11],
        b'u' => &[12],
        b'w' => &[14],
        b't' => &[15, 16, 18],
        _ => &[],
    }
}

fn level_from_ascii(text: &str) -> Option<&'static str> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut best: Option<usize> = None;
    for (index, &byte) in bytes.iter().enumerate() {
        let lowered = byte.to_ascii_lowercase();
        for &word_index in level_candidates(lowered) {
            let (word, level) = LEVEL_WORDS[word_index];
            let word_bytes = word.as_bytes();
            if index + word_bytes.len() > len {
                continue;
            }
            let matches = bytes[index..index + word_bytes.len()]
                .iter()
                .zip(word_bytes.iter())
                .all(|(&b, &w)| b.to_ascii_lowercase() == w);
            if !matches {
                continue;
            }
            let before_bad = index > 0
                && {
                    let b = bytes[index - 1].to_ascii_lowercase();
                    b.is_ascii_lowercase() || b.is_ascii_digit()
                };
            if before_bad {
                continue;
            }
            let after_index = index + word_bytes.len();
            let after_bad = after_index < len
                && {
                    let b = bytes[after_index].to_ascii_lowercase();
                    b.is_ascii_lowercase() || b.is_ascii_digit()
                };
            if after_bad {
                continue;
            }
            if best.map(|current| word_index < current).unwrap_or(true) {
                best = Some(word_index);
                if word_index == 0 {
                    return Some(level);
                }
            }
        }
    }
    best.map(|index| LEVEL_WORDS[index].1)
}

pub fn level_from_text(text: &str) -> String {
    if text.is_ascii() {
        return level_from_ascii(text).unwrap_or("").to_string();
    }
    let lowered = text.to_lowercase();
    for (word, level) in LEVEL_WORDS {
        let Some(_pos) = lowered.find(word) else {
            continue;
        };
        let mut search_from = 0usize;
        let haystack = lowered.as_str();
        loop {
            let Some(rel) = haystack[search_from..].find(word) else {
                break;
            };
            let start = search_from + rel;
            let end = start + word.len();
            if boundary_ok(haystack, start, end, |ch| ch.is_ascii_lowercase() || ch.is_ascii_digit()) {
                return (*level).to_string();
            }
            search_from = end.max(start + 1);
            if search_from >= haystack.len() {
                break;
            }
        }
    }
    String::new()
}

fn epoch_of_naive(stamp: NaiveDateTime) -> f64 {
    stamp.and_utc().timestamp() as f64 + stamp.and_utc().timestamp_subsec_nanos() as f64 / 1e9
}

fn epoch_of_datetime(stamp: DateTime<FixedOffset>) -> f64 {
    stamp.timestamp() as f64 + stamp.timestamp_subsec_nanos() as f64 / 1e9
}

fn digits_u32(bytes: &[u8], start: usize, len: usize) -> Option<u32> {
    let mut value = 0u32;
    for &byte in &bytes[start..start + len] {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + (byte - b'0') as u32;
    }
    Some(value)
}

fn parse_time_iso_fast(text: &str) -> Option<(String, Option<f64>)> {
    let bytes = text.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    if !(bytes[4] == b'-' || bytes[4] == b'/') || !(bytes[7] == b'-' || bytes[7] == b'/') {
        return None;
    }
    if !(bytes[10] == b'T' || bytes[10] == b' ') || bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let year = digits_u32(bytes, 0, 4)?;
    if year == 0 {
        return None;
    }
    let month = digits_u32(bytes, 5, 2)?;
    let day = digits_u32(bytes, 8, 2)?;
    let hour = digits_u32(bytes, 11, 2)?;
    let minute = digits_u32(bytes, 14, 2)?;
    let second = digits_u32(bytes, 17, 2)?;
    let date = chrono::NaiveDate::from_ymd_opt(year as i32, month, day)?;
    chrono::NaiveTime::from_hms_opt(hour, minute, second)?;
    let mut pos = 19usize;
    let mut nanos = 0u32;
    if pos < bytes.len() && (bytes[pos] == b'.' || bytes[pos] == b',') {
        let start = pos + 1;
        let mut end = start;
        while end < bytes.len() && end - start < 6 && bytes[end].is_ascii_digit() {
            end += 1;
        }
        if end > start {
            let mut value = 0u32;
            for &byte in &bytes[start..end] {
                value = value * 10 + (byte - b'0') as u32;
            }
            let len = (end - start) as u32;
            nanos = value * 10u32.pow(9 - len);
            pos = end;
        }
    }
    let mut offset_secs = 0i64;
    if pos < bytes.len() {
        if bytes[pos] == b'Z' {
            pos += 1;
        } else if bytes[pos] == b'+' || bytes[pos] == b'-' {
            let sign = if bytes[pos] == b'+' { 1i64 } else { -1i64 };
            let mut cursor = pos + 1;
            if cursor + 2 <= bytes.len() {
                if let Some(hours) = digits_u32(bytes, cursor, 2) {
                    cursor += 2;
                    if cursor < bytes.len() && bytes[cursor] == b':' {
                        cursor += 1;
                    }
                    if cursor + 2 <= bytes.len() {
                        if let Some(minutes) = digits_u32(bytes, cursor, 2) {
                            offset_secs = sign * (hours as i64 * 3600 + minutes as i64 * 60);
                            pos = cursor + 2;
                        }
                    }
                }
            }
        }
    }
    let _ = pos;
    let seconds = date
        .and_hms_opt(hour, minute, second)
        .unwrap()
        .and_utc()
        .timestamp()
        - offset_secs;
    let display = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        year, month, day, hour, minute, second
    );
    let epoch = seconds as f64 + nanos as f64 / 1e9;
    Some((display, Some(epoch)))
}

/// Best-effort timestamp parser.  Naive times are interpreted as UTC.
pub fn parse_time(value: &str) -> (String, Option<f64>) {
    let text = value.trim().trim_matches(|ch| ch == '[' || ch == ']');
    if text.is_empty() {
        return (String::new(), None);
    }
    if let Some(result) = parse_time_iso_fast(text) {
        return result;
    }
    parse_time_slow(text)
}

fn parse_time_slow(text: &str) -> (String, Option<f64>) {
    if let Some(caps) = iso_re().captures(text) {
        let date = caps.get(1).unwrap().as_str().replace('/', "-");
        let clock = caps.get(2).unwrap().as_str();
        let fraction = caps.get(3).map(|m| m.as_str().to_string());
        let zone = caps.get(4).map(|m| m.as_str().to_string());
        let mut candidate = format!("{date}T{clock}");
        if let Some(frac) = fraction {
            let padded = format!("{:0<6}", frac);
            candidate.push('.');
            candidate.push_str(&padded[..6.min(padded.len())]);
        }
        if let Some(zone) = zone {
            if zone.eq_ignore_ascii_case("z") {
                candidate.push_str("+00:00");
            } else if zone.len() == 3 {
                candidate.push_str(&zone);
                candidate.push_str(":00");
            } else if zone.len() == 5 {
                candidate.push_str(&zone[..3]);
                candidate.push(':');
                candidate.push_str(&zone[3..]);
            } else {
                candidate.push_str(&zone);
            }
        }
        if candidate.len() > 19 && (candidate.ends_with("00:00") || candidate.contains('+') || candidate.contains('-')) {
            if let Ok(stamp) = DateTime::parse_from_rfc3339(&candidate) {
                return (
                    stamp.format("%Y-%m-%d %H:%M:%S").to_string(),
                    Some(epoch_of_datetime(stamp)),
                );
            }
        }
        if let Ok(stamp) = NaiveDateTime::parse_from_str(&candidate, "%Y-%m-%dT%H:%M:%S%.f") {
            return (
                stamp.format("%Y-%m-%d %H:%M:%S").to_string(),
                Some(epoch_of_naive(stamp)),
            );
        }
        if let Ok(stamp) = DateTime::parse_from_rfc3339(&candidate) {
            return (
                stamp.format("%Y-%m-%d %H:%M:%S").to_string(),
                Some(epoch_of_datetime(stamp)),
            );
        }
        return (format!("{date} {clock}"), None);
    }
    if let Some(caps) = epoch_re().captures(text) {
        let raw = caps.get(1).unwrap().as_str();
        let Ok(value) = raw.parse::<f64>() else {
            return (String::new(), None);
        };
        let secs = value.trunc() as i64;
        let nanos = ((value - value.trunc()) * 1e9) as u32;
        match Utc.timestamp_opt(secs, nanos.min(999_999_999)) {
            chrono::LocalResult::Single(stamp) => {
                return (
                    stamp.format("%Y-%m-%d %H:%M:%S").to_string(),
                    Some(value),
                )
            }
            _ => return (String::new(), None),
        }
    }
    if let Some(caps) = apache_time_re().captures(text)
    {
        let base = caps.get(1).unwrap().as_str();
        let zone = caps.get(2).map(|m| m.as_str());
        if let Some(zone) = zone {
            if let Ok(stamp) = DateTime::parse_from_str(&format!("{base} {zone}"), "%d/%b/%Y:%H:%M:%S %z") {
                return (
                    stamp.format("%Y-%m-%d %H:%M:%S").to_string(),
                    Some(epoch_of_datetime(stamp)),
                );
            }
        } else if let Ok(stamp) = NaiveDateTime::parse_from_str(base, "%d/%b/%Y:%H:%M:%S") {
            return (
                stamp.format("%Y-%m-%d %H:%M:%S").to_string(),
                Some(epoch_of_naive(stamp)),
            );
        }
        return (String::new(), None);
    }
    if let Some(caps) = syslog_time_re().captures(text)
    {
        let mon = caps.get(1).unwrap().as_str();
        let day = caps.get(2).unwrap().as_str();
        let clock = caps.get(3).unwrap().as_str();
        let year = chrono::Local::now().year();
        if let Ok(stamp) = NaiveDateTime::parse_from_str(
            &format!("{mon} {day} {clock} {year}"),
            "%b %d %H:%M:%S %Y",
        ) {
            return (
                stamp.format("%m-%d %H:%M:%S").to_string(),
                Some(epoch_of_naive(stamp)),
            );
        }
        return (String::new(), None);
    }
    (String::new(), None)
}

fn level_from_priority(pri: Option<&str>) -> String {
    let Some(pri) = pri else {
        return String::new();
    };
    let Ok(value) = pri.parse::<i64>() else {
        return String::new();
    };
    match value % 8 {
        0..=3 => "error",
        4 => "warn",
        7 => "debug",
        _ => "info",
    }
    .to_string()
}

fn is_label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'.' | b'/' | b'-')
}

fn is_ws_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn char_len_at(text: &str, pos: usize) -> usize {
    text[pos..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1)
}

fn is_ws_at(text: &str, pos: usize) -> bool {
    let b = text.as_bytes()[pos];
    if b < 0x80 {
        is_ws_byte(b)
    } else {
        text[pos..]
            .chars()
            .next()
            .map(|ch| ch.is_whitespace())
            .unwrap_or(false)
    }
}

fn skip_ws(text: &str, pos: usize) -> usize {
    let len = text.len();
    let mut i = pos;
    while i < len && is_ws_at(text, i) {
        i += char_len_at(text, i);
    }
    i
}

/// Match ``label\s*:`` at ``start`` (which must be an ASCII letter).
/// Returns ``(colon_index, label_end)``; trailing whitespace before the colon
/// belongs to ``\s*``, matching Python's lazy label group.
fn label_colon_at(text: &str, start: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = start;
    let mut trimmed_end = start + 1;
    while i < len {
        let b = bytes[i];
        if b == b':' {
            if trimmed_end > start && trimmed_end - start <= 33 {
                return Some((i, trimmed_end));
            }
            return None;
        }
        if is_label_byte(b) {
            if b != b' ' {
                if (i + 1) - start > 33 {
                    return None;
                }
                trimmed_end = i + 1;
            }
            i += 1;
            continue;
        }
        if is_ws_at(text, i) {
            let mut w = i;
            while w < len && is_ws_at(text, w) {
                w += char_len_at(text, w);
            }
            if w < len && bytes[w] == b':' && trimmed_end > start {
                return Some((w, trimmed_end));
            }
            return None;
        }
        return None;
    }
    None
}

fn match_kv_at<'a>(text: &'a str, start: usize) -> Option<(usize, &'a str, &'a str)> {
    let (colon, label_end) = label_colon_at(text, start)?;
    let len = text.len();
    let bytes = text.as_bytes();
    let value_start = skip_ws(text, colon + 1);
    if value_start >= len {
        return None;
    }
    if matches!(bytes[value_start], b',' | b';' | b'|') {
        return None;
    }
    let mut t = value_start;
    while t < len && !matches!(bytes[t], b',' | b';' | b'|') {
        t += 1;
    }
    if t < len {
        if bytes[t] != b',' {
            return None;
        }
        let next = skip_ws(text, t + 1);
        if next >= len
            || !bytes[next].is_ascii_alphabetic()
            || label_colon_at(text, next).is_none()
        {
            return None;
        }
    }
    let trimmed = text[value_start..t].trim_end();
    let value_end = value_start + trimmed.len();
    Some((value_end, &text[start..label_end], trimmed))
}

fn find_kv_pairs(text: &str) -> Vec<(usize, usize, &str, &str)> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut pairs = Vec::new();
    let mut pos = 0usize;
    while pos < len {
        let mut found_start = None;
        let mut i = pos;
        while i < len {
            let b = bytes[i];
            if b.is_ascii_alphabetic() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
                found_start = Some(i);
                break;
            }
            i += 1;
        }
        let Some(start) = found_start else { break };
        if let Some((value_end, label, value)) = match_kv_at(text, start) {
            pairs.push((start, value_end, label, value));
            pos = if value_end > start { value_end } else { start + 1 };
        } else {
            pos = start + 1;
        }
    }
    pairs
}

fn is_url_label(label: &str) -> bool {
    URL_LABELS
        .iter()
        .any(|item| item.eq_ignore_ascii_case(label))
}

/// Extract ``key: value`` / ``key=value`` pairs and the bare message.
pub fn kv_fields(text: &str) -> (FieldMap, String) {
    let mut fields = FieldMap::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for (start, end, label, value) in find_kv_pairs(text) {
        if value.is_empty() || is_url_label(label) {
            continue;
        }
        let key = norm_key(label);
        if key.is_empty() || key.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if !fields.contains_key(&key) {
            fields.entries.push((key, value.to_string()));
        }
        spans.push((start, end));
    }
    if text.contains('=') {
        for caps in eq_re().captures_iter(text) {
            let whole = caps.get(0).unwrap();
            let start = whole.start();
            if start > 0 && text.as_bytes()[start - 1].is_ascii_alphanumeric() {
                continue;
            }
            let label = caps.get(1).unwrap().as_str().trim();
            let value = caps
                .get(2)
                .unwrap()
                .as_str()
                .trim()
                .trim_matches(|ch| ch == '"' || ch == '\'');
            if value.is_empty() || is_url_label(label) {
                continue;
            }
            let key = norm_key(label);
            if !key.is_empty() && !key.bytes().all(|b| b.is_ascii_digit()) {
                if !fields.contains_key(&key) {
                    fields.entries.push((key, value.to_string()));
                }
                spans.push((start, whole.end()));
            }
        }
    }
    let bare = if spans.is_empty() {
        text.to_string()
    } else {
        let mut ascending = spans.clone();
        ascending.sort_unstable();
        let non_overlapping = ascending.windows(2).all(|pair| pair[0].1 <= pair[1].0);
        if non_overlapping {
            let mut out = String::with_capacity(text.len() + ascending.len());
            let mut cursor = 0usize;
            for (start, end) in &ascending {
                let s = (*start).min(text.len());
                let e = (*end).min(text.len());
                if cursor < s {
                    out.push_str(&text[cursor..s]);
                }
                if s <= e {
                    out.push(' ');
                }
                cursor = e.max(cursor);
            }
            if cursor < text.len() {
                out.push_str(&text[cursor..]);
            }
            out
        } else {
            let mut bare = text.to_string();
            let mut descending = spans.clone();
            descending.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
            for (start, end) in &descending {
                let len = bare.len();
                let s = (*start).min(len);
                let e = (*end).min(len);
                if s <= e {
                    let mut next = String::with_capacity(len - (e - s) + 1);
                    next.push_str(&bare[..s]);
                    next.push(' ');
                    next.push_str(&bare[e..]);
                    bare = next;
                }
            }
            bare
        }
    };
    let mut message = String::new();
    for part in bare.split(|ch| matches!(ch, ',' | ';' | '|')) {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            if !message.is_empty() {
                message.push_str(", ");
            }
            message.push_str(trimmed);
        }
    }
    (fields, message)
}

fn finish(mut record: LogRecord, message: String) -> LogRecord {
    if record.raw.len() > MAX_LINE && record.raw.chars().count() > MAX_LINE {
        record.raw = record.raw.chars().take(MAX_LINE).collect();
    }
    if record.message.is_empty() {
        if message.is_empty() {
            let trimmed = record.raw.trim();
            record.message = if trimmed.len() == record.raw.len() {
                record.raw.clone()
            } else {
                trimmed.to_string()
            };
        } else {
            let trimmed = message.trim();
            record.message = if trimmed.len() == message.len() {
                message
            } else {
                trimmed.to_string()
            };
        }
    }
    if record.level.is_empty() {
        record.level = level_from_text(&record.raw);
    }
    if record.time.is_empty() {
        let matched = iso_re()
            .find(&record.raw)
            .or_else(|| epoch_re().find(&record.raw));
        if let Some(mat) = matched {
            let (time, epoch) = parse_time(mat.as_str());
            record.time = time;
            record.epoch = epoch;
        }
    }
    record.ips = extract_ips(&record.raw);
    record
}

// ---------------------------------------------------------------------------
// Format-specific parsers
// ---------------------------------------------------------------------------

fn iso_prefix_end(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len()
        && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
    {
        pos += 1;
    }
    if pos < bytes.len() && bytes[pos] == b'[' {
        pos += 1;
    }
    if pos + 19 > bytes.len() {
        return None;
    }
    let b = &bytes[pos..];
    if !(b[4] == b'-' || b[4] == b'/') || !(b[7] == b'-' || b[7] == b'/') {
        return None;
    }
    if !(b[10] == b'T' || b[10] == b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    for &index in &[0usize, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18] {
        if !b[index].is_ascii_digit() {
            return None;
        }
    }
    let mut end = pos + 19;
    if end < bytes.len() && (bytes[end] == b'.' || bytes[end] == b',') {
        let start = end + 1;
        let mut cursor = start;
        while cursor < bytes.len() && cursor - start < 6 && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }
        if cursor > start {
            end = cursor;
        }
    }
    if end < bytes.len() {
        if bytes[end] == b'Z' {
            end += 1;
        } else if bytes[end] == b'+' || bytes[end] == b'-' {
            let mut cursor = end + 1;
            if cursor + 2 <= bytes.len()
                && bytes[cursor].is_ascii_digit()
                && bytes[cursor + 1].is_ascii_digit()
            {
                cursor += 2;
                if cursor < bytes.len() && bytes[cursor] == b':' {
                    cursor += 1;
                }
                if cursor + 2 <= bytes.len()
                    && bytes[cursor].is_ascii_digit()
                    && bytes[cursor + 1].is_ascii_digit()
                {
                    end = cursor + 2;
                }
            }
        }
    }
    if end < bytes.len() && bytes[end] == b']' {
        end += 1;
    }
    Some(end)
}

fn find_iso_match(line: &str) -> Option<(usize, String, Option<f64>)> {
    if let Some(end) = iso_prefix_end(line) {
        let (time, epoch) = parse_time(&line[..end]);
        return Some((end, time, epoch));
    }
    let matched = iso_re().find(line)?;
    let (time, epoch) = parse_time(matched.as_str());
    Some((matched.end(), time, epoch))
}

fn find_time_match(line: &str) -> Option<(usize, String, Option<f64>)> {
    if let Some(found) = find_iso_match(line) {
        return Some(found);
    }
    let matched = epoch_re().find(line)?;
    let (time, epoch) = parse_time(matched.as_str());
    Some((matched.end(), time, epoch))
}

fn slice_after_time<'a>(line: &'a str, time_end: Option<usize>) -> &'a str {
    let rest = match time_end {
        Some(end) if end <= line.len() => &line[end..],
        _ => line,
    };
    rest.trim()
}

fn push_default(fields: &mut FieldMap, key: &str, value: &str) {
    if !fields.contains_key(key) {
        fields.entries.push((key.to_string(), value.to_string()));
    }
}

fn parse_ceph(raw: String, lineno: usize) -> LogRecord {
    let line = raw.as_str();
    let (time_end, time_text, epoch) = match find_iso_match(line) {
        Some((end, time, epoch)) => (Some(end), time, epoch),
        None => (None, String::new(), None),
    };
    let mut body = slice_after_time(line, time_end);
    if let Some(rest) = body.strip_prefix("ceph:") {
        body = rest.trim_start();
    }
    let (mut fields, bare) = kv_fields(body);
    if !bare.is_empty() {
        fields.setdefault("event", &bare);
    }
    let message = if bare.is_empty() {
        body.to_string()
    } else {
        bare
    };
    if let Some(value) = fields.get("client_ip").map(str::to_string) {
        push_default(&mut fields, "ip", &value);
    }
    if let Some(value) = fields.get("client_id").map(str::to_string) {
        push_default(&mut fields, "user", &value);
    }
    let record = LogRecord {
        line: lineno,
        raw,
        time: time_text,
        epoch,
        level: String::new(),
        source: "ceph".into(),
        message: String::new(),
        fields,
        ips: Vec::new(),
    };
    finish(record, message)
}

fn parse_generic(raw: String, lineno: usize) -> LogRecord {
    let line = raw.as_str();
    let (time_end, time_text, epoch) = match find_time_match(line) {
        Some((end, time, epoch)) => (Some(end), time, epoch),
        None => (None, String::new(), None),
    };
    let mut body = slice_after_time(line, time_end);
    let mut source = String::new();
    if let Some(caps) = generic_source_re().captures(body) {
        source = caps.get(1).unwrap().as_str().to_string();
        body = &body[caps.get(0).unwrap().end()..];
    }
    let (fields, bare) = kv_fields(body);
    let message = if bare.is_empty() {
        body.to_string()
    } else {
        bare
    };
    let record = LogRecord {
        line: lineno,
        raw,
        time: time_text,
        epoch,
        level: String::new(),
        source,
        message: String::new(),
        fields,
        ips: Vec::new(),
    };
    finish(record, message)
}

fn parse_syslog(raw: String, lineno: usize) -> LogRecord {
    let line = raw.as_str();
    if let Some(caps) = rfc5424_re().captures(line) {
        let ts = caps.name("ts").map(|m| m.as_str()).unwrap_or("");
        let (time_text, epoch) = parse_time(ts);
        let host = caps.name("host").map(|m| m.as_str()).unwrap_or("");
        let app = caps.name("app").map(|m| m.as_str()).unwrap_or("");
        let pid = caps.name("pid").map(|m| m.as_str()).unwrap_or("");
        let msgid = caps.name("msgid").map(|m| m.as_str()).unwrap_or("");
        let mut fields = FieldMap::new();
        for (key, value) in [("host", host), ("program", app), ("pid", pid), ("msgid", msgid)] {
            if !value.is_empty() && value != "-" {
                fields.insert(key, value);
            }
        }
        let message = caps.name("msg").map(|m| m.as_str()).unwrap_or("").trim().to_string();
        let level = level_from_priority(caps.name("pri").map(|m| m.as_str()));
        let source = if app != "-" { app.to_string() } else { String::new() };
        let record = LogRecord {
            line: lineno,
            raw,
            time: time_text,
            epoch,
            level,
            source,
            message: String::new(),
            fields,
            ips: Vec::new(),
        };
        return finish(record, message);
    }
    let Some(caps) = syslog_re().captures(line) else {
        return parse_generic(raw, lineno);
    };
    let mon = caps.name("mon").map(|m| m.as_str()).unwrap_or("");
    let day = caps.name("day").map(|m| m.as_str()).unwrap_or("");
    let hms = caps.name("hms").map(|m| m.as_str()).unwrap_or("");
    let (time_text, epoch) = parse_time(&format!("{mon} {day} {hms}"));
    let host = caps.name("host").map(|m| m.as_str()).unwrap_or("");
    let proc_name = caps.name("proc").map(|m| m.as_str()).unwrap_or("");
    let pid = caps.name("pid").map(|m| m.as_str()).unwrap_or("");
    let mut fields = FieldMap::new();
    if !host.is_empty() {
        fields.insert("host", host);
    }
    if !proc_name.is_empty() {
        fields.insert("program", proc_name);
    }
    if !pid.is_empty() {
        fields.insert("pid", pid);
    }
    let message = caps.name("msg").map(|m| m.as_str()).unwrap_or("").trim().to_string();
    let source = proc_name.to_string();
    let level = level_from_priority(caps.name("pri").map(|m| m.as_str()));
    let record = LogRecord {
        line: lineno,
        raw,
        time: time_text,
        epoch,
        level,
        source,
        message: String::new(),
        fields,
        ips: Vec::new(),
    };
    finish(record, message)
}

fn parse_sshd(raw: String, lineno: usize) -> LogRecord {
    let mut record = parse_syslog(raw, lineno);
    let message = std::mem::take(&mut record.message);
    let failed = ssh_fail_re().captures(&message);
    let accepted = ssh_accept_re().captures(&message);
    let invalid = ssh_invalid_re().captures(&message);
    if let Some(caps) = failed.as_ref().or(accepted.as_ref()).or(invalid.as_ref()) {
        for key in ["user", "ip", "port", "method"] {
            if let Some(value) = caps.name(key) {
                let text = value.as_str();
                if !text.is_empty() {
                    record.fields.setdefault(key, text);
                }
            }
        }
    }
    if failed.is_some() {
        record.fields.setdefault("auth_result", "failed");
        record.level = "warn".into();
    } else if accepted.is_some() {
        record.fields.setdefault("auth_result", "accepted");
        record.level = "good".into();
    } else if invalid.is_some() {
        record.fields.setdefault("auth_result", "invalid_user");
        record.level = "warn".into();
    }
    if record.source.is_empty() {
        record.source = "sshd".into();
    }
    record.message = message;
    record
}

fn parse_apache(raw: String, lineno: usize) -> LogRecord {
    let line = raw.as_str();
    let Some(caps) = apache_re().captures(line) else {
        return parse_generic(raw, lineno);
    };
    let time_raw = caps.name("time").map(|m| m.as_str()).unwrap_or("");
    let (time_text, epoch) = parse_time(time_raw);
    let request = caps.name("request").map(|m| m.as_str()).unwrap_or("");
    let parts: Vec<&str> = request.split_whitespace().collect();
    let method = parts.first().copied().unwrap_or("");
    let path = parts.get(1).copied().unwrap_or("");
    let protocol = parts.get(2).copied().unwrap_or("");
    let ip = caps.name("ip").map(|m| m.as_str()).unwrap_or("");
    let user = caps.name("user").map(|m| m.as_str()).unwrap_or("");
    let status = caps.name("status").map(|m| m.as_str()).unwrap_or("");
    let bytes = caps.name("bytes").map(|m| m.as_str()).unwrap_or("");
    let referer = caps.name("referer").map(|m| m.as_str()).unwrap_or("");
    let agent = caps.name("agent").map(|m| m.as_str()).unwrap_or("");
    let mut fields = FieldMap::new();
    for (key, value) in [
        ("ip", ip),
        ("user", user),
        ("method", method),
        ("path", path),
        ("protocol", protocol),
        ("status", status),
        ("bytes", bytes),
        ("referer", referer),
        ("user_agent", agent),
    ] {
        if !value.is_empty() && value != "-" {
            fields.insert(key, value);
        }
    }
    let status_code: u16 = status.parse().unwrap_or(0);
    let level = if status_code >= 500 {
        "error"
    } else if status_code >= 400 {
        "warn"
    } else {
        "info"
    };
    let message = if request.is_empty() {
        line.to_string()
    } else {
        request.to_string()
    };
    if let Some(value) = fields.get("ip").map(str::to_string) {
        push_default(&mut fields, "client_ip", &value);
    }
    let record = LogRecord {
        line: lineno,
        raw,
        time: time_text,
        epoch,
        level: level.into(),
        source: "http".into(),
        message: String::new(),
        fields,
        ips: Vec::new(),
    };
    finish(record, message)
}

fn flatten_json(value: &Value, prefix: &str, out: &mut FieldMap, depth: usize) {
    if depth > 6 || out.len() >= MAX_CSV_FIELDS {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                let name = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                flatten_json(item, &name, out, depth + 1);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().take(50).enumerate() {
                let name = if prefix.is_empty() {
                    index.to_string()
                } else {
                    format!("{prefix}.{index}")
                };
                flatten_json(item, &name, out, depth + 1);
            }
        }
        Value::Null => {}
        Value::String(text) => out.insert(prefix, text),
        Value::Bool(flag) => out.insert(prefix, if *flag { "True" } else { "False" }),
        Value::Number(number) => out.insert(prefix, &number.to_string()),
    }
}

fn pick_field(fields: &FieldMap, keys: &[&str]) -> String {
    let mut lowered: HashMap<String, String> = HashMap::new();
    for (key, value) in fields.iter() {
        lowered.insert(key.to_lowercase(), value.to_string());
    }
    for name in keys {
        if let Some(value) = lowered.get(&name.to_lowercase()) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

fn parse_jsonl(raw: String, lineno: usize) -> Option<LogRecord> {
    let value: Value = serde_json::from_str(raw.as_str()).ok()?;
    let object = value.as_object()?;
    let mut fields = FieldMap::new();
    flatten_json(&Value::Object(object.clone()), "", &mut fields, 0);
    let (time_text, epoch) = parse_time(&pick_field(&fields, TIME_KEYS));
    let mut level = pick_field(&fields, LEVEL_KEYS).to_lowercase();
    if !matches!(level.as_str(), "debug" | "info" | "good" | "warn" | "error") {
        level = level_from_text(&pick_field(&fields, LEVEL_KEYS));
    }
    let source = pick_field(&fields, SOURCE_KEYS);
    let mut message = pick_field(&fields, MESSAGE_KEYS);
    if message.is_empty() {
        message = raw.clone();
    }
    let record = LogRecord {
        line: lineno,
        raw,
        time: time_text,
        epoch,
        level,
        source,
        message: String::new(),
        fields,
        ips: Vec::new(),
    };
    Some(finish(record, message))
}

fn parse_csv_row(fields: FieldMap, raw: String, lineno: usize) -> LogRecord {
    let (time_text, epoch) = parse_time(&pick_field(&fields, TIME_KEYS));
    let mut level = pick_field(&fields, LEVEL_KEYS).to_lowercase();
    if !matches!(level.as_str(), "debug" | "info" | "good" | "warn" | "error") {
        level = level_from_text(&pick_field(&fields, LEVEL_KEYS));
    }
    let mut message = pick_field(&fields, MESSAGE_KEYS);
    if message.is_empty() {
        message = raw.clone();
    }
    let mut record = LogRecord {
        line: lineno,
        raw,
        time: time_text,
        epoch,
        level,
        source: pick_field(&fields, SOURCE_KEYS),
        message: String::new(),
        fields,
        ips: Vec::new(),
    };
    if record
        .fields
        .get("ip")
        .map(|value| value.is_empty())
        .unwrap_or(true)
    {
        let lowered: Vec<(String, String)> = record
            .fields
            .iter()
            .map(|(k, _)| (k.to_lowercase(), k.to_string()))
            .collect();
        for key in IP_KEYS {
            if let Some((_, actual)) = lowered.iter().find(|(lower, _)| lower == key) {
                if let Some(value) = record.fields.get(actual).map(str::to_string) {
                    if !value.is_empty() {
                        record.fields.setdefault("ip", &value);
                        break;
                    }
                }
            }
        }
    }
    finish(record, message)
}

// ---------------------------------------------------------------------------
// Detection + entry points
// ---------------------------------------------------------------------------

/// Sniff a log format from its first lines (suffix hints included).
pub fn detect_format(lines: &[String], name: &str) -> String {
    let sample: Vec<String> = lines
        .iter()
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect();
    if sample.is_empty() {
        return "plain".into();
    }
    let suffix = Path::new(name)
        .extension()
        .map(|ext| format!(".{}", ext.to_string_lossy().to_lowercase()))
        .unwrap_or_default();
    let first = &sample[0];
    if first.starts_with('{') {
        for line in sample.iter().take(20) {
            if !line.starts_with('{') {
                continue;
            }
            if let Ok(value) = serde_json::from_str::<Value>(line) {
                if value.is_object() {
                    return "jsonl".into();
                }
            }
        }
    }
    if suffix == ".csv" || suffix == ".tsv" {
        return "csv".into();
    }
    if ceph_re().is_match(first) || ceph_detect_re().is_match(first) {
        return "ceph".into();
    }
    if apache_re().is_match(first) {
        return "apache".into();
    }
    if sample.iter().take(200).any(|line| sshd_re().is_match(line)) {
        return "sshd".into();
    }
    if syslog_re().is_match(first) || rfc5424_re().is_match(first) {
        return "syslog".into();
    }
    let mut hits = 0usize;
    let mut inspected = 0usize;
    for line in sample.iter().take(200) {
        inspected += 1;
        if iso_re().is_match(line) && !find_kv_pairs(line).is_empty() {
            hits += 1;
        }
    }
    if inspected > 0 && hits >= (inspected / 2).max(1) {
        return "kv".into();
    }
    "plain".into()
}

fn csv_split_line(line: &str, delimiter: char) -> Option<Vec<String>> {
    let mut cells = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    let mut started_quoted = false;
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current.push(ch);
            }
        } else if ch == '"' && current.is_empty() && !started_quoted {
            in_quotes = true;
            started_quoted = true;
        } else if ch == delimiter {
            cells.push(std::mem::take(&mut current));
            started_quoted = false;
        } else {
            current.push(ch);
        }
    }
    cells.push(current);
    Some(cells)
}

fn csv_header(line: &str, delimiter: char) -> Vec<String> {
    let row = csv_split_line(line, delimiter).unwrap_or_else(|| {
        line.split(delimiter).map(str::to_string).collect()
    });
    let mut names: Vec<String> = Vec::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for (index, cell) in row.iter().take(MAX_CSV_FIELDS).enumerate() {
        let base = norm_key(cell);
        let name = if base.is_empty() {
            format!("col_{}", index + 1)
        } else {
            base
        };
        let count = seen.get(&name).copied().unwrap_or(0);
        seen.insert(name.clone(), count + 1);
        if count == 0 {
            names.push(name);
        } else {
            names.push(format!("{}_{}", name, count + 1));
        }
    }
    names
}

fn csv_row(line: &str, header: &[String], delimiter: char) -> Option<FieldMap> {
    let row = csv_split_line(line, delimiter)?;
    if row.is_empty() || row.iter().all(|cell| cell.trim().is_empty()) {
        return None;
    }
    let mut fields = FieldMap::new();
    for (index, cell) in row.iter().take(MAX_CSV_FIELDS).enumerate() {
        let key = header
            .get(index)
            .cloned()
            .unwrap_or_else(|| format!("col_{}", index + 1));
        fields.insert(&key, cell.trim());
    }
    Some(fields)
}

fn clean_line_in_place(raw: &mut String) {
    while raw.starts_with('\u{feff}') {
        raw.drain(..'\u{feff}'.len_utf8());
    }
    while raw.ends_with('\u{feff}') {
        raw.pop();
    }
    while raw.ends_with('\r') || raw.ends_with('\n') {
        raw.pop();
    }
}

fn parse_lines(
    lines: Vec<String>,
    name: &str,
    fmt: &str,
    size: u64,
    limit: usize,
    mut truncated: bool,
) -> LogFile {
    let total_lines = lines.len();
    let mut records: Vec<LogRecord> = Vec::new();
    let mut skipped = 0usize;
    let mut header: Option<Vec<String>> = None;
    let delimiter = if Path::new(name)
        .extension()
        .map(|ext| ext.to_string_lossy().to_lowercase() == "tsv")
        .unwrap_or(false)
    {
        '\t'
    } else {
        ','
    };
    for (index, mut raw) in lines.into_iter().enumerate() {
        if records.len() >= limit {
            truncated = true;
            break;
        }
        clean_line_in_place(&mut raw);
        let line = raw.as_str();
        if line.trim().is_empty() {
            skipped += 1;
            continue;
        }
        let lineno = index + 1;
        if fmt == "csv" {
            if header.is_none() {
                header = Some(csv_header(line, delimiter));
                continue;
            }
            let Some(fields) = csv_row(line, header.as_ref().unwrap(), delimiter) else {
                skipped += 1;
                continue;
            };
            records.push(parse_csv_row(fields, raw, lineno));
            continue;
        }
        if fmt == "jsonl" {
            match parse_jsonl(raw, lineno) {
                Some(record) => records.push(record),
                None => skipped += 1,
            }
            continue;
        }
        let record = match fmt {
            "ceph" => parse_ceph(raw, lineno),
            "syslog" => parse_syslog(raw, lineno),
            "sshd" => parse_sshd(raw, lineno),
            "apache" => parse_apache(raw, lineno),
            _ => parse_generic(raw, lineno),
        };
        records.push(record);
    }
    LogFile {
        path: name.to_string(),
        format: fmt.to_string(),
        records,
        total_lines,
        skipped,
        truncated,
        size,
        ..Default::default()
    }
}

/// Parse a log held in memory.
pub fn parse_text(text: &str, name: &str) -> LogFile {
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    let fmt = detect_format(&lines[..lines.len().min(200)], name);
    parse_lines(lines, name, &fmt, text.len() as u64, MAX_RECORDS, false)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheKey {
    path: String,
    mtime_ns: i128,
    size: u64,
    ctime_ns: i128,
    limit: usize,
}

struct CacheEntry {
    key: CacheKey,
    log: Arc<LogFile>,
}

fn parse_cache() -> &'static Mutex<Vec<CacheEntry>> {
    static CACHE: OnceLock<Mutex<Vec<CacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

fn file_meta_key(meta: &fs::Metadata) -> (i128, u64, i128) {
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_nanos() as i128)
        .unwrap_or(0);
    #[cfg(unix)]
    let ctime_ns = {
        use std::os::unix::fs::MetadataExt;
        meta.ctime() as i128 * 1_000_000_000 + meta.ctime_nsec() as i128
    };
    #[cfg(not(unix))]
    let ctime_ns = meta
        .created()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_nanos() as i128)
        .unwrap_or(0);
    (mtime_ns, meta.len(), ctime_ns)
}

/// Parse a log file from disk, sharing the parsed result through a
/// process-level LRU cache (keyed by path + mtime + size + ctime + limit).
///
/// The cached ``LogFile`` is immutable and handed out as an ``Arc`` so the
/// five log handlers of one job never re-parse a large file.
pub fn parse_path_shared<P: AsRef<Path>>(path: P, limit: usize) -> Arc<LogFile> {
    let expanded_path = crate::paths::expanduser(&path.as_ref().to_string_lossy());
    let expanded = expanded_path.to_string_lossy().to_string();
    let meta = match fs::metadata(&expanded_path) {
        Ok(meta) => meta,
        Err(_) => {
            return Arc::new(LogFile {
                path: expanded,
                format: "plain".into(),
                ..Default::default()
            })
        }
    };
    let limit = limit.max(1);
    let (mtime_ns, size, ctime_ns) = file_meta_key(&meta);
    let key = CacheKey {
        path: expanded.clone(),
        mtime_ns,
        size,
        ctime_ns,
        limit,
    };
    {
        let cache = parse_cache().lock();
        if let Some(entry) = cache.iter().find(|entry| entry.key == key) {
            return entry.log.clone();
        }
    }
    let file = match fs::File::open(&expanded_path) {
        Ok(file) => file,
        Err(_) => {
            return Arc::new(LogFile {
                path: expanded,
                format: "plain".into(),
                size: meta.len(),
                ..Default::default()
            })
        }
    };
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut lines: Vec<String> = Vec::new();
    let mut head: Vec<String> = Vec::new();
    let mut truncated = false;
    let mut buffer: Vec<u8> = Vec::new();
    let mut index = 0usize;
    loop {
        buffer.clear();
        let read = match reader.read_until(b'\n', &mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(_) => break,
        };
        let mut slice = &buffer[..read];
        if slice.last() == Some(&b'\n') {
            slice = &slice[..slice.len() - 1];
        }
        let lossy;
        let line: &str = match std::str::from_utf8(slice) {
            Ok(text) => text.trim_end_matches('\r'),
            Err(_) => {
                lossy = String::from_utf8_lossy(slice);
                lossy.trim_end_matches('\r')
            }
        };
        if head.len() < 200 && !line.trim().is_empty() {
            head.push(line.to_string());
        }
        if index < limit {
            lines.push(line.to_string());
        } else {
            truncated = true;
            if head.len() >= 200 {
                break;
            }
        }
        index += 1;
    }
    let fmt = detect_format(&head, &expanded);
    let log = Arc::new(parse_lines(
        lines,
        &expanded,
        &fmt,
        meta.len(),
        limit,
        truncated,
    ));
    {
        let mut cache = parse_cache().lock();
        if let Some(entry) = cache.iter_mut().find(|entry| entry.key == key) {
            entry.log = log.clone();
        } else {
            cache.insert(
                0,
                CacheEntry {
                    key,
                    log: log.clone(),
                },
            );
            cache.truncate(8);
        }
    }
    log
}

/// Parse a log file from disk (capped at ``limit`` records).
///
/// Returns an owned, independent ``LogFile`` (mutating it never leaks into
/// the shared parse cache), matching Python's ``parse_path`` isolation.
pub fn parse_path<P: AsRef<Path>>(path: P, limit: usize) -> LogFile {
    (*parse_path_shared(path, limit)).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_input_by_suffix_and_magic() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("a.pcap");
        fs::write(&pcap, b"\xd4\xc3\xb2\xa1rest").unwrap();
        assert_eq!(classify_input(&pcap), Some("pcap"));
        let log = dir.path().join("a.log");
        fs::write(&log, "hello\n").unwrap();
        assert_eq!(classify_input(&log), Some("log"));
        let unknown = dir.path().join("a.bin");
        fs::write(&unknown, b"\xd4\xc3\xb2\xa1rest").unwrap();
        assert_eq!(classify_input(&unknown), Some("pcap"));
        let text = dir.path().join("b.dat");
        fs::write(&text, b"plain text").unwrap();
        assert_eq!(classify_input(&text), Some("log"));
        let bin = dir.path().join("c.dat");
        fs::write(&bin, b"\x00\x01\x02\x03").unwrap();
        assert_eq!(classify_input(&bin), None);
        assert_eq!(classify_input(dir.path().join("missing.pcap")), Some("pcap"));
        assert_eq!(classify_input(dir.path().join("missing.bin")), None);
    }

    #[test]
    fn norm_key_and_ips_match_python() {
        assert_eq!(norm_key("Client IP"), "client_ip");
        assert_eq!(norm_key("ClientID"), "client_id");
        assert_eq!(norm_key("  @timestamp "), "timestamp");
        assert_eq!(norm_key("user-agent"), "user_agent");
        let ips = extract_ips("from 10.0.0.1 to 10.0.0.2 and 2001:db8::1");
        assert_eq!(ips, vec!["10.0.0.1", "10.0.0.2", "2001:db8::1"]);
        assert!(extract_ips("999.1.1.1").is_empty());
    }

    #[test]
    fn level_and_time_helpers() {
        assert_eq!(level_from_text("Failed password for root"), "warn");
        assert_eq!(level_from_text("ERROR something"), "error");
        assert_eq!(level_from_text("debug trace"), "debug");
        assert_eq!(level_from_text("all good"), "");
        let (display, epoch) = parse_time("2026-01-02T03:04:05.123456Z");
        assert_eq!(display, "2026-01-02 03:04:05");
        assert!(epoch.is_some());
        let (display, epoch) = parse_time("1767323045");
        assert_eq!(display, "");
        assert_eq!(epoch, None);
        let (display, epoch) = parse_time("1767323045 x");
        assert_eq!(display, "2026-01-02 03:04:05");
        assert_eq!(epoch, Some(1767323045.0));
        let (display, _) = parse_time("10/Oct/2000:13:55:36 -0700");
        assert_eq!(display, "2000-10-10 13:55:36");
        let (display, _) = parse_time("Jan  2 03:04:05");
        assert_eq!(display, "01-02 03:04:05");
    }

    #[test]
    fn parses_jsonl_and_csv() {
        let jsonl = "{\"time\":\"2026-01-02T03:04:05Z\",\"level\":\"error\",\"message\":\"boom\",\"client_ip\":\"10.0.0.5\"}\n{\"message\":\"ok\"}\nnot-json\n";
        let log = parse_text(jsonl, "a.jsonl");
        assert_eq!(log.format, "jsonl");
        assert_eq!(log.records.len(), 2);
        assert_eq!(log.skipped, 1);
        assert_eq!(log.records[0].level, "error");
        assert_eq!(log.records[0].message, "boom");
        assert_eq!(log.records[0].value(&["client_ip"]), "10.0.0.5");
        assert_eq!(log.records[0].time, "2026-01-02 03:04:05");

        let csv = "time,level,message,ip\n2026-01-02T03:04:05Z,warn,hello,10.0.0.9\n";
        let log = parse_text(csv, "a.csv");
        assert_eq!(log.format, "csv");
        assert_eq!(log.records.len(), 1);
        assert_eq!(log.records[0].level, "warn");
        assert_eq!(log.records[0].message, "hello");
        assert_eq!(log.records[0].fields.get("ip"), Some("10.0.0.9"));
        assert_eq!(log.fields(), vec!["time", "level", "message", "ip"]);
    }

    #[test]
    fn parses_sshd_syslog_and_apache() {
        let line = "Jan  2 03:04:05 host sshd[123]: Failed password for root from 10.0.0.7 port 22 ssh2";
        let log = parse_text(line, "auth.log");
        assert_eq!(log.format, "sshd");
        assert_eq!(log.records[0].level, "warn");
        assert_eq!(log.records[0].source, "sshd");
        assert_eq!(log.records[0].fields.get("user"), Some("root"));
        assert_eq!(log.records[0].fields.get("ip"), Some("10.0.0.7"));
        assert_eq!(log.records[0].fields.get("auth_result"), Some("failed"));
        let apache = "10.0.0.1 - - [10/Oct/2000:13:55:36 -0700] \"GET /index.html HTTP/1.0\" 200 2326";
        let log = parse_text(apache, "access.log");
        assert_eq!(log.format, "apache");
        assert_eq!(log.records[0].level, "info");
        assert_eq!(log.records[0].fields.get("method"), Some("GET"));
        assert_eq!(log.records[0].fields.get("path"), Some("/index.html"));
    }

    #[test]
    fn parses_ceph_kv() {
        // Mirrors Python's regex semantics: the first ``ceph:`` label
        // swallows the following colon-separated prefix up to the first
        // ``, Label:`` boundary.
        let line = "2026-01-02T03:04:05.123456+0000 1 2 ceph: 1234567.890: 1 : cluster [INF] 10.0.0.1 ClientIP: 10.0.0.5, ClientId: admin, Key: Invalid key, Event: foo";
        let log = parse_text(line, "ceph.log");
        assert_eq!(log.format, "ceph");
        let fields = &log.records[0].fields;
        assert_eq!(fields.get("ceph"), Some("1234567.890: 1 : cluster [INF] 10.0.0.1 ClientIP: 10.0.0.5"));
        assert_eq!(fields.get("client_id"), Some("admin"));
        assert_eq!(fields.get("key"), Some("Invalid key"));
        assert_eq!(fields.get("event"), Some("foo"));
        assert_eq!(fields.get("user"), Some("admin"));

        let line = "2026-01-02T03:04:05.123456+0000 ceph: 1 : ClientIP: 10.0.0.5, ClientId: admin, Key: Invalid key, Event: foo";
        let log = parse_text(line, "ceph.log");
        assert_eq!(log.format, "ceph");
        let fields = &log.records[0].fields;
        assert_eq!(fields.get("client_ip"), Some("10.0.0.5"));
        assert_eq!(fields.get("ip"), Some("10.0.0.5"));
        assert_eq!(fields.get("client_id"), Some("admin"));
        assert_eq!(fields.get("user"), Some("admin"));
        assert_eq!(fields.get("key"), Some("Invalid key"));
        assert_eq!(fields.get("event"), Some("foo"));
    }

    #[test]
    fn timespan_levels_sources() {
        let text = "2026-01-02T03:04:05Z info first\n2026-01-02T03:04:15Z warn second\n";
        let log = parse_text(text, "x.log");
        let (first, last, span) = log.timespan();
        assert_eq!(first, "2026-01-02 03:04:05");
        assert_eq!(last, "2026-01-02 03:04:15");
        assert!((span - 10.0).abs() < 1e-6);
        assert_eq!(log.levels().get("info"), Some(&1));
        assert_eq!(log.sources().get("unknown"), Some(&2));
    }

    #[test]
    fn parse_time_fast_path_matches_slow_path() {
        for sample in [
            "2026-01-02T03:04:05.123456+0000",
            "2026-01-02 03:04:05",
            "2026/01/02T03:04:05Z",
            "2026-01-02T03:04:05.1-0700",
            "2026-01-02T03:04:05.1234567Z",
            "2026-02-30T00:00:00Z",
            "2026-01-02T24:00:00Z",
            "2026-01-02T03:04:05+01:30",
            "2026-01-02T03:04:05z",
            "[2026-01-02T03:04:05.123]",
        ] {
            let trimmed = sample.trim().trim_matches(|ch| ch == '[' || ch == ']');
            assert_eq!(
                parse_time(sample),
                parse_time_slow(trimmed),
                "sample={sample}"
            );
        }
    }

    #[test]
    fn parse_path_shared_streams_and_matches_parse_text() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.log");
        let mut content = String::new();
        for index in 1..=5 {
            content.push_str(&format!(
                "2026-01-02T03:04:0{index}Z info event: value{index}\n"
            ));
        }
        fs::write(&path, &content).unwrap();
        let shared = parse_path_shared(&path, 3);
        assert_eq!(shared.records.len(), 3);
        assert!(shared.truncated);
        assert_eq!(shared.total_lines, 3);
        let text = parse_text(&content, "x.log");
        assert_eq!(text.records.len(), 5);
        for (a, b) in shared.records.iter().zip(text.records.iter()) {
            assert_eq!(a.raw, b.raw);
            assert_eq!(a.time, b.time);
            assert_eq!(a.epoch, b.epoch);
            assert_eq!(a.level, b.level);
            assert_eq!(a.source, b.source);
            assert_eq!(a.message, b.message);
            assert_eq!(a.fields, b.fields);
            assert_eq!(a.ips, b.ips);
        }
        let again = parse_path_shared(&path, 3);
        assert_eq!(again.records.len(), 3);
        assert_eq!(again.records[0].raw, shared.records[0].raw);
    }

    #[test]
    fn extract_ips_keeps_full_ipv6_addresses() {
        let ips = extract_ips("from 1:2:3:4:5:6:7:8 to 2001:db8::1");
        assert_eq!(ips, vec!["1:2:3:4:5:6:7:8", "2001:db8::1"]);
    }
}
