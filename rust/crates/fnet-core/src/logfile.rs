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

/// Small, fast non-cryptographic hasher for internal lookup maps.  The
/// initial state is seeded per process so crafted log lines cannot force
/// deterministic collisions, while keeping hashing of long field values cheap.
pub struct FxHasher {
    hash: u64,
}

static FX_SEED: OnceLock<u64> = OnceLock::new();

fn fx_seed() -> u64 {
    *FX_SEED.get_or_init(|| {
        use std::hash::{BuildHasher, Hasher};
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(std::process::id() as u64);
        hasher.finish()
    })
}

impl Default for FxHasher {
    fn default() -> Self {
        Self { hash: fx_seed() }
    }
}

const FX_K: u64 = 0x517cc1b727220a95;

impl FxHasher {
    #[inline]
    fn add(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FX_K);
    }
}

impl std::hash::Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let word = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
            self.add(word);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let word = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as u64;
            self.add(word);
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let word = u16::from_ne_bytes(bytes[..2].try_into().unwrap()) as u64;
            self.add(word);
            bytes = &bytes[2..];
        }
        if let Some(&byte) = bytes.first() {
            self.add(byte as u64);
        }
    }

    #[inline]
    fn write_u8(&mut self, value: u8) {
        self.add(value as u64);
    }

    #[inline]
    fn write_u16(&mut self, value: u16) {
        self.add(value as u64);
    }

    #[inline]
    fn write_u32(&mut self, value: u32) {
        self.add(value as u64);
    }

    #[inline]
    fn write_u64(&mut self, value: u64) {
        self.add(value);
    }

    #[inline]
    fn write_usize(&mut self, value: usize) {
        self.add(value as u64);
    }
}

pub type FxHashMap<K, V> = HashMap<K, V, std::hash::BuildHasherDefault<FxHasher>>;
pub type FxHashSet<K> = HashSet<K, std::hash::BuildHasherDefault<FxHasher>>;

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

#[derive(Debug, Clone, Copy)]
struct FieldSpan {
    key_start: u32,
    key_len: u32,
    value_len: u32,
}

#[derive(Clone, Default)]
pub struct FieldMap {
    data: String,
    spans: Vec<FieldSpan>,
}

impl std::fmt::Debug for FieldMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl PartialEq for FieldMap {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl Eq for FieldMap {}

impl FieldMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        for span in &self.spans {
            let start = span.key_start as usize;
            let end = start + span.key_len as usize;
            if &self.data[start..end] == key {
                return Some(&self.data[end..end + span.value_len as usize]);
            }
        }
        None
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    fn push_entry(&mut self, key: &str, value: &str) {
        self.data.reserve_exact(key.len() + value.len());
        let key_start = self.data.len() as u32;
        self.data.push_str(key);
        let key_len = key.len() as u32;
        self.data.push_str(value);
        let value_len = value.len() as u32;
        push_compact(
            &mut self.spans,
            FieldSpan {
                key_start,
                key_len,
                value_len,
            },
        );
    }

    pub fn insert(&mut self, key: &str, value: &str) {
        for span in &mut self.spans {
            let start = span.key_start as usize;
            let end = start + span.key_len as usize;
            if &self.data[start..end] == key {
                let old_len = span.value_len as usize;
                if value.len() == old_len {
                    self.data.replace_range(end..end + old_len, value);
                } else {
                    self.data.reserve_exact(key.len() + value.len());
                    let new_start = self.data.len() as u32;
                    self.data.push_str(key);
                    self.data.push_str(value);
                    span.key_start = new_start;
                    span.key_len = key.len() as u32;
                    span.value_len = value.len() as u32;
                }
                return;
            }
        }
        self.push_entry(key, value);
    }

    pub fn setdefault(&mut self, key: &str, value: &str) {
        if !self.contains_key(key) {
            self.push_entry(key, value);
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        self.spans.iter().map(move |span| {
            let key_start = span.key_start as usize;
            let value_start = key_start + span.key_len as usize;
            (
                &self.data[key_start..value_start],
                &self.data[value_start..value_start + span.value_len as usize],
            )
        })
    }

    pub fn keys(&self) -> Vec<String> {
        self.iter().map(|(key, _)| key.to_string()).collect()
    }

    pub fn len(&self) -> usize {
        self.spans.len()
    }

    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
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
    buckets_cache: OnceLock<(usize, Vec<(f64, usize)>)>,
}

impl LogFile {
    pub fn format_name(&self) -> String {
        format_name(&self.format)
    }

    fn compute_fields(&self) -> Vec<String> {
        let mut seen: Vec<String> = Vec::new();
        let mut known: FxHashSet<&str> = FxHashSet::default();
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

    /// Populate the field list cache from an equivalent scan.
    pub fn seed_fields_cache(&self, fields: Vec<String>) {
        let _ = self.fields_cache.set(fields);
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

    pub fn cached_buckets(&self, max_buckets: usize) -> Option<&[(f64, usize)]> {
        let (cached_max, values) = self.buckets_cache.get()?;
        if *cached_max == max_buckets {
            Some(values.as_slice())
        } else {
            None
        }
    }

    pub fn cache_buckets(&self, max_buckets: usize, values: Vec<(f64, usize)>) {
        let _ = self.buckets_cache.set((max_buckets, values));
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
        let mut index: FxHashMap<&str, usize> = FxHashMap::default();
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
        let mut index: FxHashMap<&str, usize> = FxHashMap::default();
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

fn push_compact<T>(vec: &mut Vec<T>, value: T) {
    if vec.len() == vec.capacity() {
        let target = if vec.capacity() == 0 {
            1
        } else {
            vec.capacity() * 2
        };
        vec.reserve_exact(target - vec.len());
    }
    vec.push(value);
}

fn trim_owned(mut text: String) -> String {
    let trimmed = text.trim();
    if trimmed.len() == text.len() {
        return text;
    }
    let start = text.len() - text.trim_start().len();
    let end = text.trim_end().len();
    if start >= end {
        return String::new();
    }
    text.truncate(end);
    if start > 0 {
        text.drain(..start);
    }
    text
}

/// True when ``key`` is already lower-case ASCII ``[a-z0-9_]`` with no
/// leading/trailing/double underscores.
pub fn is_normalized_key(key: &str) -> bool {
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
    let trimmed = label.trim();
    if trimmed.is_ascii() {
        let mut out = String::with_capacity(trimmed.len());
        let mut prev_sep = false;
        let mut prev: Option<u8> = None;
        for &byte in trimmed.as_bytes() {
            if byte.is_ascii_alphanumeric() {
                if byte.is_ascii_uppercase()
                    && matches!(prev, Some(p) if p.is_ascii_lowercase() || p.is_ascii_digit())
                {
                    out.push('_');
                }
                out.push(byte.to_ascii_lowercase() as char);
                prev = Some(byte);
                prev_sep = false;
            } else if !prev_sep {
                out.push('_');
                prev_sep = true;
                prev = Some(b'_');
            }
        }
        let trimmed_out = out.trim_matches('_');
        if trimmed_out.len() == out.len() {
            out
        } else {
            trimmed_out.to_string()
        }
    } else {
        let mut text = String::new();
        let mut prev_sep = false;
        for ch in trimmed.chars() {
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
}

fn norm_key_cow(label: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = label.trim();
    if is_normalized_key(trimmed) {
        std::borrow::Cow::Borrowed(trimmed)
    } else {
        std::borrow::Cow::Owned(norm_key(trimmed))
    }
}

fn boundary_ok(text: &str, start: usize, end: usize, is_bad: impl Fn(char) -> bool) -> bool {
    let before = text[..start].chars().next_back();
    let after = text[end..].chars().next();
    !before.map(&is_bad).unwrap_or(false) && !after.map(&is_bad).unwrap_or(false)
}

/// Match ``(?:\d{1,3}\.){3}\d{1,3}`` at ``start`` (ASCII digit) with the
/// regex crate's greedy, non-backtracking-at-this-start semantics.
fn match_ipv4_at(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    let mut pos = start;
    for _ in 0..3 {
        let mut digits = 0usize;
        while pos < len && bytes[pos].is_ascii_digit() && digits < 3 {
            pos += 1;
            digits += 1;
        }
        if digits == 0 || pos >= len || bytes[pos] != b'.' {
            return None;
        }
        pos += 1;
    }
    let mut digits = 0usize;
    while pos < len && bytes[pos].is_ascii_digit() && digits < 3 {
        pos += 1;
        digits += 1;
    }
    if digits == 0 {
        return None;
    }
    Some(pos)
}

fn extract_ips_regex(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut seen: FxHashSet<&str> = FxHashSet::default();
    if text.contains('.') {
        for mat in ipv4_re().find_iter(text) {
            let value = mat.as_str();
            if !boundary_ok(text, mat.start(), mat.end(), |ch| ch.is_ascii_digit() || ch == '.') {
                continue;
            }
            if value.parse::<Ipv4Addr>().is_ok() && seen.insert(value) {
                push_compact(&mut found, value.to_string());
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
                push_compact(&mut found, value.to_string());
            }
        }
    }
    found
}

/// Ordered, de-duplicated IP addresses found in ``text``.
pub fn extract_ips(text: &str) -> Vec<String> {
    if !text.is_ascii() {
        return extract_ips_regex(text);
    }
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut found: Vec<String> = Vec::new();
    let mut colon_count = 0usize;
    let mut double_colon = false;
    let mut prev_colon = false;
    let mut i = 0usize;
    while i < len {
        let b = bytes[i];
        if b == b':' {
            colon_count += 1;
            if prev_colon {
                double_colon = true;
            }
            prev_colon = true;
            i += 1;
            continue;
        }
        prev_colon = false;
        if b.is_ascii_digit() {
            if let Some(end) = match_ipv4_at(bytes, i) {
                let before_bad = i > 0 && (bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.');
                let after_bad = end < len && (bytes[end].is_ascii_digit() || bytes[end] == b'.');
                if !before_bad && !after_bad {
                    let value = &text[i..end];
                    if value.parse::<Ipv4Addr>().is_ok()
                        && !found.iter().any(|existing| existing.as_str() == value)
                    {
                        push_compact(&mut found, value.to_string());
                    }
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    if colon_count >= 2 && (double_colon || colon_count >= 6) {
        for mat in ipv6_re().find_iter(text) {
            let value = mat.as_str();
            if value.matches(':').count() < 2 {
                continue;
            }
            let bad = |ch: char| ch == ':' || ch.is_ascii_hexdigit();
            if !boundary_ok(text, mat.start(), mat.end(), bad) {
                continue;
            }
            if value.parse::<Ipv6Addr>().is_ok()
                && !found.iter().any(|existing| existing.as_str() == value)
            {
                push_compact(&mut found, value.to_string());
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
    for index in 0..len {
        if index > 0 && bytes[index - 1].is_ascii_alphanumeric() {
            continue;
        }
        let lowered = bytes[index].to_ascii_lowercase();
        for &word_index in level_candidates(lowered) {
            let (word, level) = LEVEL_WORDS[word_index];
            let word_bytes = word.as_bytes();
            let end = index + word_bytes.len();
            if end > len {
                continue;
            }
            if !bytes[index..end].eq_ignore_ascii_case(word_bytes) {
                continue;
            }
            if end < len && bytes[end].is_ascii_alphanumeric() {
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

fn push_fixed_digits(out: &mut String, value: u32, width: usize) {
    let mut digits = [0u8; 10];
    let mut n = 0usize;
    let mut current = value;
    loop {
        digits[n] = b'0' + (current % 10) as u8;
        n += 1;
        current /= 10;
        if current == 0 {
            break;
        }
    }
    for _ in n..width {
        out.push('0');
    }
    for index in (0..n).rev() {
        out.push(digits[index] as char);
    }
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
    let stamp = date.and_hms_opt(hour, minute, second)?;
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
    let seconds = stamp.and_utc().timestamp() - offset_secs;
    let mut display = String::with_capacity(19);
    push_fixed_digits(&mut display, year, 4);
    display.push('-');
    push_fixed_digits(&mut display, month, 2);
    display.push('-');
    push_fixed_digits(&mut display, day, 2);
    display.push(' ');
    push_fixed_digits(&mut display, hour, 2);
    display.push(':');
    push_fixed_digits(&mut display, minute, 2);
    display.push(':');
    push_fixed_digits(&mut display, second, 2);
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
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = pos;
    while i < len {
        let b = bytes[i];
        if b < 0x80 {
            if !is_ws_byte(b) {
                break;
            }
            i += 1;
        } else {
            let ch = text[i..].chars().next().unwrap();
            if !ch.is_whitespace() {
                break;
            }
            i += ch.len_utf8();
        }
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
            let w = skip_ws(text, i);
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

fn build_message(bare: &str) -> String {
    let has_delim = bare
        .as_bytes()
        .iter()
        .any(|&b| matches!(b, b',' | b';' | b'|'));
    if !has_delim {
        return bare.trim().to_string();
    }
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
    message
}

fn build_message_owned(bare: String) -> String {
    let has_delim = bare
        .as_bytes()
        .iter()
        .any(|&b| matches!(b, b',' | b';' | b'|'));
    if !has_delim {
        let trimmed = bare.trim();
        if trimmed.len() == bare.len() {
            return bare;
        }
        return trimmed.to_string();
    }
    build_message(&bare)
}

fn eq_label_first(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn eq_label_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
}

fn match_eq_value(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let len = bytes.len();
    if start >= len {
        return None;
    }
    let first = bytes[start];
    if first == b'"' || first == b'\'' {
        if let Some(rel) = bytes[start + 1..].iter().position(|&b| b == first) {
            let close = start + 1 + rel;
            return Some((close + 1, close + 1));
        }
    }
    if is_ws_byte(first) {
        return None;
    }
    let mut end = start + 1;
    while end < len && !is_ws_byte(bytes[end]) {
        end += 1;
    }
    Some((end, end))
}

fn eq_fields_ascii(text: &str, fields: &mut FieldMap, spans: &mut Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut search = 0usize;
    while search < len {
        let Some(rel) = text[search..].find('=') else {
            break;
        };
        let eq = search + rel;
        let lower = eq.saturating_sub(33).max(search);
        let mut pos = eq;
        let mut start_opt: Option<usize> = None;
        while pos > lower {
            pos -= 1;
            let b = bytes[pos];
            if !eq_label_byte(b) {
                break;
            }
            if eq_label_first(b) {
                start_opt = Some(pos);
            }
        }
        let Some(start) = start_opt else {
            search = eq + 1;
            continue;
        };
        if let Some((value_end, match_end)) = match_eq_value(bytes, eq + 1) {
            if !(start > 0 && bytes[start - 1].is_ascii_alphanumeric()) {
                let label = text[start..eq].trim();
                let value = text[eq + 1..value_end]
                    .trim()
                    .trim_matches(|ch| ch == '"' || ch == '\'');
                if !value.is_empty() && !is_url_label(label) {
                    let key = norm_key_cow(label);
                    if !key.is_empty() && !key.bytes().all(|b| b.is_ascii_digit()) {
                        if !fields.contains_key(key.as_ref()) {
                            fields.push_entry(key.as_ref(), value);
                        }
                        push_compact(spans, (start, match_end));
                    }
                }
            }
            search = match_end;
        } else {
            search = eq + 1;
        }
    }
}

/// Extract ``key: value`` / ``key=value`` pairs and the bare message.
pub fn kv_fields(text: &str) -> (FieldMap, String) {
    let mut fields = FieldMap::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let bytes = text.as_bytes();
    let len = bytes.len();
    if let Some(last_colon) = text.rfind(':') {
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
            if start >= last_colon {
                break;
            }
            if let Some((value_end, label, value)) = match_kv_at(text, start) {
                if !value.is_empty() && !is_url_label(label) {
                    let key = norm_key_cow(label);
                    if !key.is_empty() && !key.bytes().all(|b| b.is_ascii_digit()) {
                        if !fields.contains_key(key.as_ref()) {
                            fields.push_entry(key.as_ref(), value);
                        }
                        push_compact(&mut spans, (start, value_end));
                    }
                }
                pos = if value_end > start { value_end } else { start + 1 };
            } else {
                pos = start + 1;
            }
        }
    }
    if text.is_ascii() {
        eq_fields_ascii(text, &mut fields, &mut spans);
    } else if text.contains('=') {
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
            let key = norm_key_cow(label);
            if !key.is_empty() && !key.bytes().all(|b| b.is_ascii_digit()) {
                if !fields.contains_key(key.as_ref()) {
                    fields.push_entry(key.as_ref(), value);
                }
                push_compact(&mut spans, (start, whole.end()));
            }
        }
    }
    if spans.is_empty() {
        return (fields, build_message(text));
    }
    spans.sort_unstable();
    let non_overlapping = spans.windows(2).all(|pair| pair[0].1 <= pair[1].0);
    let bare = if non_overlapping {
        let mut has_content = false;
        let mut cursor = 0usize;
        for (start, end) in &spans {
            let s = (*start).min(len);
            let e = (*end).min(len);
            if cursor < s
                && bytes[cursor..s].iter().any(|&b| {
                    !(is_ws_byte(b) || matches!(b, b',' | b';' | b'|'))
                })
            {
                has_content = true;
                break;
            }
            cursor = e.max(cursor);
        }
        if !has_content
            && cursor < len
            && bytes[cursor..].iter().any(|&b| {
                !(is_ws_byte(b) || matches!(b, b',' | b';' | b'|'))
            })
        {
            has_content = true;
        }
        if !has_content {
            return (fields, String::new());
        }
        let mut out = String::with_capacity(text.len() + spans.len());
        let mut cursor = 0usize;
        for (start, end) in &spans {
            let s = (*start).min(len);
            let e = (*end).min(len);
            if cursor < s {
                out.push_str(&text[cursor..s]);
            }
            if s <= e {
                out.push(' ');
            }
            cursor = e.max(cursor);
        }
        if cursor < len {
            out.push_str(&text[cursor..]);
        }
        out
    } else {
        let mut bare = text.to_string();
        spans.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
        for (start, end) in &spans {
            let bare_len = bare.len();
            let s = (*start).min(bare_len);
            let e = (*end).min(bare_len);
            if s <= e {
                let mut next = String::with_capacity(bare_len - (e - s) + 1);
                next.push_str(&bare[..s]);
                next.push(' ');
                next.push_str(&bare[e..]);
                bare = next;
            }
        }
        bare
    };
    (fields, build_message_owned(bare))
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
            record.message = trim_owned(message);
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
    if !fields.contains_key("ip") {
        if let Some(value) = fields.get("client_ip") {
            let value = value.to_string();
            fields.push_entry("ip", &value);
        }
    }
    if !fields.contains_key("user") {
        if let Some(value) = fields.get("client_id") {
            let value = value.to_string();
            fields.push_entry("user", &value);
        }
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
    if !fields.contains_key("client_ip") {
        if let Some(value) = fields.get("ip") {
            let value = value.to_string();
            fields.push_entry("client_ip", &value);
        }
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

const PARALLEL_PARSE_MIN_LINES: usize = 4_000;

fn parse_thread_count() -> usize {
    std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .clamp(1, 16)
}

fn parse_plain_line(fmt: &str, mut raw: String, lineno: usize) -> Option<LogRecord> {
    clean_line_in_place(&mut raw);
    if raw.trim().is_empty() {
        return None;
    }
    Some(match fmt {
        "ceph" => parse_ceph(raw, lineno),
        "syslog" => parse_syslog(raw, lineno),
        "sshd" => parse_sshd(raw, lineno),
        "apache" => parse_apache(raw, lineno),
        _ => parse_generic(raw, lineno),
    })
}

fn parse_lines(
    lines: Vec<String>,
    name: &str,
    fmt: &str,
    size: u64,
    limit: usize,
    truncated: bool,
) -> LogFile {
    parse_lines_mode(lines, name, fmt, size, limit, truncated, true)
}

fn parse_lines_mode(
    lines: Vec<String>,
    name: &str,
    fmt: &str,
    size: u64,
    limit: usize,
    mut truncated: bool,
    allow_parallel: bool,
) -> LogFile {
    let total_lines = lines.len();
    if allow_parallel
        && fmt != "csv"
        && fmt != "jsonl"
        && total_lines <= limit
        && total_lines >= PARALLEL_PARSE_MIN_LINES
    {
        let threads = parse_thread_count();
        if threads > 1 {
            let chunk_size = (total_lines + threads - 1) / threads;
            let mut chunks: Vec<(usize, Vec<String>)> = Vec::with_capacity(threads);
            let mut iter = lines.into_iter();
            let mut base = 0usize;
            while base < total_lines {
                let take = chunk_size.min(total_lines - base);
                let chunk: Vec<String> = iter.by_ref().take(take).collect();
                chunks.push((base, chunk));
                base += take;
            }
            let results: Vec<(Vec<LogRecord>, usize)> = std::thread::scope(|scope| {
                let handles: Vec<_> = chunks
                    .into_iter()
                    .map(|(base, chunk)| {
                        scope.spawn(move || {
                            let mut records = Vec::with_capacity(chunk.len());
                            let mut skipped = 0usize;
                            for (offset, raw) in chunk.into_iter().enumerate() {
                                match parse_plain_line(fmt, raw, base + offset + 1) {
                                    Some(record) => records.push(record),
                                    None => skipped += 1,
                                }
                            }
                            (records, skipped)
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
            let mut records: Vec<LogRecord> = Vec::with_capacity(total_lines);
            let mut skipped = 0usize;
            for (mut chunk_records, chunk_skipped) in results {
                records.append(&mut chunk_records);
                skipped += chunk_skipped;
            }
            return LogFile {
                path: name.to_string(),
                format: fmt.to_string(),
                records,
                total_lines,
                skipped,
                truncated,
                size,
                ..Default::default()
            };
        }
    }
    let mut records: Vec<LogRecord> = Vec::with_capacity(lines.len().min(limit));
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

fn push_log_line(
    slice: &[u8],
    index: &mut usize,
    limit: usize,
    head: &mut Vec<String>,
    lines: &mut Vec<String>,
    truncated: &mut bool,
) -> bool {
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
    if *index < limit {
        lines.push(line.to_string());
    } else {
        *truncated = true;
        if head.len() >= 200 {
            return true;
        }
    }
    *index += 1;
    false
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
    let mut carry: Vec<u8> = Vec::new();
    let mut index = 0usize;
    let mut stop = false;
    let mut read_failed = false;
    'read: loop {
        let available = match reader.fill_buf() {
            Ok(buffer) if !buffer.is_empty() => buffer,
            Ok(_) => break,
            Err(_) => {
                read_failed = true;
                break;
            }
        };
        let mut pos = 0usize;
        while let Some(rel) = memchr::memchr(b'\n', &available[pos..]) {
            let end = pos + rel;
            let should_stop = if carry.is_empty() {
                push_log_line(
                    &available[pos..end],
                    &mut index,
                    limit,
                    &mut head,
                    &mut lines,
                    &mut truncated,
                )
            } else {
                carry.extend_from_slice(&available[pos..end]);
                let should_stop = push_log_line(
                    &carry,
                    &mut index,
                    limit,
                    &mut head,
                    &mut lines,
                    &mut truncated,
                );
                carry.clear();
                should_stop
            };
            pos = end + 1;
            if should_stop {
                stop = true;
                break;
            }
        }
        if !stop && pos < available.len() {
            carry.extend_from_slice(&available[pos..]);
        }
        let consumed = available.len();
        reader.consume(consumed);
        if stop {
            break 'read;
        }
    }
    if !stop && !read_failed && !carry.is_empty() {
        push_log_line(
            &carry,
            &mut index,
            limit,
            &mut head,
            &mut lines,
            &mut truncated,
        );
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

    fn reference_level_from_ascii(text: &str) -> Option<&'static str> {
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

    fn reference_norm_key(label: &str) -> String {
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

    fn reference_skip_ws(text: &str, pos: usize) -> usize {
        let len = text.len();
        let mut i = pos;
        while i < len && is_ws_at(text, i) {
            i += text[i..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1);
        }
        i
    }

    fn reference_label_colon_at(text: &str, start: usize) -> Option<(usize, usize)> {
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
                    w += text[w..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1);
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

    fn reference_match_kv_at<'a>(text: &'a str, start: usize) -> Option<(usize, &'a str, &'a str)> {
        let (colon, label_end) = reference_label_colon_at(text, start)?;
        let len = text.len();
        let bytes = text.as_bytes();
        let value_start = reference_skip_ws(text, colon + 1);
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
            let next = reference_skip_ws(text, t + 1);
            if next >= len
                || !bytes[next].is_ascii_alphabetic()
                || reference_label_colon_at(text, next).is_none()
            {
                return None;
            }
        }
        let trimmed = text[value_start..t].trim_end();
        let value_end = value_start + trimmed.len();
        Some((value_end, &text[start..label_end], trimmed))
    }

    fn reference_kv_fields(text: &str) -> (FieldMap, String) {
        let mut fields = FieldMap::new();
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let bytes = text.as_bytes();
        let len = bytes.len();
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
            if let Some((value_end, label, value)) = reference_match_kv_at(text, start) {
                if !value.is_empty() && !is_url_label(label) {
                    let key = reference_norm_key(label);
                    if !key.is_empty() && !key.bytes().all(|b| b.is_ascii_digit()) {
                        if !fields.contains_key(&key) {
                            fields.push_entry(&key, value);
                        }
                        push_compact(&mut spans, (start, value_end));
                    }
                }
                pos = if value_end > start { value_end } else { start + 1 };
            } else {
                pos = start + 1;
            }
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
                let key = reference_norm_key(label);
                if !key.is_empty() && !key.bytes().all(|b| b.is_ascii_digit()) {
                    if !fields.contains_key(&key) {
                        fields.push_entry(&key, value);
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

    fn lcg_next(state: &mut u64) -> u64 {
        *state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *state >> 33
    }

    #[test]
    fn manual_ipv4_matches_regex_reference_on_ascii_corpus() {
        let samples = [
            "from 10.0.0.1 to 10.0.0.2 and 2001:db8::1",
            "1.2.3.4.5.6.7",
            "1234.5.6.7",
            "1.2.3.4567",
            "999.1.1.1 256.1.1.1 1.2.3.4",
            "01.2.3.4 1.02.3.4 1.2.3.04 0.0.0.0 255.255.255.255",
            "a1.2.3.4b 1.2.3.4:80 (1.2.3.4) [1.2.3.4]",
            "1:2:3:4:5:6:7:8 2001:db8::1 ::1 1.2.3.4",
            "2026-01-15T09:00:01.000137+0000 ceph: 1 10.0.6.6:6800/1006",
        ];
        for sample in samples {
            assert_eq!(extract_ips(sample), extract_ips_regex(sample), "sample={sample}");
        }
        let alphabet: Vec<char> = "0123456789.:abcdefABCDEFgxyz -_[]()".chars().collect();
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..2000 {
            let len = (lcg_next(&mut state) % 70) as usize;
            let mut text = String::new();
            for _ in 0..len {
                let index = (lcg_next(&mut state) as usize) % alphabet.len();
                text.push(alphabet[index]);
            }
            assert_eq!(
                extract_ips(&text),
                extract_ips_regex(&text),
                "text={text:?}"
            );
        }
        assert_eq!(
            extract_ips("from ١1.2.3.4 and 1.2.3.4"),
            extract_ips_regex("from ١1.2.3.4 and 1.2.3.4")
        );
    }

    #[test]
    fn level_ascii_matches_reference_on_corpus() {
        let samples = [
            "Failed password for root",
            "ERROR something",
            "debug trace",
            "all good",
            "fatal",
            "critical crit",
            "xerror error",
            "timed out",
            "timeout",
            "unauthorized",
            "Invalid user",
            "WARN",
            "err",
            "panic: fail",
        ];
        for sample in samples {
            assert_eq!(level_from_text(sample), level_from_ascii(sample).unwrap_or("").to_string());
            assert_eq!(
                level_from_text(sample),
                reference_level_from_ascii(sample).unwrap_or("").to_string(),
                "sample={sample}"
            );
        }
        let alphabet: Vec<char> = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ._-"
            .chars()
            .collect();
        let words = ["fatal", "error", "failed", "invalid", "warn", "debug", "timed out", "trace", "crit", "emerg"];
        let mut state = 0xfeed_face_dead_beefu64;
        for _ in 0..2000 {
            let len = (lcg_next(&mut state) % 40) as usize;
            let mut text = String::new();
            for _ in 0..len {
                if lcg_next(&mut state) % 7 == 0 {
                    text.push_str(words[(lcg_next(&mut state) as usize) % words.len()]);
                } else {
                    let index = (lcg_next(&mut state) as usize) % alphabet.len();
                    text.push(alphabet[index]);
                }
            }
            assert_eq!(
                level_from_ascii(&text),
                reference_level_from_ascii(&text),
                "text={text:?}"
            );
        }
    }

    #[test]
    fn norm_key_ascii_matches_reference() {
        let samples = [
            "Client IP",
            "ClientID",
            "  @timestamp ",
            "user-agent",
            "a1B",
            "AB",
            "_A",
            "a_A",
            "A__B",
            "HTTP_STATUS",
            "x",
            "123",
            "a.b/c-d",
        ];
        for sample in samples {
            assert_eq!(norm_key(sample), reference_norm_key(sample), "sample={sample}");
        }
        let alphabet: Vec<char> =
            "abcXYZ0123 _.-/@#\t".chars().collect();
        let mut state = 0x0bad_c0de_1234_5678u64;
        for _ in 0..2000 {
            let len = (lcg_next(&mut state) % 20) as usize;
            let mut text = String::new();
            for _ in 0..len {
                let index = (lcg_next(&mut state) as usize) % alphabet.len();
                text.push(alphabet[index]);
            }
            assert_eq!(norm_key(&text), reference_norm_key(&text), "text={text:?}");
        }
    }

    #[test]
    fn kv_fields_matches_reference_on_corpus() {
        let samples = [
            "1 2026-01-15T09:00:01.000137+0000 client.admin 1 : cluster [WRN] auth: user user1 failed to authenticate from 203.0.113.2",
            "sshd[1003]: Failed password for invalid user admin3 from 203.0.113.4 port 40003 ssh2",
            "web01 nginx: 10.0.4.4 - - [15/Jan/2026:09:00:04 +0000] \"GET /api/v1/item/4?q=flag%7Bbench%7D HTTP/1.1\" 200 516 \"-\" \"curl/8.0\"",
            "web01 kernel: audit: type=1400 cmd=curl http://198.51.100.5/x.sh user=user5 flag{bench_log_5}",
            "ceph: 1234567.890: 1 : cluster [INF] 10.0.0.1 ClientIP: 10.0.0.5, ClientId: admin, Key: Invalid key, Event: foo",
            "a=b c=\"quoted value\" d='single quote' e=\"unterminated f=\"\" g=''",
            "a=",
            "a= b=c",
            "x1=y1 X_Y=z HTTP://example.com/a:b=1",
            "prefix_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=value",
            "user=alice, ip=10.0.0.1; msg=hello|status=ok",
            "key: value, other: value2, third: x",
            "key:value1;other:value2",
            "label with spaces : value",
            "label\t: value",
            "=empty",
            "url=http://x.y/z?q=1",
        ];
        for sample in samples {
            let got = kv_fields(sample);
            let expected = reference_kv_fields(sample);
            assert_eq!(got.0, expected.0, "fields sample={sample:?}");
            assert_eq!(got.1, expected.1, "message sample={sample:?}");
        }
        let tokens = [
            "a", "b", "key", "user", "x1", "_z", ":", "=", ",", ";", "|", " ", "  ", "\t",
            "\"", "'", "v", "val", "http", "://", "10.0.0.1", "A", "B", ".", "-", "\u{3000}",
        ];
        let mut state = 0x5555_aaaa_3333_ccccu64;
        for _ in 0..3000 {
            let parts = (lcg_next(&mut state) % 8) as usize;
            let mut text = String::new();
            for _ in 0..parts {
                let index = (lcg_next(&mut state) as usize) % tokens.len();
                text.push_str(tokens[index]);
            }
            let got = kv_fields(&text);
            let expected = reference_kv_fields(&text);
            assert_eq!(got.0, expected.0, "fields text={text:?}");
            assert_eq!(got.1, expected.1, "message text={text:?}");
        }
    }

    #[test]
    fn skip_ws_matches_reference_on_unicode() {
        let samples = ["", "   x", "\t\n x", "\u{3000} x", "\u{00a0}\u{2003}y", "x y"];
        for sample in samples {
            for pos in 0..=sample.len() {
                if sample.is_char_boundary(pos) {
                    assert_eq!(skip_ws(sample, pos), reference_skip_ws(sample, pos), "sample={sample:?} pos={pos}");
                }
            }
        }
    }

    #[test]
    fn parallel_parse_matches_sequential_across_formats() {
        let formats = ["ceph", "sshd", "syslog", "apache", "plain"];
        for fmt in formats {
            let mut lines: Vec<String> = Vec::new();
            for index in 0..4500usize {
                if index % 17 == 5 {
                    lines.push(if index % 34 == 5 {
                        "   \r".to_string()
                    } else {
                        String::new()
                    });
                    continue;
                }
                let line = match fmt {
                    "ceph" => format!(
                        "2026-01-15T09:00:{:02}.{:06}+0000 ceph: {index} client.admin {} : cluster [WRN] auth: user user{} failed from 203.0.113.{}",
                        index % 60,
                        index % 1_000_000,
                        index % 7,
                        index % 97,
                        index % 251
                    ),
                    "sshd" => format!(
                        "2026-01-15 09:{:02}:{:02} sshd[{}]: Failed password for invalid user admin{} from 192.168.{}.{} port {} ssh2",
                        (index / 60) % 60,
                        index % 60,
                        index + 1000,
                        index % 53,
                        index % 7,
                        index % 251,
                        40000 + index
                    ),
                    "syslog" => format!(
                        "Jan 15 09:{:02}:{:02} host{} app[{}]: event={} user=u{} ok",
                        (index / 60) % 60,
                        index % 60,
                        index % 3,
                        index,
                        index % 11,
                        index % 37
                    ),
                    "apache" => format!(
                        "10.0.{}.{} - - [15/Jan/2026:09:{:02}:{:02} +0000] \"GET /item/{}?q=flag%7Bx{}%7D HTTP/1.1\" 200 {} \"-\" \"curl/8.0\"",
                        index % 7,
                        index % 251,
                        (index / 60) % 60,
                        index % 60,
                        index,
                        index % 5,
                        100 + index % 500
                    ),
                    _ => format!(
                        "2026-01-15 09:{:02}:{:02} worker{} plain message {} key={} level=info",
                        (index / 60) % 60,
                        index % 60,
                        index % 4,
                        index,
                        index % 13
                    ),
                };
                if index == 0 {
                    lines.push(format!("\u{feff}{line}"));
                } else if index % 23 == 0 {
                    lines.push(format!("{line}\r"));
                } else {
                    lines.push(line);
                }
            }
            let total = lines.len();
            let sequential = parse_lines_mode(
                lines.clone(),
                "bench.log",
                fmt,
                123456,
                MAX_RECORDS,
                false,
                false,
            );
            let parallel = parse_lines_mode(
                lines,
                "bench.log",
                fmt,
                123456,
                MAX_RECORDS,
                false,
                true,
            );
            assert_eq!(sequential.total_lines, total);
            assert_eq!(parallel.total_lines, total);
            assert_eq!(parallel.skipped, sequential.skipped, "format={fmt}");
            assert_eq!(parallel.truncated, sequential.truncated);
            assert_eq!(parallel.records.len(), sequential.records.len(), "format={fmt}");
            for (left, right) in sequential.records.iter().zip(parallel.records.iter()) {
                assert_eq!(left.line, right.line, "format={fmt}");
                assert_eq!(left.raw, right.raw, "format={fmt}");
                assert_eq!(left.time, right.time, "format={fmt}");
                assert_eq!(left.epoch, right.epoch, "format={fmt}");
                assert_eq!(left.level, right.level, "format={fmt}");
                assert_eq!(left.source, right.source, "format={fmt}");
                assert_eq!(left.message, right.message, "format={fmt}");
                assert_eq!(left.fields, right.fields, "format={fmt}");
                assert_eq!(left.ips, right.ips, "format={fmt}");
            }
            assert_eq!(sequential.fields_ref(), parallel.fields_ref());
        }
    }

    #[test]
    fn field_map_compact_arena_semantics() {
        let mut map = FieldMap::new();
        assert!(map.is_empty());
        assert_eq!(map.len(), 0);
        map.insert("user", "alice");
        map.insert("ip", "10.0.0.1");
        map.setdefault("user", "ignored");
        map.setdefault("event", "login ok");
        assert_eq!(map.len(), 3);
        assert_eq!(map.get("user"), Some("alice"));
        assert_eq!(map.get("event"), Some("login ok"));
        assert_eq!(map.get("missing"), None);
        assert!(map.contains_key("ip"));
        assert_eq!(map.keys(), vec!["user", "ip", "event"]);
        map.insert("user", "bobby");
        assert_eq!(map.get("user"), Some("bobby"));
        map.insert("user", "al");
        assert_eq!(map.get("user"), Some("al"));
        assert_eq!(
            map.iter().collect::<Vec<_>>(),
            vec![("user", "al"), ("ip", "10.0.0.1"), ("event", "login ok")]
        );
        let mut other = FieldMap::new();
        other.insert("user", "al");
        other.insert("ip", "10.0.0.1");
        other.insert("event", "login ok");
        assert_eq!(map, other);
        other.insert("event", "logout");
        assert_ne!(map, other);
        assert_eq!(format!("{:?}", map).contains("user"), true);
    }

    #[test]
    fn field_map_reserves_exact_capacity_and_keeps_offsets() {
        let mut map = FieldMap::new();
        map.insert("user", "alice");
        assert_eq!(map.data.capacity(), map.data.len());
        map.setdefault("event", "login ok");
        assert_eq!(map.data.capacity(), map.data.len());
        map.insert("user", "al");
        assert_eq!(map.get("user"), Some("al"));
        assert_eq!(map.get("event"), Some("login ok"));
        assert_eq!(
            map.iter().collect::<Vec<_>>(),
            vec![("user", "al"), ("event", "login ok")]
        );
        assert_eq!(map.data.capacity(), map.data.len());
        map.insert("newkey", "value");
        assert_eq!(map.get("newkey"), Some("value"));
        assert_eq!(map.len(), 3);
        assert_eq!(map.data.capacity(), map.data.len());
    }

    #[test]
    fn norm_key_cow_matches_norm_key() {
        let labels = [
            "event",
            "user_id",
            "Client IP",
            " client.id ",
            "USER__ID",
            "_x_",
            "a/b-c",
            "1",
            "  ",
            "用户ID",
            "MixedCase-Key",
        ];
        for label in labels {
            let cow = norm_key_cow(label);
            assert_eq!(cow.as_ref(), norm_key(label), "label={label:?}");
        }
    }

    #[test]
    fn trim_owned_matches_str_trim() {
        let cases = [
            "plain",
            "  leading",
            "trailing  ",
            " \tboth\r\n ",
            "\u{3000}unicode\u{3000}",
            "   ",
            "",
            "\n\t mid space \n",
        ];
        for case in cases {
            let owned = trim_owned(case.to_string());
            assert_eq!(owned, case.trim(), "case={case:?}");
        }
    }

    #[test]
    fn push_compact_allocates_only_what_is_needed() {
        let mut values: Vec<u32> = Vec::new();
        push_compact(&mut values, 1);
        assert_eq!(values.capacity(), 1);
        push_compact(&mut values, 2);
        assert_eq!(values.capacity(), 2);
        push_compact(&mut values, 3);
        assert_eq!(values.capacity(), 4);
        for value in 4..20 {
            push_compact(&mut values, value);
        }
        assert_eq!(values, (1..20).collect::<Vec<_>>());
    }

    #[test]
    fn parse_time_fast_path_matches_slow_path_many_dates() {
        let mut state = 0x1111_2222_3333_4444u64;
        let offsets = ["", "Z", "+00:00", "-0700", "+0530", "+01:30"];
        for _ in 0..1500 {
            let year = 1 + (lcg_next(&mut state) % 9999) as u32;
            let month = (lcg_next(&mut state) % 14) as u32;
            let day = (lcg_next(&mut state) % 33) as u32;
            let hour = (lcg_next(&mut state) % 26) as u32;
            let minute = (lcg_next(&mut state) % 61) as u32;
            let second = (lcg_next(&mut state) % 61) as u32;
            let frac = lcg_next(&mut state) % 4;
            let offset = offsets[(lcg_next(&mut state) as usize) % offsets.len()];
            let frac_text = match frac {
                0 => String::new(),
                1 => ".5".to_string(),
                2 => format!(".{:06}", lcg_next(&mut state) % 1_000_000),
                _ => format!(".{:03}", lcg_next(&mut state) % 1000),
            };
            let sample = format!(
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{frac_text}{offset}"
            );
            let trimmed = sample.trim().trim_matches(|ch| ch == '[' || ch == ']');
            assert_eq!(parse_time(&sample), parse_time_slow(trimmed), "sample={sample}");
        }
    }

    #[test]
    fn parse_path_streaming_handles_line_endings_bom_and_empty_input() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty.log");
        fs::write(&empty, b"").unwrap();
        let parsed = parse_path(&empty, MAX_RECORDS);
        assert_eq!(parsed.format, "plain");
        assert_eq!(parsed.records.len(), 0);
        assert_eq!(parsed.total_lines, 0);
        assert_eq!(parsed.skipped, 0);
        assert!(!parsed.truncated);

        let only_newline = dir.path().join("newline.log");
        fs::write(&only_newline, b"\n").unwrap();
        let parsed = parse_path(&only_newline, MAX_RECORDS);
        assert_eq!(parsed.records.len(), 0);
        assert_eq!(parsed.total_lines, 1);
        assert_eq!(parsed.skipped, 1);

        let mixed = dir.path().join("mixed.log");
        let content = "2026-01-02T03:04:05Z first\r\n\
                       \n\
                       2026-01-02T03:04:06Z user=alice from 10.0.0.1\n\
                       \u{feff}2026-01-02T03:04:07Z bom line\n\
                       no trailing newline";
        fs::write(&mixed, content.as_bytes()).unwrap();
        let parsed = parse_path(&mixed, MAX_RECORDS);
        assert_eq!(parsed.total_lines, 5);
        assert_eq!(parsed.skipped, 1);
        assert_eq!(parsed.records.len(), 4);
        assert_eq!(parsed.records[0].raw, "2026-01-02T03:04:05Z first");
        assert_eq!(
            parsed.records[1].raw,
            "2026-01-02T03:04:06Z user=alice from 10.0.0.1"
        );
        assert_eq!(parsed.records[1].fields.get("user"), Some("alice"));
        assert_eq!(parsed.records[2].raw, "2026-01-02T03:04:07Z bom line");
        assert_eq!(parsed.records[3].raw, "no trailing newline");
    }

    #[test]
    fn parse_path_streaming_handles_invalid_utf8_and_buffer_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chunk.log");
        let long = "x".repeat(300_000);
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(b"2026-01-02T03:04:05Z start\n");
        bytes.extend_from_slice(b"\xff\xfe bad bytes\r\n");
        bytes.extend_from_slice(long.as_bytes());
        bytes.extend_from_slice(b"\n2026-01-02T03:04:06Z tail\n");
        fs::write(&path, &bytes).unwrap();
        let parsed = parse_path(&path, MAX_RECORDS);
        assert_eq!(parsed.total_lines, 4);
        assert_eq!(parsed.skipped, 0);
        assert_eq!(parsed.records.len(), 4);
        assert_eq!(parsed.records[0].raw, "2026-01-02T03:04:05Z start");
        assert!(parsed.records[1].raw.contains('\u{fffd}'));
        assert_eq!(parsed.records[2].raw.chars().count(), MAX_LINE);
        assert_eq!(parsed.records[3].raw, "2026-01-02T03:04:06Z tail");
    }

    #[test]
    fn parse_path_streaming_respects_limit_and_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("limit.log");
        let mut content = String::new();
        for index in 0..300usize {
            content.push_str(&format!(
                "2026-01-02T03:04:{:02}Z line {}\n",
                index % 60,
                index
            ));
        }
        fs::write(&path, &content).unwrap();
        let parsed = parse_path(&path, 10);
        assert_eq!(parsed.records.len(), 10);
        assert_eq!(parsed.total_lines, 10);
        assert!(parsed.truncated);
        assert_eq!(parsed.records[9].line, 10);
        let one = parse_path(&path, 0);
        assert_eq!(one.records.len(), 1);
        assert!(one.truncated);
        let whole = parse_path(&path, MAX_RECORDS);
        assert_eq!(whole.records.len(), 300);
        assert!(!whole.truncated);
    }

    #[test]
    fn parse_path_streaming_handles_exact_buffer_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("boundary.log");
        let capacity = 256 * 1024;
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice("a".repeat(capacity - 1).as_bytes());
        bytes.push(b'\n');
        bytes.extend_from_slice("b".repeat(capacity).as_bytes());
        bytes.extend_from_slice(b"\r\n");
        bytes.extend_from_slice(b"2026-01-02T03:04:05Z user=alice ip=10.0.0.1\n");
        bytes.extend_from_slice(b"\n");
        fs::write(&path, &bytes).unwrap();
        let parsed = parse_path(&path, MAX_RECORDS);
        assert_eq!(parsed.total_lines, 4);
        assert_eq!(parsed.skipped, 1);
        assert_eq!(parsed.records.len(), 3);
        assert_eq!(parsed.records[0].raw.chars().count(), MAX_LINE);
        assert_eq!(parsed.records[1].raw.chars().count(), MAX_LINE);
        assert_eq!(
            parsed.records[2].raw,
            "2026-01-02T03:04:05Z user=alice ip=10.0.0.1"
        );
        assert_eq!(parsed.records[2].fields.get("user"), Some("alice"));
        assert_eq!(parsed.records[2].fields.get("ip"), Some("10.0.0.1"));
    }
}
