//! Human readable analysis reports (plain text, Markdown and HTML).
//!
//! Mirrors ``fnet/report.py``: section catalogue, findings/IOC/ATT&CK
//! projections, Markdown and self-contained HTML renderers.  Every
//! capture-derived string is HTML-escaped in the HTML report.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use chrono::Local;
use regex::Regex;
use serde_json::{Map, Value};

use crate::findings::{self, Finding};
use crate::logger::LogRecord;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section {
    pub key: &'static str,
    pub title: &'static str,
}

pub const SECTIONS: &[Section] = &[
    Section { key: "summary", title: "概要" },
    Section { key: "features", title: "功能清单" },
    Section { key: "findings", title: "关键发现" },
    Section { key: "timeline", title: "时间线" },
    Section { key: "iocs", title: "IOC 指标" },
    Section { key: "attack", title: "ATT&CK 映射" },
    Section { key: "log", title: "完整日志" },
    Section { key: "artifacts", title: "产出文件" },
    Section { key: "params", title: "分析参数" },
];

pub const DEFAULT_SECTIONS: &[&str] = &[
    "summary", "features", "findings", "timeline", "iocs", "attack", "log", "artifacts",
];

pub const MAX_LOG_RECORDS: usize = 40_000;
pub const MAX_REPORT_CHARS: usize = 8 * 1024 * 1024;
pub const MAX_REPORT_FINDINGS: usize = 2_000;
pub const MAX_IOCS: usize = 500;

pub const REPORT_FILES: &[&str] = &["report.txt", "report.md", "report.html"];
pub const ANALYSIS_ARTIFACT_NAMES: &[&str] = &[
    "findings.json",
    "findings.csv",
    "annotations.json",
    "job.json",
];

const NOISE_PREFIXES: &[&str] = &["开始分析:", "输出目录:", "功能:", "=====", "分析结束:"];
const NOISE_SUFFIXES: &[&str] = &["完成", "已取消", "已停止"];
const FAILURE_LEVELS: &[&str] = &["debug", "warn", "error"];
const PLACEHOLDER_TEXTS: &[&str] = &["", "-", "—", "--", "n/a", "none", "null"];

pub fn section_title(key: &str) -> Option<&'static str> {
    SECTIONS
        .iter()
        .find(|section| section.key == key)
        .map(|section| section.title)
}

pub fn section_keys() -> Vec<&'static str> {
    SECTIONS.iter().map(|section| section.key).collect()
}

/// Parse ``"summary,log"`` into a valid, ordered section list.
pub fn normalise_sections(value: Option<&str>) -> Vec<String> {
    let Some(value) = value else {
        return DEFAULT_SECTIONS.iter().map(|s| s.to_string()).collect();
    };
    if value.is_empty() {
        return DEFAULT_SECTIONS.iter().map(|s| s.to_string()).collect();
    }
    let wanted: Vec<String> = value
        .split(',')
        .map(|part| part.trim().to_string())
        .filter(|part| !part.is_empty())
        .collect();
    let selected: Vec<String> = SECTIONS
        .iter()
        .filter(|section| wanted.iter().any(|item| item == section.key))
        .map(|section| section.key.to_string())
        .collect();
    if selected.is_empty() {
        DEFAULT_SECTIONS.iter().map(|s| s.to_string()).collect()
    } else {
        selected
    }
}

pub fn normalise_sections_list(values: &[String]) -> Vec<String> {
    if values.is_empty() {
        return DEFAULT_SECTIONS.iter().map(|s| s.to_string()).collect();
    }
    let wanted: Vec<String> = values
        .iter()
        .map(|part| part.trim().to_string())
        .filter(|part| !part.is_empty())
        .collect();
    let selected: Vec<String> = SECTIONS
        .iter()
        .filter(|section| wanted.iter().any(|item| item == section.key))
        .map(|section| section.key.to_string())
        .collect();
    if selected.is_empty() {
        DEFAULT_SECTIONS.iter().map(|s| s.to_string()).collect()
    } else {
        selected
    }
}

/// Serializable catalogue for ``GET /api/meta`` and the report dialog.
pub fn section_catalogue() -> Vec<Value> {
    SECTIONS
        .iter()
        .map(|section| {
            serde_json::json!({
                "key": section.key,
                "title": section.title,
                "default": DEFAULT_SECTIONS.contains(&section.key),
            })
        })
        .collect()
}

pub fn status_name(raw: &str) -> String {
    match raw {
        "queued" => "排队中".into(),
        "running" => "运行中".into(),
        "done" => "完成".into(),
        "error" => "错误".into(),
        "cancelled" => "已取消".into(),
        "paused" => "已暂停".into(),
        "interrupted" => "已中断".into(),
        other => {
            if other.is_empty() {
                "未知".into()
            } else {
                other.to_string()
            }
        }
    }
}

fn annotation_name(status: &str) -> String {
    match status {
        "confirmed" => "已确认".into(),
        "false_positive" => "误报".into(),
        "starred" => "星标".into(),
        other => other.to_string(),
    }
}

fn line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\d{2}:\d{2}:\d{2}) (\[(?:DEBUG|\*|\+|!|-)\]) (.*)$").unwrap())
}

fn tag_level(tag: &str) -> &'static str {
    match tag {
        "[DEBUG]" => "debug",
        "[*]" => "info",
        "[+]" => "good",
        "[!]" => "warn",
        "[-]" => "error",
        _ => "info",
    }
}

/// Best-effort recovery of log records from a legacy ``report.txt``.
pub fn parse_report_text(text: &str) -> Vec<LogRecord> {
    let lines: Vec<&str> = text.lines().collect();
    let mut separators = 0usize;
    let mut start = 0usize;
    for (index, line) in lines.iter().enumerate() {
        if line.starts_with(&"=".repeat(60)) {
            separators += 1;
            if separators >= 2 {
                start = index + 1;
                break;
            }
        }
    }
    let mut records: Vec<LogRecord> = Vec::new();
    for line in &lines[start..] {
        if let Some(caps) = line_re().captures(line) {
            let seq = records.len() as u64 + 1;
            let time = caps.get(1).unwrap().as_str().to_string();
            let tag = caps.get(2).unwrap().as_str().to_string();
            let body = caps.get(3).unwrap().as_str().to_string();
            records.push(LogRecord {
                seq,
                time,
                level: tag_level(&tag).to_string(),
                text: body,
                tag,
            });
        } else if let Some(last) = records.last_mut() {
            if !line.is_empty() {
                last.text.push('\n');
                last.text.push_str(line);
            }
        }
    }
    records
}

#[derive(Debug, Clone, Default)]
pub struct ReportMeta {
    pub id: String,
    pub pcap: String,
    pub pcap_name: String,
    pub kind: String,
    pub features: Vec<String>,
    pub feature_titles: Vec<String>,
    pub params: Map<String, Value>,
    pub status: String,
    pub created: Option<String>,
    pub started: Option<String>,
    pub finished: Option<String>,
}

impl ReportMeta {
    pub fn from_value(value: &Value) -> Self {
        let get_str = |key: &str| -> String {
            value
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let get_opt = |key: &str| -> Option<String> {
            value
                .get(key)
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .map(str::to_string)
        };
        let get_list = |key: &str| -> Vec<String> {
            value
                .get(key)
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .map(|item| item.as_str().unwrap_or("").to_string())
                        .collect()
                })
                .unwrap_or_default()
        };
        ReportMeta {
            id: get_str("id"),
            pcap: get_str("pcap"),
            pcap_name: get_str("pcap_name"),
            kind: {
                let kind = get_str("kind");
                if kind.is_empty() {
                    "pcap".into()
                } else {
                    kind
                }
            },
            features: get_list("features"),
            feature_titles: get_list("feature_titles"),
            params: value
                .get("params")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
            status: get_str("status"),
            created: get_opt("created"),
            started: get_opt("started"),
            finished: get_opt("finished"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Artifact {
    pub name: String,
    pub size: u64,
}

/// True when ``name`` is an analysis-result file rather than a deliverable.
pub fn is_analysis_artifact(name: &str) -> bool {
    let base = Path::new(name)
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if ANALYSIS_ARTIFACT_NAMES.contains(&base.as_str()) {
        return true;
    }
    if base.ends_with("_readme.txt") {
        return true;
    }
    base.starts_with("log_") && base.ends_with(".csv")
}

fn fmt_size(size: Option<f64>) -> String {
    let Some(mut value) = size else {
        return String::new();
    };
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if value < 1024.0 || unit == "TB" {
            if unit == "B" {
                return format!("{value:.0} {unit}");
            }
            return format!("{value:.1} {unit}");
        }
        value /= 1024.0;
    }
    format!("{value:.1} TB")
}

fn json_dumps_sorted(value: &Value) -> String {
    match value {
        Value::Null => "null".into(),
        Value::Bool(flag) => if *flag { "true" } else { "false" }.into(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into()),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(json_dumps_sorted).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|key| {
                    format!(
                        "{}: {}",
                        serde_json::to_string(key).unwrap_or_else(|_| "\"\"".into()),
                        json_dumps_sorted(&map[*key])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

fn fmt_value(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(flag) => if *flag { "true" } else { "false" }.into(),
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::Null => String::new(),
                Value::String(text) => text.clone(),
                Value::Bool(flag) => if *flag { "True" } else { "False" }.into(),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join(", "),
        Value::Object(_) => json_dumps_sorted(value),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

pub fn summary_rows(meta: &ReportMeta) -> Vec<(String, String)> {
    let input_label = if meta.kind == "log" { "日志文件" } else { "流量包" };
    let date_fallback = "—";
    let rows = vec![
        (input_label.to_string(), meta.pcap.clone()),
        ("任务 ID".to_string(), meta.id.clone()),
        ("状态".to_string(), status_name(&meta.status)),
        ("功能数量".to_string(), meta.feature_titles.len().to_string()),
        (
            "创建时间".to_string(),
            meta.created.clone().unwrap_or_else(|| date_fallback.to_string()),
        ),
        (
            "开始时间".to_string(),
            meta.started.clone().unwrap_or_else(|| date_fallback.to_string()),
        ),
        (
            "结束时间".to_string(),
            meta.finished.clone().unwrap_or_else(|| date_fallback.to_string()),
        ),
    ];
    rows.into_iter()
        .filter(|(_, value)| !value.is_empty())
        .collect()
}

pub fn feature_rows(meta: &ReportMeta) -> Vec<(usize, String, String)> {
    meta.feature_titles
        .iter()
        .enumerate()
        .map(|(index, title)| {
            let checkbox = meta.features.get(index).cloned().unwrap_or_default();
            (index + 1, title.clone(), checkbox)
        })
        .collect()
}

pub fn param_rows(meta: &ReportMeta) -> Vec<(String, String)> {
    let mut items: Vec<(String, String)> = meta
        .params
        .iter()
        .map(|(key, value)| (key.clone(), fmt_value(value)))
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items
}

pub fn artifact_rows(artifacts: &[Artifact]) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    for item in artifacts {
        let name = item.name.clone();
        if name.is_empty() {
            continue;
        }
        let base = Path::new(&name)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if REPORT_FILES.contains(&base.as_str()) {
            continue;
        }
        if is_analysis_artifact(&base) {
            continue;
        }
        rows.push((name, fmt_size(Some(item.size as f64))));
    }
    rows
}

fn has_content(value: &str) -> bool {
    let text = value.trim().to_lowercase();
    !PLACEHOLDER_TEXTS.contains(&text.as_str())
}

/// True when a finding is a usable result rather than noise or failure.
pub fn is_success_finding(item: &Finding) -> bool {
    let level = item.level.trim().to_lowercase();
    let level = if level.is_empty() { "info".to_string() } else { level };
    if FAILURE_LEVELS.contains(&level.as_str()) {
        return false;
    }
    has_content(&item.summary)
}

fn finding_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)flag\{|NetNTLM|NTLMv|::|凭据|密码|密钥|password|passwd|Authorization|解密|还原|命中|成功|失败|异常|疑似|攻击|漏洞|HASH|hashcat|john").unwrap()
    })
}

/// Pick log records worth highlighting at the top.
pub fn select_findings(records: &[LogRecord]) -> Vec<LogRecord> {
    let mut findings: Vec<LogRecord> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for record in records {
        let text = record.text.as_str();
        let stripped = text.trim();
        if !has_content(stripped) || NOISE_PREFIXES.iter().any(|p| stripped.starts_with(p)) {
            continue;
        }
        if NOISE_SUFFIXES.iter().any(|s| stripped.ends_with(s)) {
            continue;
        }
        let level = if record.level.is_empty() {
            "info"
        } else {
            record.level.as_str()
        };
        if FAILURE_LEVELS.contains(&level) {
            continue;
        }
        if level != "good" && !finding_re().is_match(stripped) {
            continue;
        }
        if seen.iter().any(|item| item == stripped) {
            continue;
        }
        seen.push(stripped.to_string());
        findings.push(record.clone());
    }
    findings
}

pub fn annotation_label(item: &Finding) -> String {
    let Some(record) = item.annotation.as_ref().and_then(Value::as_object) else {
        return String::new();
    };
    let status = record
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let note = record
        .get("note")
        .and_then(Value::as_str)
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let label = annotation_name(&status);
    [label, note]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

pub fn annotation_lines(findings: &[Finding]) -> Vec<String> {
    let mut lines = Vec::new();
    for (index, item) in findings.iter().enumerate() {
        let label = annotation_label(item);
        if label.is_empty() {
            continue;
        }
        let kind = findings::kind_name(&item.kind);
        let seq = item.seq.unwrap_or((index + 1) as i64);
        let summary = item.summary.trim();
        lines.push(format!("  #{seq} [{kind}] {summary} → {label}"));
        if lines.len() >= MAX_REPORT_FINDINGS {
            break;
        }
    }
    lines
}

pub fn finding_rows(
    findings: &[Finding],
) -> Vec<(String, String, String, String, String, String, String)> {
    let mut rows = Vec::new();
    for item in findings {
        if !is_success_finding(item) {
            continue;
        }
        rows.push((
            findings::kind_name(&item.kind),
            if item.level.is_empty() { "info".into() } else { item.level.clone() },
            item.frame.clone(),
            item.feature.clone(),
            item.summary.trim().to_string(),
            item.detail.clone(),
            annotation_label(item),
        ));
        if rows.len() >= MAX_REPORT_FINDINGS {
            break;
        }
    }
    rows
}

pub fn timeline_rows(findings: &[Finding]) -> Vec<(String, String, String, String, String)> {
    let mut rows: Vec<(usize, String, String, String, String, String)> = Vec::new();
    for (order, item) in findings.iter().enumerate() {
        if !is_success_finding(item) {
            continue;
        }
        rows.push((
            order,
            item.time.clone(),
            findings::kind_name(&item.kind),
            item.frame.clone(),
            item.feature.clone(),
            item.summary.trim().to_string(),
        ));
        if rows.len() >= MAX_REPORT_FINDINGS {
            break;
        }
    }
    rows.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    rows.into_iter()
        .map(|(_, time, kind, frame, feature, summary)| (time, kind, frame, feature, summary))
        .collect()
}

fn ioc_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)https?://[^\s"'<>\\)\]}（），；！？]+"#).unwrap())
}

fn ioc_ip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:\d{1,3}\.){3}\d{1,3}").unwrap())
}

fn ioc_domain_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,12}\b").unwrap()
    })
}

fn ioc_hash_res() -> &'static [(&'static str, Regex)] {
    static RE: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    RE.get_or_init(|| {
        vec![
            ("SHA256", Regex::new(r"\b[a-fA-F0-9]{64}\b").unwrap()),
            ("SHA1", Regex::new(r"\b[a-fA-F0-9]{40}\b").unwrap()),
            ("MD5", Regex::new(r"\b[a-fA-F0-9]{32}\b").unwrap()),
        ]
    })
}

fn masked(start: usize, covered: &[(usize, usize)]) -> bool {
    covered.iter().any(|(s, e)| *s <= start && start < *e)
}

/// Aggregate indicators of compromise (IP/domain/URL/hash) from findings.
pub fn ioc_rows(findings: &[Finding]) -> Vec<(String, String, usize, String)> {
    struct Entry {
        kind: String,
        value: String,
        count: usize,
        feature: String,
    }
    let mut entries: Vec<Entry> = Vec::new();
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    let mut record = |kind: &str, value: &str, feature: &str| {
        let key = format!("{}:{}", kind, value.to_lowercase());
        if let Some(&pos) = index.get(&key) {
            entries[pos].count += 1;
            return;
        }
        if entries.len() >= MAX_IOCS {
            return;
        }
        let pos = entries.len();
        entries.push(Entry {
            kind: kind.to_string(),
            value: value.to_string(),
            count: 1,
            feature: feature.to_string(),
        });
        index.insert(key, pos);
    };
    for item in findings {
        let feature = item.feature.as_str();
        let text = format!("{} {}", item.summary, item.detail);
        if text.trim().is_empty() {
            continue;
        }
        let urls: Vec<(usize, usize, String)> = ioc_url_re()
            .find_iter(&text)
            .map(|m| {
                let value = m.as_str().trim_end_matches(|ch| matches!(ch, '.' | ',' | ';'));
                (m.start(), m.end(), value.to_string())
            })
            .collect();
        let covered: Vec<(usize, usize)> = urls.iter().map(|(s, e, _)| (*s, *e)).collect();
        for (_, _, value) in &urls {
            record("URL", value, feature);
        }
        let bytes = text.as_bytes();
        for mat in ioc_ip_re().find_iter(&text) {
            let start = mat.start();
            let end = mat.end();
            let before = if start > 0 { Some(bytes[start - 1]) } else { None };
            let after = if end < bytes.len() { Some(bytes[end]) } else { None };
            let bad = |b: Option<u8>| matches!(b, Some(ch) if ch.is_ascii_digit() || ch == b'.');
            if bad(before) || bad(after) || masked(start, &covered) {
                continue;
            }
            record("IP", mat.as_str(), feature);
        }
        for mat in ioc_domain_re().find_iter(&text) {
            let start = mat.start();
            let end = mat.end();
            let before = if start > 0 {
                text[..start].chars().next_back()
            } else {
                None
            };
            if let Some(ch) = before {
                if ch.is_alphanumeric() || matches!(ch, '_' | '.' | '@' | '-') {
                    continue;
                }
            }
            let _ = end;
            if masked(start, &covered) {
                continue;
            }
            record("域名", mat.as_str(), feature);
        }
        for (label, pattern) in ioc_hash_res() {
            for mat in pattern.find_iter(&text) {
                if masked(mat.start(), &covered) {
                    continue;
                }
                record(label, mat.as_str(), feature);
            }
        }
    }
    entries
        .into_iter()
        .map(|entry| (entry.kind, entry.value, entry.count, entry.feature))
        .collect()
}

pub const ATTACK_HINTS: &[(&str, &str, &str, &str)] = &[
    ("credential", "凭据访问 (TA0006)", "T1555", "凭据存储中的凭据"),
    ("hash", "凭据访问 (TA0006)", "T1003", "操作系统凭据转储"),
    ("webshell", "持久化 (TA0003)", "T1505.003", "服务器软件组件：Web Shell"),
    ("sql", "初始访问 (TA0001)", "T1190", "利用面向公众的应用"),
    ("dns", "命令与控制 (TA0011)", "T1071.004", "应用层协议：DNS"),
];

pub fn attack_rows(findings: &[Finding]) -> Vec<(String, String, String, usize, String)> {
    let mut buckets: Vec<(&str, Vec<String>)> = Vec::new();
    for item in findings {
        let summary = item.summary.trim();
        if summary.is_empty() {
            continue;
        }
        if !ATTACK_HINTS.iter().any(|(kind, ..)| *kind == item.kind) {
            continue;
        }
        match buckets.iter_mut().find(|(kind, _)| *kind == item.kind) {
            Some((_, samples)) => samples.push(summary.to_string()),
            None => buckets.push((item.kind.as_str(), vec![summary.to_string()])),
        }
    }
    let mut rows = Vec::new();
    for (kind, tactic, technique, name) in ATTACK_HINTS {
        if let Some((_, samples)) = buckets.iter().find(|(key, _)| key == kind) {
            if !samples.is_empty() {
                rows.push((
                    (*tactic).to_string(),
                    (*technique).to_string(),
                    (*name).to_string(),
                    samples.len(),
                    samples[0].clone(),
                ));
            }
        }
    }
    rows
}

fn trim_logs(logs: &[LogRecord]) -> Vec<LogRecord> {
    let start = logs.len().saturating_sub(MAX_LOG_RECORDS);
    let records = &logs[start..];
    let mut total = 0usize;
    let mut trimmed: Vec<LogRecord> = Vec::new();
    for record in records.iter().rev() {
        let len = record.text.chars().count();
        if trimmed.is_empty() && len > MAX_REPORT_CHARS {
            let mut clipped = record.clone();
            clipped.text = format!(
                "{}\n…（已截断）",
                record.text.chars().take(MAX_REPORT_CHARS).collect::<String>()
            );
            trimmed.push(clipped);
            break;
        }
        total += len;
        if total > MAX_REPORT_CHARS {
            break;
        }
        trimmed.push(record.clone());
    }
    trimmed.reverse();
    trimmed
}

// ---------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------

/// Escape one Markdown table cell so capture-derived text cannot become markup.
pub fn md_cell(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('\n', " ")
}

fn md_fence(text: &str) -> String {
    let mut longest = 0usize;
    let mut run = 0usize;
    for ch in text.chars() {
        if ch == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat((longest + 1).max(3))
}

pub fn render_markdown(
    meta: &ReportMeta,
    logs: &[LogRecord],
    artifacts: &[Artifact],
    sections: Option<&str>,
    generated: Option<&str>,
    findings: &[Finding],
) -> String {
    let selected = normalise_sections(sections);
    let records = trim_logs(logs);
    let generated = generated
        .map(str::to_string)
        .unwrap_or_else(|| Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
    let mut lines: Vec<String> = vec![
        "# Fnet 分析报告".into(),
        String::new(),
        format!("> 生成时间：{generated}"),
        String::new(),
    ];
    for key in &selected {
        let Some(title) = section_title(key) else {
            continue;
        };
        lines.push(format!("## {title}"));
        lines.push(String::new());
        match key.as_str() {
            "summary" => {
                lines.push("| 项目 | 值 |".into());
                lines.push("| --- | --- |".into());
                for (label, value) in summary_rows(meta) {
                    lines.push(format!("| {} | {} |", md_cell(&label), md_cell(&value)));
                }
            }
            "features" => {
                let rows = feature_rows(meta);
                if rows.is_empty() {
                    lines.push("（未记录功能清单）".into());
                } else {
                    lines.push("| # | 功能 | 复选框 |".into());
                    lines.push("| --- | --- | --- |".into());
                    for (index, title, checkbox) in rows {
                        lines.push(format!(
                            "| {index} | {} | `{}` |",
                            md_cell(&title),
                            md_cell(&checkbox)
                        ));
                    }
                }
            }
            "findings" => {
                let rows = finding_rows(findings);
                if !rows.is_empty() {
                    let with_notes = rows.iter().any(|row| !row.6.is_empty());
                    if with_notes {
                        lines.push("| 类别 | 级别 | 帧 | 功能 | 摘要 | 详情 | 标注 |".into());
                        lines.push("| --- | --- | --- | --- | --- | --- | --- |".into());
                    } else {
                        lines.push("| 类别 | 级别 | 帧 | 功能 | 摘要 | 详情 |".into());
                        lines.push("| --- | --- | --- | --- | --- | --- |".into());
                    }
                    for (kind, level, frame, feature, summary, detail, note) in rows {
                        let mut line = format!(
                            "| {} | {} | {} | {} | {} | {} |",
                            md_cell(&kind),
                            md_cell(&level),
                            md_cell(&frame),
                            md_cell(&feature),
                            md_cell(&summary),
                            md_cell(&detail)
                        );
                        if with_notes {
                            line.push_str(&format!(" {} |", md_cell(&note)));
                        }
                        lines.push(line);
                    }
                } else {
                    let highlights = select_findings(&records);
                    if highlights.is_empty() {
                        lines.push("（没有需要特别提示的发现）".into());
                    } else {
                        for record in highlights {
                            lines.push(format!(
                                "- **[{level}]** `{stamp}` {text}",
                                level = record.level,
                                stamp = record.time,
                                text = md_cell(&record.text)
                            ));
                        }
                    }
                }
            }
            "timeline" => {
                let rows = timeline_rows(findings);
                if rows.is_empty() {
                    lines.push("（没有可展示的时间线）".into());
                } else {
                    lines.push("| 时间 | 类别 | 帧 | 功能 | 摘要 |".into());
                    lines.push("| --- | --- | --- | --- | --- |".into());
                    for (time, kind, frame, feature, summary) in rows {
                        lines.push(format!(
                            "| {} | {} | {} | {} | {} |",
                            md_cell(&time),
                            md_cell(&kind),
                            md_cell(&frame),
                            md_cell(&feature),
                            md_cell(&summary)
                        ));
                    }
                }
            }
            "iocs" => {
                let rows = ioc_rows(findings);
                if rows.is_empty() {
                    lines.push("（没有从发现中提取到 IOC，全部为离线汇总）".into());
                } else {
                    lines.push(format!(
                        "共 {} 条（离线汇总自发现记录，未访问任何在线服务）：",
                        rows.len()
                    ));
                    lines.push(String::new());
                    lines.push("| 类型 | 指标 | 次数 | 首现功能 |".into());
                    lines.push("| --- | --- | --- | --- |".into());
                    for (kind, value, count, feature) in rows {
                        lines.push(format!(
                            "| {} | `{}` | {count} | {} |",
                            md_cell(&kind),
                            md_cell(&value),
                            md_cell(&feature)
                        ));
                    }
                }
            }
            "attack" => {
                let rows = attack_rows(findings);
                if rows.is_empty() {
                    lines.push("（没有可映射到 ATT&CK 的发现）".into());
                } else {
                    lines.push("> 提示性映射：仅依据发现类别推断，需结合上下文人工确认。".into());
                    lines.push(String::new());
                    lines.push("| 战术 | 技术 | 名称 | 关联发现 | 示例 |".into());
                    lines.push("| --- | --- | --- | --- | --- |".into());
                    for (tactic, technique, name, count, sample) in rows {
                        lines.push(format!(
                            "| {} | `{}` | {} | {count} | {} |",
                            md_cell(&tactic),
                            md_cell(&technique),
                            md_cell(&name),
                            md_cell(&sample)
                        ));
                    }
                }
            }
            "log" => {
                let text = records
                    .iter()
                    .map(|record| format!("{} {} {}", record.time, record.tag, record.text))
                    .collect::<Vec<_>>()
                    .join("\n");
                let text = text.trim_end_matches('\n');
                if text.is_empty() {
                    lines.push("（没有日志）".into());
                } else {
                    let fence = md_fence(text);
                    lines.push(format!("{fence}text"));
                    lines.push(text.to_string());
                    lines.push(fence);
                }
            }
            "artifacts" => {
                let rows = artifact_rows(artifacts);
                if rows.is_empty() {
                    lines.push("（没有产出文件）".into());
                } else {
                    lines.push("| 文件 | 大小 |".into());
                    lines.push("| --- | --- |".into());
                    for (name, size) in rows {
                        lines.push(format!("| `{}` | {} |", md_cell(&name), md_cell(&size)));
                    }
                }
            }
            "params" => {
                let rows = param_rows(meta);
                if rows.is_empty() {
                    lines.push("（没有额外参数）".into());
                } else {
                    lines.push("| 参数 | 值 |".into());
                    lines.push("| --- | --- |".into());
                    for (name, value) in rows {
                        lines.push(format!("| `{}` | {} |", md_cell(&name), md_cell(&value)));
                    }
                }
            }
            _ => {}
        }
        lines.push(String::new());
    }
    let joined = lines.join("\n");
    format!("{}\n", joined.trim_end_matches('\n'))
}

// ---------------------------------------------------------------------------
// HTML
// ---------------------------------------------------------------------------

const STYLE: &str = r#":root{color-scheme:light dark;--bg:#f7f8fa;--fg:#1f2328;--muted:#6a737d;
--line:#d8dee4;--card:#fff;--accent:#2563eb;--good:#0f7b3f;--warn:#9a6700;
--bad:#b42318;--code:#f0f2f5;--mark:#fff3a3}
@media (prefers-color-scheme:dark){:root{--bg:#161b22;--fg:#e6edf3;
--muted:#9aa4b2;--line:#30363d;--card:#1c2128;--accent:#6ea8fe;
--good:#4ac26b;--warn:#e3b341;--bad:#ff7b72;--code:#21262d;--mark:#5c4b00}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans CJK SC",
"Microsoft YaHei",sans-serif}
main{max-width:1040px;margin:0 auto;padding:32px 20px 64px}
header.report{border-bottom:2px solid var(--line);margin-bottom:20px;
padding-bottom:12px}
h1{margin:0 0 4px;font-size:26px}h2{margin:32px 0 10px;font-size:19px;
border-left:4px solid var(--accent);padding-left:10px}
.meta{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;background:var(--card);
border:1px solid var(--line);border-radius:8px;overflow:hidden}
th,td{padding:6px 10px;border-bottom:1px solid var(--line);text-align:left;
vertical-align:top}tr:last-child td{border-bottom:0}th{background:var(--code);
font-weight:600;white-space:nowrap}td.mono,code{font-family:ui-monospace,
SFMono-Regular,Consolas,"Liberation Mono",monospace;font-size:13px}
ul.findings{list-style:none;padding:0;margin:0}ul.findings li{background:var(--card);
border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:6px;
padding:8px 12px;margin:8px 0}
ul.findings li.warn{border-left-color:var(--warn)}
ul.findings li.error{border-left-color:var(--bad)}
ul.findings li.good{border-left-color:var(--good)}
.lvl{font-weight:700;font-size:12px;text-transform:uppercase;letter-spacing:.04em;
color:var(--muted);margin-right:8px}.stamp{color:var(--muted);font-size:12px;
margin-right:8px}
pre.log{background:var(--code);border:1px solid var(--line);border-radius:8px;
padding:14px;margin:0;white-space:pre-wrap;word-break:break-word;
max-height:80vh;overflow:auto;font-size:12.5px;line-height:1.55}
mark{background:var(--mark);color:inherit;border-radius:3px;padding:0 2px}
.toc{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 0;padding:0;list-style:none}
.toc a{color:var(--accent);text-decoration:none;font-size:13px;border:1px solid
var(--line);border-radius:999px;padding:3px 10px;background:var(--card)}
.empty{color:var(--muted)}
td.ann{color:var(--muted);font-size:13px}
tr.ann-false td{opacity:.7}tr.ann-false td.ann{opacity:1;color:var(--bad);
font-weight:600}
footer{margin-top:40px;border-top:1px solid var(--line);padding-top:12px;
color:var(--muted);font-size:12px}
@media print{:root{--bg:#fff;--fg:#000;--card:#fff;--code:#f5f5f5}
@page{margin:14mm}body{font-size:12px}main{max-width:none;padding:0}
h2{break-after:avoid}section{break-inside:auto}
table,ul.findings{break-inside:auto}tr,ul.findings li{break-inside:avoid}
pre.log{max-height:none;overflow:visible}.toc{display:none}}"#;

fn level_name(level: &str) -> &'static str {
    match level {
        "debug" => "DEBUG",
        "info" => "INFO",
        "good" => "OK",
        "warn" => "WARN",
        "error" => "ERROR",
        _ => "INFO",
    }
}

/// HTML-escape like Python's ``html.escape(..., quote=True)``.
pub fn esc(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

fn flag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)flag\{[^}\r\n]{0,200}\}").unwrap())
}

/// Wrap ``flag{...}`` in ``<mark>`` *after* escaping the surrounding text.
fn flagify(escaped: &str) -> String {
    flag_re()
        .replace_all(escaped, |caps: &regex::Captures| {
            format!("<mark>{}</mark>", &caps[0])
        })
        .into_owned()
}

fn html_table(headers: &[&str], rows: &[Vec<String>], mono: &[usize]) -> String {
    let head: String = headers
        .iter()
        .map(|item| format!("<th>{}</th>", esc(item)))
        .collect();
    let body: String = rows
        .iter()
        .map(|row| {
            let cells: String = row
                .iter()
                .enumerate()
                .map(|(index, cell)| {
                    let css = if mono.contains(&index) { " class=\"mono\"" } else { "" };
                    format!("<td{css}>{}</td>", esc(cell))
                })
                .collect();
            format!("<tr>{cells}</tr>")
        })
        .collect();
    format!("<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>")
}

fn html_findings_table(rows: &[(String, String, String, String, String, String, String)]) -> String {
    let mut headers = vec!["类别", "级别", "帧", "功能", "摘要", "详情"];
    let with_notes = rows.iter().any(|row| !row.6.is_empty());
    if with_notes {
        headers.push("标注");
    }
    let head: String = headers
        .iter()
        .map(|name| format!("<th>{}</th>", esc(name)))
        .collect();
    let false_positive = annotation_name("false_positive");
    let mut body = String::new();
    for row in rows {
        let (kind, level_raw, frame, feature, summary, detail, note) =
            (&row.0, &row.1, &row.2, &row.3, &row.4, &row.5, &row.6);
        let level = if ["debug", "info", "good", "warn", "error"].contains(&level_raw.as_str()) {
            level_raw.as_str()
        } else {
            "info"
        };
        let mut row_class = format!("lvl-{level}");
        if note.starts_with(&false_positive) {
            row_class.push_str(" ann-false");
        }
        let mut cells = format!(
            "<td>{}</td><td><span class=\"lvl\">{}</span></td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td>",
            esc(kind),
            esc(level_name(level)),
            esc(frame),
            esc(feature),
            flagify(&esc(summary)),
            flagify(&esc(detail))
        );
        if with_notes {
            cells.push_str(&format!("<td class=\"ann\">{}</td>", esc(note)));
        }
        body.push_str(&format!("<tr class=\"{row_class}\">{cells}</tr>"));
    }
    format!("<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>")
}

fn html_log(records: &[LogRecord]) -> String {
    let lines: Vec<String> = records
        .iter()
        .map(|record| {
            let level = if ["debug", "info", "good", "warn", "error"].contains(&record.level.as_str()) {
                record.level.as_str()
            } else {
                "info"
            };
            let _ = level;
            format!(
                "{} {} {}",
                esc(&record.time),
                esc(&record.tag),
                esc(&record.text)
            )
        })
        .collect();
    if lines.is_empty() {
        return "<p class=\"empty\">（没有日志）</p>".into();
    }
    format!(
        "<pre class=\"log\">{}</pre>",
        flagify(&lines.join("\n"))
    )
}

pub fn render_html(
    meta: &ReportMeta,
    logs: &[LogRecord],
    artifacts: &[Artifact],
    sections: Option<&str>,
    generated: Option<&str>,
    findings: &[Finding],
) -> String {
    let selected = normalise_sections(sections);
    let records = trim_logs(logs);
    let highlights = select_findings(&records);
    let generated = generated
        .map(str::to_string)
        .unwrap_or_else(|| Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
    let title_source = if !meta.pcap_name.is_empty() {
        meta.pcap_name.clone()
    } else if !meta.pcap.is_empty() {
        meta.pcap.clone()
    } else {
        "任务".into()
    };
    let title = format!("Fnet 分析报告 · {title_source}");
    let toc: String = selected
        .iter()
        .filter_map(|key| section_title(key).map(|title| (key, title)))
        .map(|(key, title)| format!("<li><a href=\"#section-{key}\">{}</a></li>", esc(title)))
        .collect();
    let id_short: String = meta.id.chars().take(8).collect();
    let mut parts: Vec<String> = vec![
        "<!doctype html>".into(),
        "<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">".into(),
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">".into(),
        "<meta name=\"color-scheme\" content=\"light dark\">".into(),
        format!("<title>{}</title>", esc(&title)),
        format!("<style>{STYLE}</style></head><body><main>"),
        "<header class=\"report\">".into(),
        "<h1>Fnet 分析报告</h1>".into(),
        format!(
            "<div class=\"meta\">生成时间：{} · 任务 {}</div>",
            esc(&generated),
            esc(&id_short)
        ),
        format!("<ul class=\"toc\">{toc}</ul>"),
        "</header>".into(),
    ];
    for key in &selected {
        let Some(section_title) = section_title(key) else {
            continue;
        };
        parts.push(format!("<section id=\"section-{key}\">"));
        parts.push(format!("<h2>{}</h2>", esc(section_title)));
        match key.as_str() {
            "summary" => {
                let rows: Vec<Vec<String>> = summary_rows(meta)
                    .into_iter()
                    .map(|(label, value)| vec![label, value])
                    .collect();
                parts.push(html_table(&["项目", "值"], &rows, &[1]));
            }
            "features" => {
                let rows = feature_rows(meta);
                if rows.is_empty() {
                    parts.push("<p class=\"empty\">（未记录功能清单）</p>".into());
                } else {
                    let table_rows: Vec<Vec<String>> = rows
                        .into_iter()
                        .map(|(index, title, checkbox)| vec![index.to_string(), title, checkbox])
                        .collect();
                    parts.push(html_table(&["#", "功能", "复选框"], &table_rows, &[2]));
                }
            }
            "findings" => {
                let rows = finding_rows(findings);
                if !rows.is_empty() {
                    parts.push(html_findings_table(&rows));
                } else if highlights.is_empty() {
                    parts.push("<p class=\"empty\">（没有需要特别提示的发现）</p>".into());
                } else {
                    parts.push("<ul class=\"findings\">".into());
                    for record in &highlights {
                        let level = if ["debug", "info", "good", "warn", "error"]
                            .contains(&record.level.as_str())
                        {
                            record.level.as_str()
                        } else {
                            "info"
                        };
                        parts.push(format!(
                            "<li class=\"{}\"><span class=\"lvl\">{}</span><span class=\"stamp\">{}</span><span>{}</span></li>",
                            esc(level),
                            esc(level_name(level)),
                            esc(&record.time),
                            flagify(&esc(&record.text))
                        ));
                    }
                    parts.push("</ul>".into());
                }
            }
            "timeline" => {
                let rows = timeline_rows(findings);
                if rows.is_empty() {
                    parts.push("<p class=\"empty\">（没有可展示的时间线）</p>".into());
                } else {
                    let table_rows: Vec<Vec<String>> = rows
                        .into_iter()
                        .map(|(time, kind, frame, feature, summary)| {
                            vec![time, kind, frame, feature, summary]
                        })
                        .collect();
                    parts.push(html_table(
                        &["时间", "类别", "帧", "功能", "摘要"],
                        &table_rows,
                        &[0, 2],
                    ));
                }
            }
            "iocs" => {
                let rows = ioc_rows(findings);
                if rows.is_empty() {
                    parts.push(
                        "<p class=\"empty\">（没有从发现中提取到 IOC，全部为离线汇总）</p>"
                            .into(),
                    );
                } else {
                    parts.push(format!(
                        "<p class=\"meta\">共 {} 条（离线汇总自发现记录，未访问任何在线服务）</p>",
                        rows.len()
                    ));
                    let table_rows: Vec<Vec<String>> = rows
                        .into_iter()
                        .map(|(kind, value, count, feature)| {
                            vec![kind, value, count.to_string(), feature]
                        })
                        .collect();
                    parts.push(html_table(
                        &["类型", "指标", "次数", "首现功能"],
                        &table_rows,
                        &[1],
                    ));
                }
            }
            "attack" => {
                let rows = attack_rows(findings);
                if rows.is_empty() {
                    parts.push("<p class=\"empty\">（没有可映射到 ATT&CK 的发现）</p>".into());
                } else {
                    parts.push(
                        "<p class=\"meta\">提示性映射：仅依据发现类别推断，需结合上下文人工确认。</p>"
                            .into(),
                    );
                    let table_rows: Vec<Vec<String>> = rows
                        .into_iter()
                        .map(|(tactic, technique, name, count, sample)| {
                            vec![tactic, technique, name, count.to_string(), sample]
                        })
                        .collect();
                    parts.push(html_table(
                        &["战术", "技术", "名称", "关联发现", "示例"],
                        &table_rows,
                        &[1],
                    ));
                }
            }
            "log" => parts.push(html_log(&records)),
            "artifacts" => {
                let rows = artifact_rows(artifacts);
                if rows.is_empty() {
                    parts.push("<p class=\"empty\">（没有产出文件）</p>".into());
                } else {
                    let table_rows: Vec<Vec<String>> =
                        rows.into_iter().map(|(name, size)| vec![name, size]).collect();
                    parts.push(html_table(&["文件", "大小"], &table_rows, &[0]));
                }
            }
            "params" => {
                let rows = param_rows(meta);
                if rows.is_empty() {
                    parts.push("<p class=\"empty\">（没有额外参数）</p>".into());
                } else {
                    let table_rows: Vec<Vec<String>> =
                        rows.into_iter().map(|(name, value)| vec![name, value]).collect();
                    parts.push(html_table(&["参数", "值"], &table_rows, &[0, 1]));
                }
            }
            _ => {}
        }
        parts.push("</section>".into());
    }
    parts.push(format!(
        "<footer>Fnet · {} · 使用浏览器打印可另存为 PDF。</footer>",
        esc(&status_name(&meta.status))
    ));
    parts.push("</main></body></html>".into());
    parts.join("")
}

/// Atomic write: temp file in the destination directory + rename.
pub fn atomic_write(path: &Path, text: &str) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
        ^ (std::process::id() as u128);
    let mut temp = parent.join(format!(".{name}.{seed}.tmp"));
    for attempt in 0..1000 {
        if !temp.exists() {
            break;
        }
        seed = seed.wrapping_add(1);
        temp = parent.join(format!(".{name}.{seed}.{attempt}.tmp"));
    }
    let result = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&temp)?;
        file.write_all(text.as_bytes())?;
        file.flush()?;
        drop(file);
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Render ``report.md`` / ``report.html`` next to a job's ``report.txt``.
pub fn write_reports(
    output_dir: &Path,
    meta: &ReportMeta,
    logs: &[LogRecord],
    artifacts: &[Artifact],
    sections: Option<&str>,
    findings: &[Finding],
    status: Option<&str>,
) -> BTreeMap<String, PathBuf> {
    let mut effective = meta.clone();
    if let Some(status) = status {
        effective.status = status.to_string();
    }
    let generated = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mut written = BTreeMap::new();
    for (suffix, html) in [("md", false), ("html", true)] {
        let path = output_dir.join(format!("report.{suffix}"));
        let content = if html {
            render_html(
                &effective,
                logs,
                artifacts,
                sections,
                Some(&generated),
                findings,
            )
        } else {
            render_markdown(
                &effective,
                logs,
                artifacts,
                sections,
                Some(&generated),
                findings,
            )
        };
        if atomic_write(&path, &content).is_ok() {
            written.insert(suffix.to_string(), path);
        }
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::make;
    use serde_json::json;

    fn meta() -> ReportMeta {
        ReportMeta {
            id: "0123456789abcdef".into(),
            pcap: "/tmp/cap.pcap".into(),
            pcap_name: "cap.pcap".into(),
            kind: "pcap".into(),
            features: vec!["checkBox_10".into()],
            feature_titles: vec!["关键字检测".into()],
            params: {
                let mut map = Map::new();
                map.insert("key".into(), json!("value"));
                map
            },
            status: "done".into(),
            created: Some("2026-01-02T03:04:05".into()),
            started: Some("2026-01-02T03:04:05".into()),
            finished: Some("2026-01-02T03:04:06".into()),
        }
    }

    #[test]
    fn sections_and_meta_rows() {
        assert_eq!(SECTIONS.len(), 9);
        assert_eq!(DEFAULT_SECTIONS.len(), 8);
        assert_eq!(normalise_sections(None).len(), 8);
        assert_eq!(
            normalise_sections(Some("log,summary")),
            vec!["summary".to_string(), "log".to_string()]
        );
        assert_eq!(normalise_sections(Some("bogus")).len(), 8);
        assert_eq!(section_catalogue().len(), 9);
        assert_eq!(status_name("done"), "完成");
        assert_eq!(status_name("weird"), "weird");
        assert_eq!(status_name(""), "未知");
        let rows = summary_rows(&meta());
        assert_eq!(rows[0], ("流量包".into(), "/tmp/cap.pcap".into()));
        assert_eq!(rows[2], ("状态".into(), "完成".into()));
        assert_eq!(feature_rows(&meta())[0], (1, "关键字检测".into(), "checkBox_10".into()));
        assert_eq!(param_rows(&meta()), vec![("key".to_string(), "value".to_string())]);
        assert_eq!(fmt_size(Some(0.0)), "0 B");
        assert_eq!(fmt_size(Some(500.0)), "500 B");
        assert_eq!(fmt_size(Some(1024.0)), "1.0 KB");
        assert_eq!(fmt_size(Some(1024.0 * 1024.0)), "1.0 MB");
    }

    #[test]
    fn artifact_filtering() {
        assert!(is_analysis_artifact("findings.json"));
        assert!(is_analysis_artifact("sub/log_iocs.csv"));
        assert!(is_analysis_artifact("cs_README.txt"));
        assert!(!is_analysis_artifact("flag.txt"));
        let rows = artifact_rows(&[
            Artifact { name: "report.txt".into(), size: 10 },
            Artifact { name: "findings.csv".into(), size: 10 },
            Artifact { name: "flag.txt".into(), size: 2048 },
        ]);
        assert_eq!(rows, vec![("flag.txt".to_string(), "2.0 KB".to_string())]);
    }

    #[test]
    fn markdown_report_escapes_and_renders_sections() {
        let f = make("flag", "flag{demo}", "7", "detail | <x>", "good", "关键字检测", "checkBox_10", "", None);
        let logs = vec![LogRecord {
            seq: 1,
            time: "03:04:05".into(),
            level: "good".into(),
            text: "flag{demo}".into(),
            tag: "[+]".into(),
        }];
        let md = render_markdown(
            &meta(),
            &logs,
            &[],
            Some("summary,findings,log,params"),
            Some("2026-01-02 03:04:06"),
            std::slice::from_ref(&f),
        );
        assert!(md.starts_with("# Fnet 分析报告\n\n> 生成时间：2026-01-02 03:04:06"));
        assert!(md.contains("## 概要"));
        assert!(md.contains("| 流量包 | /tmp/cap.pcap |"));
        assert!(md.contains("## 关键发现"));
        assert!(md.contains("| Flag | good | 7 | 关键字检测 | flag{demo} | detail \\| &lt;x&gt; |"));
        assert!(md.contains("```text"));
        assert!(md.contains("03:04:05 [+] flag{demo}"));
        assert!(md.contains("| `key` | value |"));
        assert!(md.contains("## 完整日志"));
        assert!(md.contains("```text\n03:04:05 [+] flag{demo}\n```"));
        assert!(md.contains("## 分析参数"));
        assert!(md.ends_with('\n'));
    }

    #[test]
    fn html_report_escapes_capture_text() {
        let f = make(
            "flag",
            "flag{x} <script>alert(1)</script>",
            "7",
            "img <img src=x onerror=alert(1)>",
            "good",
            "f",
            "c",
            "",
            None,
        );
        let logs = vec![LogRecord {
            seq: 1,
            time: "03:04:05".into(),
            level: "good".into(),
            text: "<script>alert('x')</script> flag{log}".into(),
            tag: "[+]".into(),
        }];
        let html = render_html(
            &meta(),
            &logs,
            &[],
            Some("summary,findings,log"),
            Some("2026-01-02 03:04:06"),
            std::slice::from_ref(&f),
        );
        assert!(html.starts_with("<!doctype html>"));
        assert!(html.contains("<title>Fnet 分析报告 · cap.pcap</title>"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("<mark>flag{x}</mark>"));
        assert!(html.contains("alert(&#x27;x&#x27;)"));
        assert!(html.contains("id=\"section-summary\""));
        assert!(html.ends_with("</main></body></html>"));
    }

    #[test]
    fn ioc_attack_and_timeline_rows() {
        let findings = vec![
            make("credential", "login admin from 10.0.0.5 http://ctf.local/login", "1", "hash d41d8cd98f00b204e9800998ecf8427e", "good", "f", "c", "", None),
            make("dns", "query example.com", "2", "", "good", "f", "c", "", None),
            make("http", "noise", "3", "", "warn", "f", "c", "", None),
        ];
        let iocs = ioc_rows(&findings);
        let kinds: Vec<&str> = iocs.iter().map(|(kind, ..)| kind.as_str()).collect();
        assert!(kinds.contains(&"URL"));
        assert!(kinds.contains(&"IP"));
        assert!(kinds.contains(&"MD5"));
        let attack = attack_rows(&findings);
        assert_eq!(attack.len(), 2);
        assert_eq!(attack[0].1, "T1555");
        assert_eq!(attack[1].1, "T1071.004");
        let timeline = timeline_rows(&findings);
        assert_eq!(timeline.len(), 2);
        let rows = finding_rows(&findings);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, "凭据");
    }

    #[test]
    fn parse_report_text_recovers_log_lines() {
        let text = "Fnet 分析报告\n============================================================\n流量包: x\n============================================================\n\n03:04:05 [*] first\n03:04:06 [+] second\ncontinued\n";
        let records = parse_report_text(text);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].text, "first");
        assert_eq!(records[1].text, "second\ncontinued");
        assert_eq!(records[1].level, "good");
    }
}
