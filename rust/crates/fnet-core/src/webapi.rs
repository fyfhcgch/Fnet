//! Helpers shared by the WebUI server and the MCP stdio server.
//!
//! The Python implementation keeps batch queues, annotations, report export
//! and custom-rule parsing on ``JobManager`` / ``fnet.utils.rules``.  The Rust
//! core keeps the job lifecycle in ``job.rs``; everything the HTTP layer needs
//! on top of it lives here so ``fnet-web`` stays a thin transport adapter.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use parking_lot::Mutex;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::context::CancelToken;
use crate::findings::{self, Finding};
use crate::job::{now_iso, Job, JobManager};
use crate::logger::LogRecord;
use crate::paths;
use crate::tshark::TShark;
use crate::report::{
    self, Artifact, ReportMeta, DEFAULT_SECTIONS, MAX_LOG_RECORDS, MAX_REPORT_FINDINGS,
};

// ---------------------------------------------------------------------------
// Report sources and exports
// ---------------------------------------------------------------------------

pub struct ReportSource {
    pub job: Value,
    pub meta: ReportMeta,
    pub logs: Vec<LogRecord>,
    pub artifacts: Vec<Artifact>,
    pub findings: Vec<Finding>,
}

fn assign_seq(mut items: Vec<Finding>) -> Vec<Finding> {
    for (index, item) in items.iter_mut().enumerate() {
        let seq = (index + 1) as i64;
        item.seq = Some(seq);
        item.id = Some(format!("f{seq:05}"));
    }
    items
}

/// Structured metadata, logs, artifacts and findings for one live or
/// historical job (mirrors ``JobManager.report_source``).
pub fn report_source(manager: &JobManager, job_id: &str) -> Option<ReportSource> {
    if let Some(live) = manager.get(job_id) {
        let (meta, logs, job_value, raw_findings, output) = {
            let job = live.lock();
            let raw: Vec<Value> = job.findings.iter().map(findings::to_json).collect();
            (
                job.report_meta(None),
                job.log.records_since(0, Some(MAX_LOG_RECORDS)),
                job.snapshot(),
                findings::normalise_all(&raw),
                job.output_dir.clone(),
            )
        };
        let artifacts = JobManager::artifacts_in(&output);
        let mut items = assign_seq(raw_findings);
        merge_annotations_findings(manager, job_id, &mut items);
        return Some(ReportSource {
            job: job_value,
            meta,
            logs,
            artifacts,
            findings: items,
        });
    }
    let detail = manager.history_detail(job_id)?;
    let job_value = detail.get("job")?.clone();
    let meta = ReportMeta::from_value(&job_value);
    let logs = report::parse_report_text(
        detail.get("report").and_then(Value::as_str).unwrap_or(""),
    );
    let artifacts: Vec<Artifact> = detail
        .get("artifacts")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| Artifact {
                    name: item
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    size: item.get("size").and_then(Value::as_u64).unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default();
    let found = manager.findings_for(job_id, "", "", "", MAX_REPORT_FINDINGS)?;
    let raw = found
        .get("findings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut items = assign_seq(findings::normalise_all(&raw));
    merge_annotations_findings(manager, job_id, &mut items);
    Some(ReportSource {
        job: job_value,
        meta,
        logs,
        artifacts,
        findings: items,
    })
}

/// Render one report (Markdown or self-contained HTML) for ``/api/report``
/// and the MCP ``get_report`` tool.
pub fn export_report(
    manager: &JobManager,
    job_id: &str,
    fmt: &str,
    sections: Option<&str>,
) -> Option<Value> {
    let source = report_source(manager, job_id)?;
    let raw = fmt.trim().to_lowercase();
    let markdown = matches!(raw.as_str(), "md" | "markdown" | "text/markdown");
    let (suffix, content_type, content) = if markdown {
        (
            "md",
            "text/markdown; charset=utf-8",
            report::render_markdown(
                &source.meta,
                &source.logs,
                &source.artifacts,
                sections,
                None,
                &source.findings,
            ),
        )
    } else {
        (
            "html",
            "text/html; charset=utf-8",
            report::render_html(
                &source.meta,
                &source.logs,
                &source.artifacts,
                sections,
                None,
                &source.findings,
            ),
        )
    };
    let short: String = job_id.chars().take(8).collect();
    Some(json!({
        "filename": format!("fnet-report-{short}.{suffix}"),
        "content": content,
        "content_type": content_type,
        "sections": report::normalise_sections(sections),
    }))
}

/// Combine several jobs into one Markdown/HTML batch report.
pub fn merged_report(
    manager: &JobManager,
    job_ids: &[String],
    fmt: &str,
    sections: Option<&str>,
) -> Option<Value> {
    let mut ordered: Vec<String> = Vec::new();
    for item in job_ids {
        let value = item.trim().to_string();
        if !value.is_empty() && !ordered.contains(&value) {
            ordered.push(value);
        }
    }
    ordered.truncate(50);
    if ordered.is_empty() {
        return None;
    }
    let mut sources: Vec<ReportSource> = Vec::new();
    for job_id in &ordered {
        if let Some(source) = report_source(manager, job_id) {
            sources.push(source);
        }
    }
    if sources.is_empty() {
        return None;
    }
    let mut logs: Vec<LogRecord> = Vec::new();
    let mut artifacts: Vec<Artifact> = Vec::new();
    let mut findings_out: Vec<Finding> = Vec::new();
    let mut titles: Vec<String> = Vec::new();
    let mut checkboxes: Vec<String> = Vec::new();
    let mut created: Vec<String> = Vec::new();
    let mut finished: Vec<String> = Vec::new();
    for source in &sources {
        let job = &source.job;
        let name = job
            .get("pcap_name")
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .or_else(|| job.get("pcap").and_then(Value::as_str))
            .or_else(|| job.get("id").and_then(Value::as_str))
            .unwrap_or("?")
            .to_string();
        logs.push(LogRecord::new(
            0,
            String::new(),
            "info".to_string(),
            format!("===== 批量任务：{name} ====="),
        ));
        logs.extend(source.logs.iter().cloned());
        for item in &source.artifacts {
            artifacts.push(Artifact {
                name: format!("{name}/{}", item.name),
                size: item.size,
            });
        }
        for item in &source.findings {
            let mut entry = item.clone();
            entry.feature = format!("{name} · {}", entry.feature);
            findings_out.push(entry);
        }
        let feature_titles: Vec<String> = job
            .get("feature_titles")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|item| item.as_str().unwrap_or("").to_string())
                    .collect()
            })
            .unwrap_or_default();
        let feature_boxes: Vec<String> = job
            .get("features")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|item| item.as_str().unwrap_or("").to_string())
                    .collect()
            })
            .unwrap_or_default();
        for (title, checkbox) in feature_titles.iter().zip(feature_boxes.iter()) {
            if !titles.contains(title) {
                titles.push(title.clone());
            }
            if !checkboxes.contains(checkbox) {
                checkboxes.push(checkbox.clone());
            }
        }
        if let Some(value) = job.get("created").and_then(Value::as_str) {
            if !value.is_empty() {
                created.push(value.to_string());
            }
        }
        if let Some(value) = job.get("finished").and_then(Value::as_str) {
            if !value.is_empty() {
                finished.push(value.to_string());
            }
        }
    }
    let short_ids: Vec<String> = ordered
        .iter()
        .take(4)
        .map(|id| id.chars().take(4).collect::<String>())
        .collect();
    let mut params = Map::new();
    params.insert("jobs".into(), Value::String(ordered.join(", ")));
    let created_min = created.iter().min().cloned().unwrap_or_default();
    let finished_max = finished.iter().max().cloned().unwrap_or_default();
    let meta = ReportMeta {
        id: format!("batch-{}", short_ids.join("-")),
        pcap: format!("批量分析汇总（{} 个流量包）", sources.len()),
        pcap_name: format!("批量分析汇总（{} 个任务）", sources.len()),
        kind: "pcap".into(),
        features: checkboxes,
        feature_titles: titles,
        params,
        status: "done".into(),
        created: if created_min.is_empty() {
            None
        } else {
            Some(created_min.clone())
        },
        started: if created_min.is_empty() {
            None
        } else {
            Some(created_min)
        },
        finished: if finished_max.is_empty() {
            None
        } else {
            Some(finished_max)
        },
    };
    let raw = fmt.trim().to_lowercase();
    let markdown = matches!(raw.as_str(), "md" | "markdown" | "text/markdown");
    let (suffix, content_type, content) = if markdown {
        (
            "md",
            "text/markdown; charset=utf-8",
            report::render_markdown(
                &meta,
                &logs,
                &artifacts,
                sections,
                None,
                &findings_out,
            ),
        )
    } else {
        (
            "html",
            "text/html; charset=utf-8",
            report::render_html(
                &meta,
                &logs,
                &artifacts,
                sections,
                None,
                &findings_out,
            ),
        )
    };
    Some(json!({
        "filename": format!("fnet-batch-{}-jobs.{suffix}", sources.len()),
        "content": content,
        "content_type": content_type,
        "sections": report::normalise_sections(sections),
        "count": sources.len(),
        "jobs": ordered,
    }))
}

// ---------------------------------------------------------------------------
// Annotations
// ---------------------------------------------------------------------------

pub const ANNOTATION_STATUSES: &[&str] = &["confirmed", "false_positive", "starred"];

pub fn annotations_file(manager: &JobManager, job_id: &str) -> Option<PathBuf> {
    manager
        .output_dir_for(job_id)
        .map(|output| output.join("annotations.json"))
}

/// Persisted human annotations keyed by finding ``seq``.
///
/// ``None`` when the job does not exist, ``{}`` when it has no annotations.
pub fn load_annotations(manager: &JobManager, job_id: &str) -> Option<Map<String, Value>> {
    let path = annotations_file(manager, job_id)?;
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(_) => return Some(Map::new()),
    };
    match serde_json::from_str::<Value>(&text) {
        Ok(Value::Object(map)) => Some(map),
        _ => Some(Map::new()),
    }
}

fn seq_number(value: Option<&Value>) -> Result<i64, String> {
    let raw = match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::String(text)) => text.trim().to_string(),
        Some(other) => other.to_string().trim().to_string(),
    };
    let number: i64 = raw
        .parse()
        .map_err(|_| "seq 必须是正整数".to_string())?;
    if number <= 0 {
        return Err("seq 必须是正整数".to_string());
    }
    Ok(number)
}

/// Set or clear one finding's annotation, persisted per job.
///
/// ``Ok(None)`` when the job does not exist, ``Err`` for validation errors.
pub fn set_annotation(
    manager: &JobManager,
    job_id: &str,
    seq: Option<&Value>,
    status: &str,
    note: &str,
) -> Result<Option<Value>, String> {
    let Some(path) = annotations_file(manager, job_id) else {
        return Ok(None);
    };
    let number = seq_number(seq)?;
    let status = status.trim().to_lowercase();
    let mut note = note.trim().to_string();
    if note.chars().count() > 2000 {
        note = note.chars().take(2000).collect::<String>() + "…";
    }
    if !status.is_empty() && !ANNOTATION_STATUSES.contains(&status.as_str()) {
        return Err("status 仅支持 confirmed / false_positive / starred".to_string());
    }
    let mut notes = load_annotations(manager, job_id).unwrap_or_default();
    let key = number.to_string();
    let text = if status.is_empty() && note.is_empty() {
        notes.remove(&key);
        format!("已清除结果 #{number} 的标注")
    } else {
        notes.insert(
            key,
            json!({"status": status, "note": note, "updated": now_iso()}),
        );
        format!("已保存结果 #{number} 的标注")
    };
    let body = serde_json::to_string_pretty(&Value::Object(notes.clone()))
        .map_err(|err| format!("标注写入失败: {err}"))?;
    report::atomic_write(&path, &body).map_err(|err| format!("标注写入失败: {err}"))?;
    refresh_reports(manager, job_id);
    Ok(Some(json!({"ok": true, "text": text, "annotations": notes})))
}

fn seq_key(item: &Value) -> String {
    match item.get("seq") {
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::String(text)) => text.clone(),
        _ => String::new(),
    }
}

/// Attach persisted annotations onto finding JSON objects (in place, by seq).
pub fn merge_annotations(manager: &JobManager, job_id: &str, items: &mut [Value]) {
    let Some(notes) = load_annotations(manager, job_id) else {
        return;
    };
    if notes.is_empty() {
        return;
    }
    for item in items.iter_mut() {
        let key = seq_key(item);
        if key.is_empty() {
            continue;
        }
        if let Some(record) = notes.get(&key) {
            if let Some(object) = item.as_object_mut() {
                object.insert("annotation".into(), record.clone());
            }
        }
    }
}

fn merge_annotations_findings(manager: &JobManager, job_id: &str, items: &mut [Finding]) {
    let Some(notes) = load_annotations(manager, job_id) else {
        return;
    };
    if notes.is_empty() {
        return;
    }
    for item in items.iter_mut() {
        let key = match item.seq {
            Some(seq) => seq.to_string(),
            None => continue,
        };
        if let Some(record) = notes.get(&key) {
            item.annotation = Some(record.clone());
        }
    }
}

fn split_report_body(text: &str) -> (Vec<String>, Vec<String>) {
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    let separators: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.starts_with(&"=".repeat(60)))
        .map(|(index, _)| index)
        .collect();
    if separators.len() >= 2 {
        let cut = separators[1] + 1;
        (lines[..cut].to_vec(), lines[cut..].to_vec())
    } else {
        (Vec::new(), lines)
    }
}

fn strip_annotation_block(mut body: Vec<String>) -> Vec<String> {
    let mut start = 0usize;
    while start < body.len() && body[start].trim().is_empty() {
        start += 1;
    }
    if start >= body.len() || body[start].trim() != "人工标注:" {
        return body;
    }
    let mut index = start + 1;
    while index < body.len() && body[index].starts_with("  ") {
        index += 1;
    }
    while index < body.len() && body[index].trim().is_empty() {
        index += 1;
    }
    let mut out = body[..start].to_vec();
    out.extend(body[index..].iter().cloned());
    body = out;
    body
}

fn render_plain_report(
    meta: &ReportMeta,
    logs: &[LogRecord],
    findings: &[Finding],
    input_warning: &str,
) -> String {
    let mut lines: Vec<String> = vec![
        "Fnet 分析报告".into(),
        "=".repeat(60),
        format!(
            "{}: {}",
            if meta.kind == "log" { "日志文件" } else { "流量包" },
            meta.pcap
        ),
        format!("任务 ID: {}", meta.id),
        format!(
            "开始时间: {}",
            meta.started.as_deref().unwrap_or("None")
        ),
        format!(
            "结束时间: {}",
            meta.finished.as_deref().unwrap_or("None")
        ),
        format!("状态: {}", meta.status),
    ];
    if !input_warning.is_empty() {
        lines.push(format!("⚠ 输入警告: {input_warning}"));
    }
    lines.push(format!("功能: {}", meta.feature_titles.join("、")));
    lines.push("=".repeat(60));
    lines.push(String::new());
    let notes = report::annotation_lines(findings);
    if !notes.is_empty() {
        lines.push("人工标注:".into());
        lines.extend(notes);
        lines.push(String::new());
    }
    for record in logs {
        lines.push(record.line());
    }
    lines.join("\n")
}

/// Re-render a job's report files after an annotation change (best effort).
fn refresh_reports(manager: &JobManager, job_id: &str) {
    let Some(output) = manager.output_dir_for(job_id) else {
        return;
    };
    if let Some(live) = manager.get(job_id) {
        let status = live.lock().status.clone();
        if status == "queued" || status == "running" {
            return;
        }
        let Some(source) = report_source(manager, job_id) else {
            return;
        };
        let input_warning = live.lock().input_warning.clone();
        let text = render_plain_report(&source.meta, &source.logs, &source.findings, &input_warning);
        let txt_path = output.join("report.txt");
        let _ = report::atomic_write(&txt_path, &text);
        let written = report::write_reports(
            &output,
            &source.meta,
            &source.logs,
            &source.artifacts,
            None,
            &source.findings,
            None,
        );
        {
            let mut guard = live.lock();
            guard.report_path = txt_path.to_string_lossy().to_string();
            guard.report_markdown_path = written
                .get("md")
                .map(|path| path.to_string_lossy().to_string())
                .unwrap_or_default();
            guard.report_html_path = written
                .get("html")
                .map(|path| path.to_string_lossy().to_string())
                .unwrap_or_default();
        }
        return;
    }
    let have_txt = output.join("report.txt").is_file();
    let have_rich = output.join("report.md").is_file() || output.join("report.html").is_file();
    if !have_txt && !have_rich {
        return;
    }
    let Some(source) = report_source(manager, job_id) else {
        return;
    };
    if have_rich {
        let _ = report::write_reports(
            &output,
            &source.meta,
            &source.logs,
            &source.artifacts,
            None,
            &source.findings,
            None,
        );
    }
    if have_txt {
        let path = output.join("report.txt");
        let Ok(text) = fs::read_to_string(&path) else {
            return;
        };
        let (header, body) = split_report_body(&text);
        let mut body = strip_annotation_block(body);
        while !body.is_empty() && body[0].trim().is_empty() {
            body.remove(0);
        }
        let notes = report::annotation_lines(&source.findings);
        let mut lines = header;
        if !notes.is_empty() {
            lines.push(String::new());
            lines.push("人工标注:".into());
            lines.extend(notes);
        }
        if !body.is_empty() {
            lines.push(String::new());
            lines.extend(body);
        }
        let _ = report::atomic_write(&path, &lines.join("\n"));
    }
}

// ---------------------------------------------------------------------------
// Custom rules (regex + YARA subset)
// ---------------------------------------------------------------------------

pub const MAX_RULES: usize = 2000;
pub const MAX_MATCHES: usize = 2000;
pub const MAX_RULE_FILE: u64 = 8 * 1024 * 1024;
pub const MAX_SNIPPET: usize = 240;

/// tshark fields used to recover payload text from a capture.
pub const SCAN_FIELDS: [&str; 9] = [
    "frame.number",
    "frame.time_relative",
    "_ws.col.protocol",
    "data.data",
    "tcp.payload",
    "udp.payload",
    "dns.qry.name",
    "http.request.full_uri",
    "http.host",
];

#[derive(Debug, Clone, Default)]
pub struct Rule {
    pub name: String,
    pub patterns: Vec<Regex>,
    pub mode: String,
    pub count: i64,
    pub expression: String,
    pub level: String,
    pub tags: Vec<String>,
    pub description: String,
}

fn compile_regex(pattern: &str, ignore_case: bool) -> Option<Regex> {
    regex::RegexBuilder::new(pattern)
        .multi_line(true)
        .case_insensitive(ignore_case)
        .size_limit(8 * 1024 * 1024)
        .build()
        .ok()
}

fn python_scalar_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(flag) => if *flag { "True" } else { "False" }.to_string(),
        Value::Null => "None".to_string(),
        other => other.to_string(),
    }
}

fn json_rule_count(value: Option<&Value>) -> i64 {
    let truthy = match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Number(number)) => number.as_f64().map(|v| v != 0.0).unwrap_or(false),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    };
    if !truthy {
        return 1;
    }
    match value {
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|v| v as i64))
            .unwrap_or(1),
        Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(1),
        Some(Value::Bool(_)) => 1,
        _ => 1,
    }
}

fn parse_json_rules(text: &str) -> Vec<Rule> {
    let data: Value = match serde_json::from_str(text) {
        Ok(data) => data,
        Err(_) => return Vec::new(),
    };
    let items = match &data {
        Value::Object(map) => map
            .get("rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        Value::Array(items) => items.clone(),
        _ => return Vec::new(),
    };
    let mut rules = Vec::new();
    for item in items.iter().take(MAX_RULES) {
        let Some(object) = item.as_object() else {
            continue;
        };
        let name = object
            .get("name")
            .or_else(|| object.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() {
            continue;
        }
        let raw_patterns = ["patterns", "pattern", "regex"]
            .iter()
            .filter_map(|key| object.get(*key))
            .find(|value| match value {
                Value::Null => false,
                Value::Bool(flag) => *flag,
                Value::String(text) => !text.is_empty(),
                Value::Number(number) => number.as_f64().map(|v| v != 0.0).unwrap_or(false),
                Value::Array(items) => !items.is_empty(),
                Value::Object(map) => !map.is_empty(),
            });
        let patterns: Vec<String> = match raw_patterns {
            Some(Value::String(text)) => vec![text.clone()],
            Some(Value::Array(items)) => {
                items.iter().map(python_scalar_string).collect()
            }
            _ => continue,
        };
        let compiled: Vec<Regex> = patterns
            .iter()
            .filter_map(|pattern| compile_regex(pattern, false))
            .collect();
        if compiled.is_empty() {
            continue;
        }
        let tags = match object.get("tags") {
            Some(Value::String(text)) if !text.is_empty() => vec![text.clone()],
            Some(Value::Array(items)) => items
                .iter()
                .map(python_scalar_string)
                .collect(),
            _ => Vec::new(),
        };
        let mode = match object.get("mode") {
            Some(Value::Null) | None => "any".to_string(),
            Some(value) => python_scalar_string(value).to_lowercase(),
        };
        let mode = if matches!(mode.as_str(), "any" | "all" | "count") {
            mode
        } else {
            "any".to_string()
        };
        let level = match object.get("level") {
            Some(Value::Null) | None => "warn".to_string(),
            Some(value) => {
                let text = python_scalar_string(value);
                if text.is_empty() {
                    "warn".to_string()
                } else {
                    text.to_lowercase()
                }
            }
        };
        let description = match object.get("description") {
            Some(Value::Null) | None => String::new(),
            Some(value) => python_scalar_string(value),
        };
        rules.push(Rule {
            name,
            patterns: compiled,
            mode,
            count: json_rule_count(object.get("count")),
            expression: String::new(),
            level,
            tags,
            description,
        });
    }
    rules
}

fn string_to_pattern(value: &str, modifiers: &str) -> Option<Regex> {
    let mut pattern = value.to_string();
    let lower = modifiers.to_lowercase();
    let ignore_case = lower.contains("nocase") || lower.split_whitespace().any(|item| item == "i");
    if lower.contains("wide") {
        pattern = pattern
            .chars()
            .map(|ch| ch.to_string())
            .collect::<Vec<_>>()
            .join("\0");
    }
    let body = if pattern.starts_with('/') && pattern.ends_with('/') && pattern.len() >= 2 {
        pattern[1..pattern.len() - 1].to_string()
    } else {
        regex::escape(&pattern)
    };
    compile_regex(&body, ignore_case)
}

/// Extract one YARA block (``meta:`` / ``strings:`` / ``condition:``) without
/// look-around regexes (the Rust ``regex`` crate does not support them).
fn yara_section(body: &str, section: &str, stops: &[&str]) -> Option<String> {
    let mut lines = body.split_inclusive('\n');
    let mut collected = String::new();
    let mut found = false;
    for line in lines.by_ref() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix(section) {
            let rest = rest.trim_start();
            if let Some(after_colon) = rest.strip_prefix(':') {
                found = true;
                let inline = after_colon.trim();
                if !inline.is_empty() {
                    collected.push_str(inline);
                    collected.push('\n');
                }
                break;
            }
        }
    }
    if !found {
        return None;
    }
    for line in lines {
        let trimmed = line.trim_start();
        let mut stop = false;
        for name in stops {
            if let Some(rest) = trimmed.strip_prefix(name) {
                if rest.trim_start().starts_with(':') {
                    stop = true;
                    break;
                }
            }
        }
        if stop {
            break;
        }
        collected.push_str(line);
    }
    Some(collected)
}

fn parse_yara_rules(text: &str) -> Vec<Rule> {
    let Ok(header_re) = Regex::new(
        r"(?ms)^\s*rule\s+([A-Za-z0-9_]+)\s*(?::\s*([\w\s,]+))?\{",
    ) else {
        return Vec::new();
    };
    let mut rules = Vec::new();
    let mut rest = text;
    while let Some(captures) = header_re.captures(rest) {
        let whole = captures.get(0).unwrap();
        let name = captures.get(1).map(|m| m.as_str().to_string()).unwrap_or_default();
        let tags: Vec<String> = captures
            .get(2)
            .map(|m| {
                m.as_str()
                    .split(|ch: char| ch.is_whitespace() || ch == ',')
                    .filter(|part| !part.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let body_start = whole.end();
        let after = &rest[body_start..];
        // Find the closing brace at the start of a line (Python regex requires
        // ``^\s*\}``); rules without one are rejected like Python.
        let mut end_offset = after.len();
        let mut line_start = 0usize;
        let mut brace_end = after.len();
        let mut closed = false;
        for line in after.split_inclusive('\n') {
            let trimmed = line.trim_start();
            if trimmed.starts_with('}') {
                end_offset = line_start;
                brace_end = line_start + (line.len() - trimmed.len()) + 1;
                closed = true;
                break;
            }
            line_start += line.len();
        }
        let body = &after[..end_offset];
        let consumed = body_start + brace_end;
        rest = if consumed <= rest.len() {
            &rest[consumed..]
        } else {
            ""
        };
        if !closed {
            continue;
        }
        if rules.len() >= MAX_RULES {
            break;
        }
        let mut rule = Rule {
            name,
            patterns: Vec::new(),
            mode: "any".into(),
            count: 1,
            expression: String::new(),
            level: "warn".into(),
            tags,
            description: String::new(),
        };
        if let Some(meta_text) = yara_section(body, "meta", &["strings", "condition"]) {
            if let Ok(pair_re) = Regex::new(r#"(\w+)\s*=\s*"([^"]*)""#) {
                for pair in pair_re.captures_iter(&meta_text) {
                    let key = pair.get(1).map(|m| m.as_str()).unwrap_or("");
                    let value = pair.get(2).map(|m| m.as_str()).unwrap_or("");
                    if key == "description" || key == "desc" {
                        rule.description = value.to_string();
                    } else if key == "severity" || key == "level" {
                        rule.level = value.trim().to_lowercase();
                    }
                }
            }
        }
        let mut patterns: Vec<Regex> = Vec::new();
        if let Some(strings_text) = yara_section(body, "strings", &["condition"]) {
            for line in strings_text.lines() {
                let line = line.trim();
                if !line.starts_with('$') {
                    continue;
                }
                let Some((_, value)) = line.split_once('=') else {
                    continue;
                };
                let mut value = value.trim().to_string();
                let mut modifiers = String::new();
                if value.starts_with('/') {
                    if let Some(end) = value.rfind('/') {
                        if end > 0 {
                            modifiers = value[end + 1..].to_string();
                            value = value[..=end].to_string();
                        }
                    }
                } else if value.starts_with('"') {
                    if let Some(end) = value[1..].find('"') {
                        let end = end + 1;
                        modifiers = value[end + 1..].to_string();
                        value = value[..=end].to_string();
                    }
                }
                if value.starts_with('"') && value.ends_with('"') && value.len() >= 2 {
                    value = value[1..value.len() - 1].to_string();
                }
                if let Some(pattern) = string_to_pattern(&value, &modifiers) {
                    patterns.push(pattern);
                }
            }
        }
        rule.patterns = patterns;
        if let Some(condition_text) = yara_section(body, "condition", &[]) {
            let text_condition = condition_text.trim();
            let lowered = text_condition.to_lowercase();
            let count_re = Regex::new(r"(\d+)\s+of\s+them").ok();
            if let Some(captures) = count_re.as_ref().and_then(|re| re.captures(&lowered)) {
                rule.mode = "count".into();
                rule.count = captures
                    .get(1)
                    .and_then(|m| m.as_str().parse::<i64>().ok())
                    .unwrap_or(1);
            } else if lowered.contains("all of them") {
                rule.mode = "all".into();
            } else if lowered.contains("any of them") {
                rule.mode = "any".into();
            } else if !text_condition.is_empty() && text_condition.contains('$') {
                rule.mode = "expr".into();
                rule.expression = text_condition.to_string();
            } else if !rule.patterns.is_empty() {
                rule.mode = "any".into();
            }
        }
        if !rule.patterns.is_empty() {
            rules.push(rule);
        }
    }
    rules
}

fn parse_line_rules(text: &str) -> Vec<Rule> {
    let Ok(named_re) = Regex::new(r"^([A-Za-z0-9_.\-]+)\s*[=:]\s*(.+)$") else {
        return Vec::new();
    };
    let mut rules = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if rules.len() >= MAX_RULES {
            break;
        }
        let number = index + 1;
        let mut name = format!("line_{number}");
        let mut body = line.to_string();
        if !line.starts_with('(') && !line.starts_with('[') && !line.starts_with('\\') {
            if let Some(captures) = named_re.captures(line) {
                name = captures.get(1).map(|m| m.as_str()).unwrap_or("").to_string();
                body = captures
                    .get(2)
                    .map(|m| m.as_str().trim().to_string())
                    .unwrap_or_default();
            }
        }
        if let Some(pattern) = compile_regex(&body, false) {
            rules.push(Rule {
                name,
                patterns: vec![pattern],
                mode: "any".into(),
                count: 1,
                expression: String::new(),
                level: "warn".into(),
                tags: Vec::new(),
                description: String::new(),
            });
        }
    }
    rules
}

/// Detect the rule syntax and parse it into rules.
pub fn parse_rules(text: &str, suffix: &str) -> Vec<Rule> {
    let trimmed = text.trim_start();
    if suffix.eq_ignore_ascii_case(".json")
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
    {
        return parse_json_rules(text);
    }
    let is_yara = Regex::new(r"(?m)^\s*rule\s+[A-Za-z0-9_]+\s*(?::|\{)")
        .map(|re| re.is_match(text))
        .unwrap_or(false);
    if is_yara {
        parse_yara_rules(text)
    } else {
        parse_line_rules(text)
    }
}

/// Load and validate a rule file, returning a Chinese error on bad input.
pub fn load_rules(path: &str) -> Result<Vec<Rule>, String> {
    let target = paths::expanduser(path);
    if !target.is_file() {
        return Err(format!("规则文件不存在: {}", target.display()));
    }
    if let Ok(meta) = fs::metadata(&target) {
        if meta.len() > MAX_RULE_FILE {
            return Err("规则文件过大（上限 8 MiB）".to_string());
        }
    }
    let text = fs::read_to_string(&target).unwrap_or_default();
    let suffix = target
        .extension()
        .map(|ext| format!(".{}", ext.to_string_lossy()))
        .unwrap_or_default();
    let rules = parse_rules(&text, &suffix);
    if rules.is_empty() {
        return Err("规则文件中没有可用的规则".to_string());
    }
    Ok(rules)
}

pub fn rule_names(rules: &[Rule], limit: usize) -> Vec<String> {
    rules.iter().take(limit).map(|rule| rule.name.clone()).collect()
}

#[derive(Debug, Clone, Default)]
pub struct RuleMatch {
    pub rule: String,
    pub tags: Vec<String>,
    pub level: String,
    pub frame: String,
    pub time: String,
    pub protocol: String,
    pub hits: usize,
    pub summary: String,
    pub detail: String,
}

enum ExprToken {
    And,
    Or,
    Not,
    LParen,
    RParen,
    Value(bool),
}

fn eval_rule_expression(expression: &str, flags: &[bool]) -> bool {
    let fallback = || flags.iter().any(|flag| *flag);
    let Ok(token_re) = Regex::new(r"\$[A-Za-z0-9_]+|and|or|not|\(|\)") else {
        return fallback();
    };
    let lowered = expression.to_lowercase();
    let mut tokens: Vec<ExprToken> = Vec::new();
    for found in token_re.find_iter(&lowered) {
        let token = found.as_str();
        tokens.push(match token {
            "and" => ExprToken::And,
            "or" => ExprToken::Or,
            "not" => ExprToken::Not,
            "(" => ExprToken::LParen,
            ")" => ExprToken::RParen,
            _ => {
                let name = &token[1..];
                let value = if let Some(rest) = name.strip_prefix('s') {
                    rest.parse::<usize>()
                        .ok()
                        .filter(|index| *index >= 1 && *index <= flags.len())
                        .map(|index| flags[index - 1])
                        .unwrap_or(false)
                } else if name.len() == 1 {
                    let letter = name.chars().next().unwrap_or('a');
                    let index = (letter as usize).saturating_sub('a' as usize);
                    flags.get(index).copied().unwrap_or(false)
                } else {
                    false
                };
                ExprToken::Value(value)
            }
        });
    }
    if tokens.is_empty() {
        return fallback();
    }
    struct Parser<'a> {
        tokens: &'a [ExprToken],
        index: usize,
    }
    impl<'a> Parser<'a> {
        fn peek(&self) -> Option<&ExprToken> {
            self.tokens.get(self.index)
        }
        fn parse_or(&mut self) -> Option<bool> {
            let mut value = self.parse_and()?;
            while matches!(self.peek(), Some(ExprToken::Or)) {
                self.index += 1;
                let right = self.parse_and()?;
                value = value || right;
            }
            Some(value)
        }
        fn parse_and(&mut self) -> Option<bool> {
            let mut value = self.parse_not()?;
            while matches!(self.peek(), Some(ExprToken::And)) {
                self.index += 1;
                let right = self.parse_not()?;
                value = value && right;
            }
            Some(value)
        }
        fn parse_not(&mut self) -> Option<bool> {
            if matches!(self.peek(), Some(ExprToken::Not)) {
                self.index += 1;
                return self.parse_not().map(|value| !value);
            }
            self.parse_primary()
        }
        fn parse_primary(&mut self) -> Option<bool> {
            match self.peek() {
                Some(ExprToken::Value(value)) => {
                    let value = *value;
                    self.index += 1;
                    Some(value)
                }
                Some(ExprToken::LParen) => {
                    self.index += 1;
                    let value = self.parse_or()?;
                    if !matches!(self.peek(), Some(ExprToken::RParen)) {
                        return None;
                    }
                    self.index += 1;
                    Some(value)
                }
                _ => None,
            }
        }
    }
    let mut parser = Parser {
        tokens: &tokens,
        index: 0,
    };
    match parser.parse_or() {
        Some(value) if parser.index == tokens.len() => value,
        _ => fallback(),
    }
}

impl Rule {
    /// Return ``(matched, hit_count)`` for one text blob.
    pub fn matches(&self, text: &str) -> (bool, usize) {
        if self.patterns.is_empty() {
            return (false, 0);
        }
        let flags: Vec<bool> = self
            .patterns
            .iter()
            .map(|pattern| pattern.is_match(text))
            .collect();
        let hits = flags.iter().filter(|matched| **matched).count();
        let matched = match self.mode.as_str() {
            "all" => hits == self.patterns.len(),
            "count" => hits as i64 >= self.count.max(1),
            "expr" => eval_rule_expression(&self.expression, &flags),
            _ => hits > 0,
        };
        (matched, hits)
    }
}

fn snippet(text: &str, pattern: Option<&Regex>) -> String {
    if let Some(re) = pattern {
        if let Some(found) = re.find(text) {
            let char_start = text[..found.start()].chars().count();
            let start = char_start.saturating_sub(40);
            return text
                .chars()
                .skip(start)
                .take(MAX_SNIPPET)
                .collect::<String>()
                .replace('\n', " ");
        }
    }
    text.chars()
        .take(MAX_SNIPPET)
        .collect::<String>()
        .replace('\n', " ")
}

/// Match every rule against one payload and return finding dictionaries.
pub fn match_text(
    rules: &[Rule],
    text: &str,
    frame: &str,
    time: &str,
    protocol: &str,
) -> Vec<RuleMatch> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    for rule in rules {
        let (matched, count) = rule.matches(text);
        if !matched {
            continue;
        }
        let excerpt = snippet(text, rule.patterns.first());
        let label = if rule.description.is_empty() {
            rule.name.clone()
        } else {
            format!("{}（{}）", rule.name, rule.description)
        };
        let level = if findings::is_valid_level(&rule.level) {
            rule.level.clone()
        } else {
            "warn".to_string()
        };
        let protocol_label = if protocol.is_empty() { "数据" } else { protocol };
        let frame_label = if frame.is_empty() { "-" } else { frame };
        hits.push(RuleMatch {
            rule: rule.name.clone(),
            tags: rule.tags.clone(),
            level,
            frame: frame.to_string(),
            time: time.to_string(),
            protocol: protocol.to_string(),
            hits: count,
            summary: format!("自定义规则命中：{label}"),
            detail: format!(
                "{protocol_label} 帧 {frame_label} 命中 {count}/{} 个表达式；片段：{excerpt}",
                rule.patterns.len()
            ),
        });
        if hits.len() >= MAX_MATCHES {
            break;
        }
    }
    hits
}

/// Decode one tshark hex payload field, tolerating separators.
pub fn decode_payload(value: &str) -> String {
    let raw: String = value.chars().filter(|ch| ch.is_ascii_hexdigit()).collect();
    if raw.len() < 2 || raw.len() % 2 != 0 {
        return String::new();
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut bytes = Vec::with_capacity(chars.len() / 2);
    for pair in chars.chunks_exact(2) {
        let high = pair[0].to_digit(16).unwrap_or(0) as u8;
        let low = pair[1].to_digit(16).unwrap_or(0) as u8;
        bytes.push((high << 4) | low);
    }
    match String::from_utf8(bytes.clone()) {
        Ok(text) => text,
        Err(_) => bytes.iter().map(|byte| *byte as char).collect(),
    }
}

/// Scan packet payloads in a capture and return rule hits.
pub fn scan_pcap(
    rules: &[Rule],
    pcap: &str,
    tshark: Option<&TShark>,
    cancel: Option<&CancelToken>,
    limit: usize,
) -> Vec<RuleMatch> {
    let Some(tshark) = tshark else {
        return Vec::new();
    };
    if rules.is_empty() {
        return Vec::new();
    }
    let fields: Vec<String> = SCAN_FIELDS.iter().map(|item| item.to_string()).collect();
    let rows = tshark.fields(pcap, &fields, "", None, cancel, false);
    let mut found: Vec<RuleMatch> = Vec::new();
    for row in rows {
        if cancel.map(|token| token.is_set()).unwrap_or(false) {
            break;
        }
        let mut values = row;
        values.resize(fields.len(), String::new());
        let frame = values[0].clone();
        let time = values[1].clone();
        let protocol = values[2].clone();
        let mut chunks: Vec<String> = Vec::new();
        for (index, field_value) in values.iter().enumerate().skip(3) {
            if field_value.is_empty() {
                continue;
            }
            let text = if index <= 5 {
                decode_payload(field_value)
            } else {
                field_value.clone()
            };
            if !text.is_empty() {
                chunks.push(text);
            }
        }
        if chunks.is_empty() {
            continue;
        }
        let payload = chunks.join("\n");
        found.extend(match_text(rules, &payload, &frame, &time, &protocol));
        if found.len() >= limit {
            break;
        }
    }
    found.truncate(limit);
    found
}

// ---------------------------------------------------------------------------
// Batch queue
// ---------------------------------------------------------------------------

struct BatchState {
    pending: VecDeque<String>,
    concurrency: usize,
    paused: bool,
    active: HashSet<String>,
}

/// Queue controller for ``POST /api/batch`` and the ``/api/batch/*`` routes.
///
/// Mirrors ``JobManager.submit_batch`` and friends from Python: at most
/// ``concurrency`` jobs run at a time, the queue can be paused, reordered and
/// individual queued jobs can be cancelled.
#[derive(Clone)]
pub struct BatchManager {
    manager: JobManager,
    state: Arc<Mutex<BatchState>>,
}

impl BatchManager {
    pub fn new(manager: JobManager) -> Self {
        BatchManager {
            manager,
            state: Arc::new(Mutex::new(BatchState {
                pending: VecDeque::new(),
                concurrency: 1,
                paused: false,
                active: HashSet::new(),
            })),
        }
    }

    pub fn manager(&self) -> &JobManager {
        &self.manager
    }

    fn parse_concurrency(value: Option<&Value>, limit: usize) -> usize {
        let raw = match value {
            Some(Value::Number(number)) => number.as_i64().unwrap_or(1),
            Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(1),
            Some(Value::Bool(flag)) => {
                if *flag {
                    1
                } else {
                    1
                }
            }
            _ => 1,
        };
        let value = raw.clamp(1, 8) as usize;
        if limit > 0 {
            value.min(limit)
        } else {
            value
        }
    }

    pub fn submit_batch(
        &self,
        pcaps: &[String],
        checkboxes: &[String],
        params: Map<String, Value>,
        concurrency: Option<&Value>,
        shards: u32,
    ) -> Result<Vec<Arc<Mutex<Job>>>, String> {
        if pcaps.is_empty() {
            return Err("批量分析至少需要一个输入文件".to_string());
        }
        let mut jobs: Vec<Arc<Mutex<Job>>> = Vec::new();
        for pcap in pcaps {
            match self.manager.create(pcap, checkboxes, params.clone(), shards) {
                Ok(job) => jobs.push(job),
                Err(err) => {
                    let message = match err {
                        crate::job::JobError::NotFound(text)
                        | crate::job::JobError::Invalid(text)
                        | crate::job::JobError::Io(text) => text,
                    };
                    for job in &jobs {
                        let id = job.lock().id.clone();
                        job.lock().status = "cancelled".into();
                        let _ = self.manager.delete_history(&id);
                    }
                    return Err(message);
                }
            }
        }
        let concurrency = Self::parse_concurrency(concurrency, jobs.len());
        let ids: Vec<String> = jobs.iter().map(|job| job.lock().id.clone()).collect();
        for job in &jobs {
            job.lock().batch = true;
        }
        {
            let mut state = self.state.lock();
            state.concurrency = concurrency;
            for id in ids {
                state.pending.push_back(id);
            }
        }
        self.drain();
        Ok(jobs)
    }

    fn drain(&self) {
        loop {
            let next = {
                let mut state = self.state.lock();
                if state.paused
                    || state.active.len() >= state.concurrency
                    || state.pending.is_empty()
                {
                    return;
                }
                let mut picked = None;
                while let Some(id) = state.pending.pop_front() {
                    let runnable = self
                        .manager
                        .get(&id)
                        .map(|job| job.lock().status == "queued")
                        .unwrap_or(false);
                    if runnable {
                        picked = Some(id);
                        break;
                    }
                }
                let Some(id) = picked else {
                    return;
                };
                state.active.insert(id.clone());
                id
            };
            let Some(job) = self.manager.get(&next) else {
                self.state.lock().active.remove(&next);
                continue;
            };
            self.manager.start(job);
            let batch = self.clone();
            let job_id = next.clone();
            thread::spawn(move || {
                loop {
                    let status = batch
                        .manager
                        .get(&job_id)
                        .map(|job| job.lock().status.clone())
                        .unwrap_or_default();
                    if matches!(status.as_str(), "done" | "error" | "cancelled" | "paused") {
                        break;
                    }
                    thread::sleep(Duration::from_millis(30));
                }
                batch.state.lock().active.remove(&job_id);
                batch.drain();
            });
        }
    }

    pub fn cancel(&self, job_id: &str) -> bool {
        let removed = {
            let mut state = self.state.lock();
            if let Some(index) = state.pending.iter().position(|id| id == job_id) {
                state.pending.remove(index);
                true
            } else {
                false
            }
        };
        let ok = self.manager.cancel(job_id);
        if removed {
            self.drain();
        }
        ok
    }

    pub fn batch_summary(&self) -> Value {
        let jobs: Vec<Arc<Mutex<Job>>> = self
            .manager
            .list()
            .into_iter()
            .filter(|job| job.lock().batch)
            .collect();
        let mut counts: BTreeMap<String, i64> = BTreeMap::new();
        let mut active = 0i64;
        for job in &jobs {
            let status = job.lock().status.clone();
            *counts.entry(status.clone()).or_insert(0) += 1;
            if status == "queued" || status == "running" {
                active += 1;
            }
        }
        let (pending, paused, concurrency) = {
            let state = self.state.lock();
            (
                state.pending.iter().cloned().collect::<Vec<_>>(),
                state.paused,
                state.concurrency,
            )
        };
        let running = counts.get("running").copied().unwrap_or(0);
        let queued = counts.get("queued").copied().unwrap_or(0);
        let mut count_map = Map::new();
        for (key, value) in counts {
            count_map.insert(key, json!(value));
        }
        json!({
            "total": jobs.len(),
            "counts": count_map,
            "pending": pending,
            "running": running,
            "queued": queued,
            "paused": paused,
            "concurrency": concurrency,
            "active": active,
        })
    }

    pub fn pause_batch(&self) -> Value {
        self.state.lock().paused = true;
        self.batch_summary()
    }

    pub fn resume_batch(&self) -> Value {
        self.state.lock().paused = false;
        self.drain();
        self.batch_summary()
    }

    pub fn set_batch_concurrency(&self, value: Option<&Value>) -> Value {
        let concurrency = Self::parse_concurrency(value, 0);
        self.state.lock().concurrency = concurrency;
        self.drain();
        self.batch_summary()
    }

    pub fn reorder_batch(&self, job_ids: &[String]) -> Value {
        {
            let mut state = self.state.lock();
            let pending: Vec<String> = state.pending.iter().cloned().collect();
            let mut ordered: Vec<String> = Vec::new();
            for id in job_ids {
                if pending.contains(id) && !ordered.contains(id) {
                    ordered.push(id.clone());
                }
            }
            for id in &pending {
                if !ordered.contains(id) {
                    ordered.push(id.clone());
                }
            }
            state.pending = ordered.into_iter().collect();
        }
        self.drain();
        self.batch_summary()
    }
}

/// Default sections re-exported for convenience in callers.
pub fn default_sections() -> Vec<String> {
    DEFAULT_SECTIONS.iter().map(|item| item.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yara_rule_parses_like_python() {
        let rule_text = "rule ntlm_token : credential\n{\n  meta:\n    severity = \"warn\"\n  strings:\n    $a = \"NTLM\" nocase\n  condition:\n    any of them\n}\n";
        let rules = parse_rules(rule_text, ".yar");
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].name, "ntlm_token");
        assert_eq!(rules[0].level, "warn");
        assert_eq!(rules[0].tags, vec!["credential"]);
    }

    #[test]
    fn line_rules_and_json_rules_parse() {
        let line_rules = parse_rules("flag_like = flag\\{[^}]+\\}\n", ".txt");
        assert_eq!(line_rules.len(), 1);
        assert_eq!(line_rules[0].name, "flag_like");
        let json_rules = parse_rules(
            r#"[{"name":"token","patterns":["secret"],"level":"warn"}]"#,
            ".json",
        );
        assert_eq!(json_rules.len(), 1);
        assert_eq!(json_rules[0].name, "token");
    }

    #[test]
    fn rule_modes_match_text_and_decode_payload() {
        let yara = "rule combo : t\n{\n  strings:\n    $a = \"alpha\"\n    $b = \"beta\"\n  condition:\n    $a and not $b\n}\nrule two : t\n{\n  strings:\n    $a = \"alpha\"\n    $b = \"beta\"\n  condition:\n    2 of them\n}\nrule every : t\n{\n  strings:\n    $a = \"alpha\"\n    $b = \"beta\"\n  condition:\n    all of them\n}\n";
        let rules = parse_rules(yara, ".yar");
        assert_eq!(rules.len(), 3, "{rules:?}");
        assert_eq!(rules[0].mode, "expr");
        assert_eq!(rules[1].mode, "count");
        assert_eq!(rules[1].count, 2);
        assert_eq!(rules[2].mode, "all");
        assert!(rules[0].matches("alpha only").0);
        assert!(!rules[0].matches("alpha beta").0);
        assert!(rules[1].matches("alpha beta").0);
        assert!(!rules[1].matches("alpha only").0);
        assert!(rules[2].matches("alpha beta").0);
        let hits = match_text(&rules, "alpha beta", "7", "0.1", "HTTP");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].summary, "自定义规则命中：two");
        assert!(hits[0].detail.starts_with("HTTP 帧 7 命中 2/2 个表达式；片段："));
        let json = parse_rules(
            r#"[{"name":"token","patterns":["alpha","beta"],"mode":"count","count":2,"tags":["cred"]}]"#,
            ".json",
        );
        assert!(json[0].matches("alpha beta").0);
        assert_eq!(decode_payload("61 6c 70 68 61"), "alpha");
        assert_eq!(decode_payload("zz"), "");
        assert_eq!(decode_payload("6"), "");
    }
}
