//! Helpers shared by the WebUI server and the MCP stdio server.
//!
//! The Python implementation keeps batch queues, annotations, report export
//! and custom-rule parsing on ``JobManager`` / ``fnet.utils.rules``.  The Rust
//! core keeps the job lifecycle in ``job.rs``; everything the HTTP layer needs
//! on top of it lives here so ``fnet-web`` stays a thin transport adapter.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::SystemTime;
use std::thread;

use parking_lot::Mutex;
use serde_json::{json, Map, Value};

use crate::context::CancelToken;
use crate::findings::Finding;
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

#[derive(Clone)]
pub struct RenderedReport {
    pub filename: String,
    pub content: Arc<str>,
    pub content_type: String,
    pub sections: Vec<String>,
}

fn assign_seq(items: &mut [Finding]) {
    for (index, item) in items.iter_mut().enumerate() {
        let seq = (index + 1) as i64;
        item.seq = Some(seq);
        item.id = Some(format!("f{seq:05}"));
    }
}

/// Structured metadata, logs, artifacts and findings for one live or
/// historical job (mirrors ``JobManager.report_source``).
pub fn report_source(manager: &JobManager, job_id: &str) -> Option<ReportSource> {
    if let Some(live) = manager.get(job_id) {
        let (meta, logs, job_value, mut items, output) = {
            let job = live.lock();
            let items: Vec<Finding> = job
                .findings
                .iter()
                .filter(|item| !item.summary.is_empty())
                .cloned()
                .collect();
            (
                job.report_meta(None),
                job.log.records_since(0, Some(MAX_LOG_RECORDS)),
                job.snapshot(),
                items,
                job.output_dir.clone(),
            )
        };
        let artifacts = JobManager::artifacts_in(&output);
        assign_seq(&mut items);
        merge_annotations_findings(manager, job_id, &mut items);
        return Some(ReportSource {
            job: job_value,
            meta,
            logs,
            artifacts,
            findings: items,
        });
    }
    let output = manager.output_dir_for(job_id)?;
    let job_value = manager.job_entry(job_id)?;
    let meta = ReportMeta::from_value(&job_value);
    let (report_text, _) = crate::job::read_report_preview(&output.join("report.txt"), 200_000);
    let logs = report::parse_report_text(&report_text);
    let artifacts = JobManager::artifacts_in(&output);
    let snapshot = manager.findings_snapshot(job_id)?;
    let mut items: Vec<Finding> = snapshot.iter().take(MAX_REPORT_FINDINGS).cloned().collect();
    merge_annotations_findings(manager, job_id, &mut items);
    Some(ReportSource {
        job: job_value,
        meta,
        logs,
        artifacts,
        findings: items,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ReportCacheKey {
    job_id: String,
    fmt: String,
    sections: Vec<String>,
    fingerprint: String,
}

struct ReportCache {
    entries: HashMap<ReportCacheKey, RenderedReport>,
    order: VecDeque<ReportCacheKey>,
    bytes: usize,
}

const REPORT_CACHE_MAX_ENTRIES: usize = 16;
const REPORT_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

fn report_cache() -> &'static Mutex<ReportCache> {
    static CACHE: OnceLock<Mutex<ReportCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(ReportCache {
            entries: HashMap::new(),
            order: VecDeque::new(),
            bytes: 0,
        })
    })
}

fn report_cache_lookup(key: &ReportCacheKey) -> Option<RenderedReport> {
    report_cache().lock().entries.get(key).cloned()
}

fn report_cache_store(key: ReportCacheKey, value: RenderedReport) {
    let mut cache = report_cache().lock();
    let bytes = value.content.len();
    if let Some(old) = cache.entries.insert(key.clone(), value) {
        cache.bytes = cache.bytes.saturating_sub(old.content.len());
    } else {
        cache.order.push_back(key);
    }
    cache.bytes = cache.bytes.saturating_add(bytes);
    while cache.entries.len() > REPORT_CACHE_MAX_ENTRIES || cache.bytes > REPORT_CACHE_MAX_BYTES {
        let Some(oldest) = cache.order.pop_front() else {
            break;
        };
        if let Some(removed) = cache.entries.remove(&oldest) {
            cache.bytes = cache.bytes.saturating_sub(removed.content.len());
        }
    }
}

pub fn invalidate_report_cache(job_id: &str) {
    let mut cache = report_cache().lock();
    let removed: Vec<ReportCacheKey> = cache
        .entries
        .keys()
        .filter(|key| key.job_id == job_id)
        .cloned()
        .collect();
    for key in removed {
        if let Some(entry) = cache.entries.remove(&key) {
            cache.bytes = cache.bytes.saturating_sub(entry.content.len());
        }
    }
    cache.order.retain(|key| key.job_id != job_id);
}

fn stamp_text(path: &Path) -> String {
    match fs::metadata(path) {
        Ok(meta) => {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            format!("{}:{mtime}", meta.len())
        }
        Err(_) => "missing".to_string(),
    }
}

fn artifacts_fingerprint(output: &Path) -> String {
    let mut text = String::new();
    for artifact in JobManager::artifacts_in(output) {
        text.push_str(&artifact.name);
        text.push(':');
        text.push_str(&artifact.size.to_string());
        text.push(';');
    }
    text
}

fn report_fingerprint(manager: &JobManager, job_id: &str, output: &Path) -> Option<String> {
    if let Some(job) = manager.get(job_id) {
        let prefix = {
            let guard = job.lock();
            if !matches!(guard.status.as_str(), "done" | "error" | "cancelled") {
                return None;
            }
            format!(
                "live|{}|{}|{}|{}|{}|{}",
                guard.status,
                guard.log.last_seq(),
                guard.findings.len(),
                guard.started.as_deref().unwrap_or(""),
                guard.finished.as_deref().unwrap_or(""),
                stamp_text(&output.join("annotations.json")),
            )
        };
        return Some(format!("{prefix}|{}", artifacts_fingerprint(output)));
    }
    let job_json = stamp_text(&output.join("job.json"));
    if job_json == "missing" {
        return None;
    }
    Some(format!(
        "hist|{}|{}|{}|{}|{}",
        job_json,
        stamp_text(&output.join("findings.json")),
        stamp_text(&output.join("report.txt")),
        stamp_text(&output.join("annotations.json")),
        artifacts_fingerprint(output),
    ))
}

/// Render one report (Markdown or self-contained HTML) with a bounded cache
/// keyed on the job state/annotations/files it was rendered from.
pub fn render_report(
    manager: &JobManager,
    job_id: &str,
    fmt: &str,
    sections: Option<&str>,
) -> Option<RenderedReport> {
    let output = manager.output_dir_for(job_id)?;
    let raw = fmt.trim().to_lowercase();
    let markdown = matches!(raw.as_str(), "md" | "markdown" | "text/markdown");
    let (suffix, content_type) = if markdown {
        ("md", "text/markdown; charset=utf-8")
    } else {
        ("html", "text/html; charset=utf-8")
    };
    let normalized_sections = report::normalise_sections(sections);
    let cache_key = report_fingerprint(manager, job_id, &output).map(|fingerprint| {
        ReportCacheKey {
            job_id: job_id.to_string(),
            fmt: suffix.to_string(),
            sections: normalized_sections.clone(),
            fingerprint,
        }
    });
    if let Some(key) = &cache_key {
        if let Some(hit) = report_cache_lookup(key) {
            return Some(hit);
        }
    }
    let source = report_source(manager, job_id)?;
    let content = if markdown {
        report::render_markdown(
            &source.meta,
            &source.logs,
            &source.artifacts,
            sections,
            None,
            &source.findings,
        )
    } else {
        report::render_html(
            &source.meta,
            &source.logs,
            &source.artifacts,
            sections,
            None,
            &source.findings,
        )
    };
    let short: String = job_id.chars().take(8).collect();
    let rendered = RenderedReport {
        filename: format!("fnet-report-{short}.{suffix}"),
        content: Arc::from(content),
        content_type: content_type.to_string(),
        sections: normalized_sections,
    };
    if let Some(key) = cache_key {
        report_cache_store(key, rendered.clone());
    }
    Some(rendered)
}

/// Render one report (Markdown or self-contained HTML) for ``/api/report``
/// and the MCP ``get_report`` tool.
pub fn export_report(
    manager: &JobManager,
    job_id: &str,
    fmt: &str,
    sections: Option<&str>,
) -> Option<Value> {
    let rendered = render_report(manager, job_id, fmt, sections)?;
    Some(json!({
        "filename": rendered.filename,
        "content": rendered.content.as_ref(),
        "content_type": rendered.content_type,
        "sections": rendered.sections,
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
    let source_count = sources.len();
    let mut logs: Vec<LogRecord> = Vec::new();
    let mut artifacts: Vec<Artifact> = Vec::new();
    let mut findings_out: Vec<Finding> = Vec::new();
    let mut titles: Vec<String> = Vec::new();
    let mut checkboxes: Vec<String> = Vec::new();
    let mut created: Vec<String> = Vec::new();
    let mut finished: Vec<String> = Vec::new();
    for source in sources {
        let ReportSource {
            job,
            logs: source_logs,
            artifacts: source_artifacts,
            findings: source_findings,
            ..
        } = source;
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
        logs.extend(source_logs);
        for item in source_artifacts {
            artifacts.push(Artifact {
                name: format!("{name}/{}", item.name),
                size: item.size,
            });
        }
        for mut entry in source_findings {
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
        pcap: format!("批量分析汇总（{source_count} 个流量包）"),
        pcap_name: format!("批量分析汇总（{source_count} 个任务）"),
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
        "filename": format!("fnet-batch-{source_count}-jobs.{suffix}"),
        "content": content,
        "content_type": content_type,
        "sections": report::normalise_sections(sections),
        "count": source_count,
        "jobs": ordered,
    }))
}

// ---------------------------------------------------------------------------
// Annotations
// ---------------------------------------------------------------------------

pub const ANNOTATION_STATUSES: &[&str] = &["confirmed", "false_positive", "starred"];
pub const MAX_BATCH_ANNOTATIONS: usize = 1000;

fn annotation_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

pub fn annotations_file(manager: &JobManager, job_id: &str) -> Option<PathBuf> {
    manager
        .output_dir_for(job_id)
        .map(|output| output.join("annotations.json"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AnnotationStamp {
    len: u64,
    modified: Option<SystemTime>,
}

struct AnnotationCacheEntry {
    stamp: Option<AnnotationStamp>,
    notes: Arc<Map<String, Value>>,
}

fn annotation_cache() -> &'static Mutex<HashMap<PathBuf, AnnotationCacheEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, AnnotationCacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn annotation_stamp(path: &Path) -> Option<AnnotationStamp> {
    let meta = fs::metadata(path).ok()?;
    Some(AnnotationStamp {
        len: meta.len(),
        modified: meta.modified().ok(),
    })
}

/// Cached annotations shared between `/api/findings`, reports and
/// `/api/annotations` (invalidated by file stamp or on write).
pub fn load_annotations_shared(
    manager: &JobManager,
    job_id: &str,
) -> Option<Arc<Map<String, Value>>> {
    let _guard = annotation_lock().lock();
    load_annotations_unlocked(manager, job_id)
}

fn load_annotations_unlocked(
    manager: &JobManager,
    job_id: &str,
) -> Option<Arc<Map<String, Value>>> {
    let path = annotations_file(manager, job_id)?;
    let stamp = annotation_stamp(&path);
    if let Some(entry) = annotation_cache().lock().get(&path) {
        if entry.stamp == stamp {
            return Some(entry.notes.clone());
        }
    }
    let notes = match stamp {
        None => Arc::new(Map::new()),
        Some(_) => {
            let text = fs::read_to_string(&path).unwrap_or_default();
            match serde_json::from_str::<Value>(&text) {
                Ok(Value::Object(map)) => Arc::new(map),
                _ => Arc::new(Map::new()),
            }
        }
    };
    {
        let mut cache = annotation_cache().lock();
        if cache.len() >= 128 && !cache.contains_key(&path) {
            cache.clear();
        }
        cache.insert(
            path,
            AnnotationCacheEntry {
                stamp,
                notes: notes.clone(),
            },
        );
    }
    Some(notes)
}

/// Persisted human annotations keyed by finding ``seq``.
///
/// ``None`` when the job does not exist, ``{}`` when it has no annotations.
pub fn load_annotations(manager: &JobManager, job_id: &str) -> Option<Map<String, Value>> {
    load_annotations_shared(manager, job_id).map(|notes| (*notes).clone())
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

fn normalise_annotation_status(status: &str) -> Result<String, String> {
    let status = status.trim().to_lowercase();
    if !status.is_empty() && !ANNOTATION_STATUSES.contains(&status.as_str()) {
        return Err("status 仅支持 confirmed / false_positive / starred".to_string());
    }
    Ok(status)
}

fn normalise_annotation_note(note: &str) -> String {
    let mut note = note.trim().to_string();
    if note.chars().count() > 2000 {
        note = note.chars().take(2000).collect::<String>() + "…";
    }
    note
}

fn apply_annotation(notes: &mut Map<String, Value>, number: i64, status: &str, note: &str) -> bool {
    let key = number.to_string();
    if status.is_empty() && note.is_empty() {
        notes.remove(&key);
        false
    } else {
        notes.insert(
            key,
            json!({"status": status, "note": note, "updated": now_iso()}),
        );
        true
    }
}

fn persist_annotations(path: &Path, notes: &Map<String, Value>) -> Result<(), String> {
    let body = serde_json::to_string_pretty(&Value::Object(notes.clone()))
        .map_err(|err| format!("标注写入失败: {err}"))?;
    report::atomic_write(path, &body).map_err(|err| format!("标注写入失败: {err}"))?;
    annotation_cache().lock().remove(path);
    Ok(())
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
    let status = normalise_annotation_status(status)?;
    let note = normalise_annotation_note(note);
    let (text, notes) = {
        let _guard = annotation_lock().lock();
        let mut notes = load_annotations_unlocked(manager, job_id)
            .map(|notes| (*notes).clone())
            .unwrap_or_default();
        let saved = apply_annotation(&mut notes, number, &status, &note);
        persist_annotations(&path, &notes)?;
        let text = if saved {
            format!("已保存结果 #{number} 的标注")
        } else {
            format!("已清除结果 #{number} 的标注")
        };
        (text, notes)
    };
    invalidate_report_cache(job_id);
    refresh_reports(manager, job_id);
    Ok(Some(json!({"ok": true, "text": text, "annotations": notes})))
}

fn batch_seq_numbers(seqs: Option<&Value>) -> Result<Vec<i64>, String> {
    let Some(value) = seqs else {
        return Err("seqs 必须是非空数组".to_string());
    };
    let Value::Array(items) = value else {
        return Err("seqs 必须是正整数数组".to_string());
    };
    if items.is_empty() {
        return Err("seqs 不能为空".to_string());
    }
    if items.len() > MAX_BATCH_ANNOTATIONS {
        return Err(format!("seqs 数量不能超过 {MAX_BATCH_ANNOTATIONS}"));
    }
    let mut seen = HashSet::new();
    let mut numbers = Vec::with_capacity(items.len());
    for item in items {
        let number = seq_number(Some(item))?;
        if seen.insert(number) {
            numbers.push(number);
        }
    }
    Ok(numbers)
}

/// Set or clear the same annotation on several findings of one job.
///
/// Validation happens before anything is written so invalid requests never
/// leave partial annotations behind. ``Ok(None)`` when the job is missing.
pub fn set_annotations_batch(
    manager: &JobManager,
    job_id: &str,
    seqs: Option<&Value>,
    status: &str,
    note: &str,
) -> Result<Option<Value>, String> {
    let Some(path) = annotations_file(manager, job_id) else {
        return Ok(None);
    };
    let numbers = batch_seq_numbers(seqs)?;
    let status = normalise_annotation_status(status)?;
    let note = normalise_annotation_note(note);
    let Some(findings) = manager.findings_snapshot(job_id) else {
        return Ok(None);
    };
    let existing: HashSet<i64> = findings.iter().filter_map(|item| item.seq).collect();
    if let Some(missing) = numbers.iter().find(|number| !existing.contains(number)) {
        return Err(format!("结果 #{missing} 不存在"));
    }
    let clearing = status.is_empty() && note.is_empty();
    let (text, notes) = {
        let _guard = annotation_lock().lock();
        let mut notes = load_annotations_unlocked(manager, job_id)
            .map(|notes| (*notes).clone())
            .unwrap_or_default();
        for number in &numbers {
            apply_annotation(&mut notes, *number, &status, &note);
        }
        persist_annotations(&path, &notes)?;
        let text = if clearing {
            format!("已清除 {} 条结果的标注", numbers.len())
        } else {
            format!("已保存 {} 条结果的标注", numbers.len())
        };
        (text, notes)
    };
    invalidate_report_cache(job_id);
    refresh_reports(manager, job_id);
    Ok(Some(json!({
        "ok": true,
        "job": job_id,
        "count": numbers.len(),
        "updated": numbers,
        "text": text,
        "annotations": notes,
    })))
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
    let Some(notes) = load_annotations_shared(manager, job_id) else {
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
    let Some(notes) = load_annotations_shared(manager, job_id) else {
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
// Custom rules (delegates to the shared fancy-regex aware engine in rules.rs)
// ---------------------------------------------------------------------------

pub use crate::rules::{
    Rule, RuleMatch, MAX_MATCHES, MAX_RULE_FILE, MAX_RULES, MAX_SNIPPET, SCAN_FIELDS,
};

/// Detect the rule syntax and parse it into rules.
pub fn parse_rules(text: &str, suffix: &str) -> Vec<Rule> {
    crate::rules::parse_rules(text, suffix)
}

/// Load and validate a rule file, returning a Chinese error on bad input.
pub fn load_rules(path: &str) -> Result<Vec<Rule>, String> {
    let target = paths::expanduser(path);
    crate::rules::load_rules(&target)
}

pub fn rule_names(rules: &[Rule], limit: usize) -> Vec<String> {
    rules.iter().take(limit).map(|rule| rule.name.clone()).collect()
}

/// Match every rule against one payload and return finding dictionaries.
pub fn match_text(
    rules: &[Rule],
    text: &str,
    frame: &str,
    time: &str,
    protocol: &str,
) -> Vec<RuleMatch> {
    crate::rules::match_text(rules, text, frame, time, protocol)
}

/// Decode one tshark hex payload field, tolerating separators.
pub fn decode_payload(value: &str) -> String {
    crate::rules::decode_payload(value)
}

/// Scan packet payloads in a capture and return rule hits.
pub fn scan_pcap(
    rules: &[Rule],
    pcap: &str,
    tshark: Option<&TShark>,
    cancel: Option<&CancelToken>,
    limit: usize,
) -> Vec<RuleMatch> {
    crate::rules::scan_pcap(rules, pcap, tshark, cancel, limit)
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
                    let generation = batch.manager.completion_generation();
                    let Some(job) = batch.manager.get(&job_id) else {
                        break;
                    };
                    let status = job.lock().status.clone();
                    if matches!(status.as_str(), "done" | "error" | "cancelled" | "paused") {
                        break;
                    }
                    batch.manager.wait_for_completion(generation);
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
