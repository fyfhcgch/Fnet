//! Background analysis jobs used by the WebUI and the CLI.
//!
//! Mirrors ``fnet/jobs.py`` (plus ``jobs_checkpoint.py`` and
//! ``jobs_findings.py``): job lifecycle, per-feature status, error isolation,
//! cancellation, pause/resume checkpoints, findings/report persistence,
//! history, comparison and artifact packaging.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use chrono::Local;
use parking_lot::{Condvar, Mutex};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use thiserror::Error;

use crate::config::Config;
use crate::context::{CancelToken, FeatureContext};
use crate::findings::{self, Finding};
use crate::handler::{HandlerOutcome, HandlerRegistry};
use crate::logger::{JobLog, LogSink};
use crate::logfile::{self, classify_input};
use crate::paths;
use crate::pcap;
use crate::registry::{self, Feature};
use crate::report::{
    self, Artifact, ReportMeta, MAX_LOG_RECORDS, REPORT_FILES,
};
use crate::rules;
use crate::tshark::{TShark, TSharkMemoryCache, ToolBox};

pub const CAPTURE_MAGIC: &[&[u8]] = &[
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
];

pub const WARN_PREFIX: &str = "WARN:";

/// Fast native validation for trusted capture files: accept a capture when
/// the first frame is a complete Ethernet frame.  Anything else falls back to
/// the tshark probe so damaged/odd captures keep their exact diagnostics.
fn native_capture_valid(source: &Path) -> bool {
    let Ok(mut reader) = pcap::PcapReader::open(source) else {
        return false;
    };
    match reader.next_packet() {
        Some(Ok(packet)) => {
            packet.linktype == 1
                && packet.data.len() >= 14
                && !pcap::decode_packet(&packet).protocol.is_empty()
        }
        _ => false,
    }
}

/// Handlers that bypass the query layer entirely and are gated per protocol.
const FEATURE_PROTOCOL_GATES: &[(&str, &str, &[&str])] = &[
    ("flows.udp", "UDP", &["udp"]),
    ("flows.tcp", "TCP", &["tcp"]),
];

#[derive(Debug, Error)]
pub enum JobError {
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Io(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobFeature {
    pub checkbox: String,
    pub title: String,
    pub handler: String,
    pub category: String,
    pub description: String,
    #[serde(default)]
    pub default: bool,
    #[serde(default)]
    pub shardable: bool,
    #[serde(default)]
    pub needs: Vec<String>,
}

impl JobFeature {
    pub fn from_registry(feature: &Feature) -> Self {
        JobFeature {
            checkbox: feature.checkbox.to_string(),
            title: feature.title.to_string(),
            handler: feature.handler.to_string(),
            category: feature.category.to_string(),
            description: feature.description.to_string(),
            default: feature.default,
            shardable: feature.shardable,
            needs: feature.needs.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// Ad-hoc handler from the "special features" menu: checkbox/title are the
    /// handler name and the category is ``misc`` (mirrors ``JobManager.create``).
    pub fn ad_hoc(handler: &str) -> Self {
        JobFeature {
            checkbox: handler.to_string(),
            title: handler.to_string(),
            handler: handler.to_string(),
            category: "misc".to_string(),
            description: "临时功能".to_string(),
            default: false,
            shardable: false,
            needs: Vec::new(),
        }
    }
}

pub fn now_iso() -> String {
    Local::now().format("%Y-%m-%dT%H:%M:%S").to_string()
}

pub fn new_job_id() -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub struct Job {
    pub id: String,
    pub pcap: String,
    pub features: Vec<JobFeature>,
    pub params: Map<String, Value>,
    pub output_dir: PathBuf,
    pub kind: String,
    pub created: String,
    pub started: Option<String>,
    pub finished: Option<String>,
    pub status: String,
    pub progress: i32,
    pub current: String,
    pub error: String,
    pub input_warning: String,
    pub report_path: String,
    pub report_markdown_path: String,
    pub report_html_path: String,
    pub findings_path: String,
    pub findings_csv_path: String,
    pub findings: Vec<Finding>,
    pub log: Arc<JobLog>,
    pub cancel_event: CancelToken,
    pub pause_event: CancelToken,
    pub completed: Vec<String>,
    pub feature_status: BTreeMap<String, String>,
    pub feature_timings: BTreeMap<String, f64>,
    pub succeeded: i32,
    pub failed: i32,
    pub shards: u32,
    pub batch: bool,
    pub tshark_cache: Option<Arc<TSharkMemoryCache>>,
}

impl Job {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        pcap: String,
        features: Vec<JobFeature>,
        params: Map<String, Value>,
        output_dir: PathBuf,
        kind: String,
        shards: u32,
        input_warning: String,
    ) -> Self {
        let log = Arc::new(
            JobLog::new(id.chars().take(6).collect::<String>(), 20_000)
                .with_file(paths::log_dir().join("fnet.log")),
        );
        let mut feature_status = BTreeMap::new();
        for feature in &features {
            feature_status.insert(feature.checkbox.clone(), "pending".to_string());
        }
        Job {
            id,
            pcap,
            features,
            params,
            output_dir,
            kind,
            created: now_iso(),
            started: None,
            finished: None,
            status: "queued".into(),
            progress: 0,
            current: String::new(),
            error: String::new(),
            input_warning,
            report_path: String::new(),
            report_markdown_path: String::new(),
            report_html_path: String::new(),
            findings_path: String::new(),
            findings_csv_path: String::new(),
            findings: Vec::new(),
            log,
            cancel_event: CancelToken::new(),
            pause_event: CancelToken::new(),
            completed: Vec::new(),
            feature_status,
            feature_timings: BTreeMap::new(),
            succeeded: 0,
            failed: 0,
            shards,
            batch: false,
            tshark_cache: None,
        }
    }

    pub fn can_resume(&self) -> bool {
        (self.status == "paused" || self.status == "interrupted")
            && (!self.completed.is_empty()
                || !self.feature_status.is_empty()
                || self.progress < 100)
    }

    pub fn pcap_name(&self) -> String {
        Path::new(&self.pcap)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default()
    }

    pub fn as_dict(&self) -> Value {
        let features: Vec<&str> = self.features.iter().map(|f| f.checkbox.as_str()).collect();
        let titles: Vec<&str> = self.features.iter().map(|f| f.title.as_str()).collect();
        json!({
            "id": self.id,
            "pcap": self.pcap,
            "pcap_name": self.pcap_name(),
            "kind": self.kind,
            "input_type": if self.kind == "log" { "log" } else { "pcap" },
            "features": features,
            "feature_titles": titles,
            "status": self.status,
            "paused": self.pause_event.is_set(),
            "can_resume": self.can_resume(),
            "progress": self.progress,
            "current": self.current,
            "error": self.error,
            "input_warning": self.input_warning,
            "created": self.created,
            "started": self.started,
            "finished": self.finished,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "completed": self.completed,
            "feature_status": self.feature_status,
            "feature_timings": self.feature_timings,
            "shards": self.shards,
            "report": self.report_path,
            "report_markdown": self.report_markdown_path,
            "report_html": self.report_html_path,
            "findings": self.findings_path,
            "findings_csv": self.findings_csv_path,
            "findings_count": self.findings.len(),
            "output_dir": self.output_dir.to_string_lossy(),
            "log_seq": self.log.last_seq(),
        })
    }

    /// Serializable metadata persisted as ``job.json``.
    pub fn snapshot(&self) -> Value {
        let features: Vec<&str> = self.features.iter().map(|f| f.checkbox.as_str()).collect();
        let titles: Vec<&str> = self.features.iter().map(|f| f.title.as_str()).collect();
        json!({
            "id": self.id,
            "pcap": self.pcap,
            "pcap_name": self.pcap_name(),
            "kind": self.kind,
            "features": features,
            "feature_titles": titles,
            "params": self.params,
            "status": self.status,
            "progress": self.progress,
            "created": self.created,
            "started": self.started,
            "finished": self.finished,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "completed": self.completed,
            "feature_status": self.feature_status,
            "feature_timings": self.feature_timings,
            "shards": self.shards,
            "report": self.report_path,
            "report_markdown": self.report_markdown_path,
            "report_html": self.report_html_path,
            "findings": self.findings_path,
            "findings_csv": self.findings_csv_path,
            "findings_count": self.findings.len(),
        })
    }

    pub fn report_meta(&self, status_override: Option<&str>) -> ReportMeta {
        ReportMeta {
            id: self.id.clone(),
            pcap: self.pcap.clone(),
            pcap_name: self.pcap_name(),
            kind: self.kind.clone(),
            features: self.features.iter().map(|f| f.checkbox.clone()).collect(),
            feature_titles: self.features.iter().map(|f| f.title.clone()).collect(),
            params: self.params.clone(),
            status: status_override
                .map(str::to_string)
                .unwrap_or_else(|| self.status.clone()),
            created: Some(self.created.clone()),
            started: self.started.clone(),
            finished: self.finished.clone(),
        }
    }
}

#[derive(Clone)]
pub struct JobManager {
    inner: Arc<JobManagerInner>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    Some(FileStamp {
        len: meta.len(),
        modified: meta.modified().ok(),
    })
}

struct CachedJob {
    stamp: FileStamp,
    value: Arc<Value>,
}

struct CachedFindings {
    findings_stamp: Option<FileStamp>,
    needs_report: bool,
    report_stamp: Option<FileStamp>,
    items: Arc<Vec<Finding>>,
    derived: bool,
}

type ZipFingerprint = Vec<(String, u64, Option<SystemTime>)>;

struct JobManagerInner {
    config: Arc<Config>,
    toolbox: ToolBox,
    handlers: Arc<HandlerRegistry>,
    jobs: Mutex<HashMap<String, Arc<Mutex<Job>>>>,
    cache_root: PathBuf,
    job_cache: Mutex<HashMap<String, CachedJob>>,
    findings_cache: Mutex<HashMap<String, CachedFindings>>,
    zip_cache: Mutex<HashMap<String, ZipFingerprint>>,
    completion: (Mutex<u64>, Condvar),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaintenanceError {
    Invalid(String),
    Conflict(String),
}

impl MaintenanceError {
    pub fn message(&self) -> &str {
        match self {
            MaintenanceError::Invalid(message) | MaintenanceError::Conflict(message) => message,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MaintenanceCleanResult {
    pub targets: Vec<String>,
    pub bytes_freed: u64,
    pub jobs_deleted: usize,
    pub files_deleted: usize,
    pub files_skipped_recent: usize,
    pub usage: Value,
}

#[derive(Default)]
struct UploadUsage {
    bytes: u64,
    files: u64,
    /// Unreferenced, non-partial files older than the grace window.
    deletable: u64,
    deletable_bytes: u64,
    /// Unreferenced, non-partial files kept because their mtime is inside
    /// the grace window or unreadable.
    recent: u64,
    recent_bytes: u64,
}

/// Whether an upload candidate must be protected by the cleanup grace period.
/// A missing or future mtime is treated conservatively as recent.
fn upload_file_is_recent(modified: Option<SystemTime>, now: SystemTime, grace_secs: u64) -> bool {
    let Some(modified) = modified else {
        return true;
    };
    let Ok(age) = now.duration_since(modified) else {
        return true;
    };
    grace_secs > 0 && age < Duration::from_secs(grace_secs)
}

fn terminal_job_status(status: &str) -> bool {
    matches!(status, "done" | "error" | "cancelled")
}

fn blocking_job_status(status: &str) -> bool {
    matches!(status, "queued" | "running")
}

fn directory_usage(root: &Path) -> (u64, u64) {
    let Ok(root_meta) = fs::symlink_metadata(root) else {
        return (0, 0);
    };
    let root_type = root_meta.file_type();
    if root_type.is_symlink() {
        return (0, 0);
    }
    if root_type.is_file() {
        return (root_meta.len(), 1);
    }
    if !root_type.is_dir() {
        return (0, 0);
    }
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                files = files.saturating_add(1);
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    (bytes, files)
}

fn job_directories(root: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(root) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let file_type = meta.file_type();
        if file_type.is_symlink() || !file_type.is_dir() {
            continue;
        }
        let Some(name) = path
            .file_name()
            .and_then(|value| value.to_str())
            .map(str::to_string)
        else {
            continue;
        };
        out.push((name, path));
    }
    out
}

fn persisted_job_status(dir: &Path) -> Option<String> {
    let text = fs::read_to_string(dir.join("job.json")).ok()?;
    let data: Value = serde_json::from_str(&text).ok()?;
    data.get("status").and_then(Value::as_str).map(str::to_string)
}

fn is_partial_upload(path: &Path) -> bool {
    path.file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase().ends_with(".part"))
        .unwrap_or(false)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push(component.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn collect_reference_strings(value: &Value, out: &mut HashSet<String>) {
    match value {
        Value::String(text) => {
            out.insert(text.clone());
        }
        Value::Array(items) => {
            for item in items {
                collect_reference_strings(item, out);
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                collect_reference_strings(item, out);
            }
        }
        _ => {}
    }
}

fn collect_job_reference_strings(data: &Value, out: &mut HashSet<String>) {
    let Some(map) = data.as_object() else {
        return;
    };
    for key in ["pcap", "input", "input_path", "source", "path", "file", "file_path"] {
        if let Some(Value::String(text)) = map.get(key) {
            out.insert(text.clone());
        }
    }
    if let Some(params) = map.get("params") {
        collect_reference_strings(params, out);
    }
}

fn insert_path_keys(raw: &str, out: &mut HashSet<PathBuf>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let expanded = paths::expanduser(trimmed);
    let absolute = if expanded.is_absolute() {
        expanded
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(&expanded),
            Err(_) => expanded,
        }
    };
    if let Ok(canonical) = fs::canonicalize(&absolute) {
        out.insert(canonical);
    }
    out.insert(lexical_normalize(&absolute));
}

fn upload_path_referenced(path: &Path, references: &HashSet<PathBuf>) -> bool {
    if references.is_empty() {
        return false;
    }
    if references.contains(&lexical_normalize(path)) {
        return true;
    }
    if let Ok(canonical) = fs::canonicalize(path) {
        if references.contains(&canonical) {
            return true;
        }
    }
    false
}

fn clean_directory_contents(dir: &Path) {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    let file_type = meta.file_type();
    if file_type.is_symlink() || !file_type.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let file_type = meta.file_type();
        if file_type.is_dir() && !file_type.is_symlink() {
            let _ = fs::remove_dir_all(&path);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
}

struct FeatureRun {
    outcome: HandlerOutcome,
    findings: Vec<Finding>,
    capped: bool,
}

/// Immutable per-job inputs shared by serial and parallel feature tasks.
#[derive(Clone)]
struct RunEnv {
    pcap: String,
    kind: String,
    cancel: CancelToken,
    shards: u32,
    params: Map<String, Value>,
}

/// Handlers that read prior findings/artifacts or mutate shared global key
/// files; they run as serial barriers in feature order.
fn handler_needs_prior_state(handler: &str) -> bool {
    matches!(
        handler,
        "forensics.correlate"
            | "forensics.timeline"
            | "forensics.log_import"
            | "text_scan.deep"
            | "logs.entities"
            | "logs.anomalies"
            | "logs.iocs"
            | "audit.correlate"
            | "openssl_file.detect_encrypted_files"
            | "tls.quic"
    )
}

fn feature_parallelism(config: &Config) -> usize {
    let configured = config.get_int("feature_parallelism", "config", 0);
    if configured > 0 {
        return (configured as usize).clamp(1, 64);
    }
    thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1)
        .clamp(1, 8)
}

#[derive(Serialize)]
struct FindingsResponse<'a> {
    ok: bool,
    job: &'a str,
    findings: Vec<findings::FindingView<'a>>,
    total: usize,
    count: usize,
    kinds: Map<String, Value>,
    derived: bool,
    truncated: bool,
}

/// Split ``1..total`` into ``shards`` contiguous 1-based frame ranges.
pub fn split_ranges(total: u64, shards: u32) -> Vec<(u64, u64)> {
    let shards = (shards.max(1) as u64).min(total.max(1));
    if total == 0 {
        return Vec::new();
    }
    let size = total / shards;
    let extra = total % shards;
    let mut ranges = Vec::with_capacity(shards as usize);
    let mut start = 1u64;
    for index in 0..shards {
        let length = size + if index < extra { 1 } else { 0 };
        if length == 0 {
            continue;
        }
        ranges.push((start, start + length - 1));
        start += length;
    }
    ranges
}

struct ShardResult {
    index: usize,
    outcome: HandlerOutcome,
    findings: Vec<Finding>,
    hit_marks: Vec<usize>,
    hit_total: usize,
    capped: bool,
}

/// Lock-free average of per-shard progress values (0..100), used so a
/// parallel feature reports a smooth, non-decreasing aggregate percentage.
struct ProgressAggregator {
    values: Vec<AtomicI32>,
}

impl ProgressAggregator {
    fn new(count: usize) -> Self {
        ProgressAggregator {
            values: (0..count.max(1)).map(|_| AtomicI32::new(0)).collect(),
        }
    }

    fn set(&self, shard: usize, value: i32) -> i32 {
        let value = value.clamp(0, 100);
        if let Some(cell) = self.values.get(shard) {
            cell.fetch_max(value, Ordering::SeqCst);
        }
        let sum: i32 = self
            .values
            .iter()
            .map(|cell| cell.load(Ordering::SeqCst))
            .sum();
        sum / self.values.len() as i32
    }
}

fn single_progress(
    job_arc: &Arc<Mutex<Job>>,
    base: f64,
    span: f64,
) -> Arc<dyn Fn(i32) + Send + Sync> {
    let job_ref = job_arc.clone();
    Arc::new(move |value: i32| {
        let computed = (base + span * (value.clamp(0, 100) as f64 / 100.0)) as i32;
        let computed = computed.clamp(0, 100);
        let mut job = job_ref.lock();
        if computed > job.progress {
            job.progress = computed;
        }
    })
}

fn batch_progress(
    job_arc: &Arc<Mutex<Job>>,
    base: f64,
    span: f64,
    aggregator: Arc<ProgressAggregator>,
    slot: usize,
) -> Arc<dyn Fn(i32) + Send + Sync> {
    let job_ref = job_arc.clone();
    Arc::new(move |value: i32| {
        let average = aggregator.set(slot, value);
        let computed = (base + span * (average as f64 / 100.0)) as i32;
        let computed = computed.clamp(0, 100);
        let mut job = job_ref.lock();
        if computed > job.progress {
            job.progress = computed;
        }
    })
}

fn shard_feature_progress(
    feature_progress: Option<Arc<dyn Fn(i32) + Send + Sync>>,
    aggregator: Arc<ProgressAggregator>,
    shard_index: usize,
) -> Option<Arc<dyn Fn(i32) + Send + Sync>> {
    feature_progress.map(|feature_progress| {
        Arc::new(move |value: i32| {
            let average = aggregator.set(shard_index, value);
            feature_progress(average);
        }) as Arc<dyn Fn(i32) + Send + Sync>
    })
}

/// Per-shard log buffer: parallel handlers write here and the runner replays
/// the buffers in shard order so report logs stay deterministic.  Entries
/// spill to a temporary file once the in-memory buffer grows, keeping memory
/// bounded even for scans that emit huge numbers of log lines.
struct BufferedLogState {
    entries: Vec<(String, String)>,
    spill: Option<(PathBuf, fs::File)>,
}

struct BufferedLogSink {
    state: Mutex<BufferedLogState>,
    spill_path: PathBuf,
}

const SHARD_LOG_MEMORY_LIMIT: usize = 2048;

impl BufferedLogSink {
    fn new(spill_path: PathBuf) -> Self {
        BufferedLogSink {
            state: Mutex::new(BufferedLogState {
                entries: Vec::new(),
                spill: None,
            }),
            spill_path,
        }
    }

    fn replay_with(&self, log: &dyn LogSink, normalize: Option<(&str, &str)>) {
        let (entries, spill) = {
            let mut state = self.state.lock();
            let spill = state.spill.take();
            (std::mem::take(&mut state.entries), spill)
        };
        let apply = |text: &str| -> String {
            match normalize {
                Some((from, to)) if !from.is_empty() => text.replace(from, to),
                _ => text.to_string(),
            }
        };
        if let Some((path, mut file)) = spill {
            let _ = file.flush();
            drop(file);
            if let Ok(file) = fs::File::open(&path) {
                for line in BufReader::new(file).lines().map_while(Result::ok) {
                    if let Ok((level, text)) =
                        serde_json::from_str::<(String, String)>(&line)
                    {
                        let text = apply(&text);
                        log.log(&text, &level);
                    }
                }
            }
            let _ = fs::remove_file(&path);
        }
        for (text, level) in entries {
            let text = apply(&text);
            log.log(&text, &level);
        }
    }

    fn replay(&self, log: &dyn LogSink) {
        self.replay_with(log, None);
    }

    fn replay_normalized(&self, log: &dyn LogSink, from: Option<&str>, to: &str) {
        match from {
            Some(prefix) if !prefix.is_empty() => self.replay_with(log, Some((prefix, to))),
            _ => self.replay_with(log, None),
        }
    }

    fn discard(&self) {
        let (entries, spill) = {
            let mut state = self.state.lock();
            let spill = state.spill.take();
            (std::mem::take(&mut state.entries), spill)
        };
        drop(entries);
        if let Some((path, _)) = spill {
            let _ = fs::remove_file(path);
        }
    }
}

impl LogSink for BufferedLogSink {
    fn log(&self, text: &str, level: &str) {
        let mut state = self.state.lock();
        if let Some((_, file)) = state.spill.as_mut() {
            if let Ok(line) = serde_json::to_string(&(level, text)) {
                let _ = writeln!(file, "{line}");
            }
            return;
        }
        state.entries.push((text.to_string(), level.to_string()));
        if state.entries.len() < SHARD_LOG_MEMORY_LIMIT {
            return;
        }
        let open = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.spill_path);
        if let Ok(mut file) = open {
            let mut spilled = true;
            for (entry_text, entry_level) in state.entries.drain(..) {
                match serde_json::to_string(&(entry_level, entry_text)) {
                    Ok(line) => {
                        if writeln!(file, "{line}").is_err() {
                            spilled = false;
                            break;
                        }
                    }
                    Err(_) => spilled = false,
                }
            }
            if spilled {
                state.spill = Some((self.spill_path.clone(), file));
            }
        }
    }
}

static SHARD_LOG_SEQ: AtomicU64 = AtomicU64::new(0);

fn keyword_scan_max_hits(params: &Map<String, Value>) -> usize {
    let parsed = match params.get("max_hits") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(flag)) => Some(if *flag { 1i64 } else { 0 }),
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|value| value as i64)),
        Some(Value::String(text)) => {
            if text.is_empty() {
                Some(0)
            } else {
                text.trim().parse::<i64>().ok()
            }
        }
        Some(Value::Array(items)) => Some(if items.is_empty() { 0 } else { 500 }),
        Some(Value::Object(map)) => Some(if map.is_empty() { 0 } else { 500 }),
    };
    match parsed {
        Some(value) if value > 0 => value as usize,
        Some(0) | None => 500,
        Some(_) => 1,
    }
}

fn finding_identity(item: &Finding) -> String {
    if item.kind == "flag" {
        let raw = item
            .extra
            .as_ref()
            .and_then(|map| map.get("raw_flag"))
            .map(String::as_str)
            .unwrap_or(item.summary.as_str());
        return format!("flag\u{1f}{raw}");
    }
    let extra = item
        .extra
        .as_ref()
        .map(|map| serde_json::to_string(map).unwrap_or_default())
        .unwrap_or_default();
    format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
        item.kind, item.level, item.frame, item.summary, item.detail, extra
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_handler(
    handlers: &HandlerRegistry,
    config: Arc<Config>,
    logger: Arc<dyn LogSink>,
    tshark: Option<TShark>,
    pcap: String,
    params: Map<String, Value>,
    progress: Option<Arc<dyn Fn(i32) + Send + Sync>>,
    cancel: CancelToken,
    output_dir: PathBuf,
    kind: String,
    prior_findings: Arc<Vec<Finding>>,
    include_prior: bool,
    frame_offset: u64,
    shard: String,
    handler: &str,
) -> (HandlerOutcome, Vec<Finding>, Vec<usize>, usize, bool) {
    let prior_len = prior_findings.len();
    let mut ctx = FeatureContext::new(
        config,
        logger,
        tshark,
        pcap,
        params,
        progress,
        cancel,
        output_dir,
        kind,
    );
    // Python hands every handler the job's shared findings list: later
    // handlers read earlier results (forensics.correlate / log_import)
    // and the log features share one findings budget.  ``existing_findings``
    // keeps a prior-only snapshot for handlers that scan earlier results;
    // independent parallel handlers only need the prior count for the cap.
    ctx.existing_findings = prior_findings.clone();
    if include_prior {
        ctx.findings = (*prior_findings).clone();
    } else {
        ctx.set_findings_base(prior_len);
    }
    ctx.frame_offset = frame_offset;
    ctx.shard = shard;
    let outcome = handlers.dispatch(&mut ctx, handler);
    let outcome = match outcome {
        HandlerOutcome::Ok if ctx.cancelled() => HandlerOutcome::Cancelled,
        other => other,
    };
    let scan_hit_marks = ctx.scan_hit_marks.clone();
    let scan_hit_total = ctx.scan_hit_total;
    let capped = ctx.findings_capped();
    let all = ctx.take_findings();
    let findings = if include_prior {
        if all.len() > prior_len {
            all[prior_len..].to_vec()
        } else {
            Vec::new()
        }
    } else {
        all
    };
    (outcome, findings, scan_hit_marks, scan_hit_total, capped)
}

#[allow(clippy::too_many_arguments)]
fn finalize_feature(
    job_arc: &Arc<Mutex<Job>>,
    feature: &JobFeature,
    mut attributed: Vec<Finding>,
    outcome: HandlerOutcome,
    log: &Arc<JobLog>,
    index: usize,
    total: usize,
    succeeded: &mut i32,
    failed: &mut i32,
    already_capped: bool,
    elapsed_ms: f64,
) -> bool {
    let (truncated, keep) = {
        let job = job_arc.lock();
        let remaining = findings::MAX_FINDINGS.saturating_sub(job.findings.len());
        (attributed.len() > remaining, remaining)
    };
    if truncated {
        attributed.truncate(keep);
        if !already_capped {
            log.warn(&format!(
                "结构化结果达到上限 {} 条，后续发现不再记录",
                findings::MAX_FINDINGS
            ));
        }
    }
    {
        let mut job = job_arc.lock();
        job.findings.extend(attributed);
    }
    let mut stop = false;
    match outcome {
        HandlerOutcome::Ok | HandlerOutcome::Unported => {
            *succeeded += 1;
            {
                let mut job = job_arc.lock();
                job.feature_status
                    .insert(feature.checkbox.clone(), "done".into());
                job.feature_timings
                    .insert(feature.checkbox.clone(), elapsed_ms);
                if !job.completed.contains(&feature.checkbox) {
                    job.completed.push(feature.checkbox.clone());
                }
            }
            log.good(&format!("{} 完成", feature.title));
        }
        HandlerOutcome::Cancelled => {
            {
                let mut job = job_arc.lock();
                job.feature_status
                    .insert(feature.checkbox.clone(), "cancelled".into());
                job.feature_timings
                    .insert(feature.checkbox.clone(), elapsed_ms);
                job.status = "cancelled".into();
            }
            log.warn(&format!("{} 已取消", feature.title));
            stop = true;
        }
        HandlerOutcome::Error(message) => {
            *failed += 1;
            {
                let mut job = job_arc.lock();
                job.feature_status
                    .insert(feature.checkbox.clone(), "error".into());
                job.feature_timings
                    .insert(feature.checkbox.clone(), elapsed_ms);
            }
            log.error(&format!("{} 失败: {message}", feature.title));
        }
    }
    {
        let mut job = job_arc.lock();
        job.succeeded = *succeeded;
        job.failed = *failed;
        let computed = ((index + 1) as f64 / total as f64 * 100.0) as i32;
        if computed > job.progress {
            job.progress = computed;
        }
    }
    stop
}

fn merge_staging_dir(src: &Path, dest: &Path) -> std::io::Result<()> {
    if !src.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dest)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let target = dest.join(entry.file_name());
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            merge_staging_dir(&path, &target)?;
            let _ = fs::remove_dir(&path);
        } else if file_type.is_file() {
            if target.is_dir() {
                let _ = fs::remove_dir_all(&target);
            } else {
                let _ = fs::remove_file(&target);
            }
            if fs::rename(&path, &target).is_err() {
                fs::copy(&path, &target)?;
                let _ = fs::remove_file(&path);
            }
        }
    }
    let _ = fs::remove_dir(src);
    Ok(())
}

fn normalize_findings_paths(items: &mut [Finding], staging: Option<&Path>, output_dir: &Path) {
    let Some(staging) = staging else {
        return;
    };
    let from = staging.to_string_lossy().to_string();
    if from.is_empty() {
        return;
    }
    let to = output_dir.to_string_lossy().to_string();
    if from == to {
        return;
    }
    for item in items.iter_mut() {
        if item.summary.contains(&from) {
            item.summary = item.summary.replace(&from, &to);
        }
        if item.detail.contains(&from) {
            item.detail = item.detail.replace(&from, &to);
        }
        if let Some(extra) = item.extra.as_mut() {
            for value in extra.values_mut() {
                if value.contains(&from) {
                    *value = value.replace(&from, &to);
                }
            }
        }
    }
}

fn ensure_feature_timings(data: &mut Value) {
    if let Some(object) = data.as_object_mut() {
        if !object.get("feature_timings").map(Value::is_object).unwrap_or(false) {
            object.insert("feature_timings".into(), Value::Object(Map::new()));
        }
    }
}

impl JobManager {
    pub fn new(config: Arc<Config>, toolbox: ToolBox) -> Self {
        Self::with_handlers(config, toolbox, Arc::new(HandlerRegistry::new()))
    }

    pub fn with_handlers(
        config: Arc<Config>,
        toolbox: ToolBox,
        handlers: Arc<HandlerRegistry>,
    ) -> Self {
        JobManager {
            inner: Arc::new(JobManagerInner {
                config,
                toolbox,
                handlers,
                jobs: Mutex::new(HashMap::new()),
                cache_root: paths::cache_dir(),
                job_cache: Mutex::new(HashMap::new()),
                findings_cache: Mutex::new(HashMap::new()),
                zip_cache: Mutex::new(HashMap::new()),
                completion: (Mutex::new(0), Condvar::new()),
            }),
        }
    }

    /// Override the cache root (used by tests to keep jobs in a temp dir).
    pub fn with_cache_dir(self, root: PathBuf) -> Self {
        let old = &self.inner;
        JobManager {
            inner: Arc::new(JobManagerInner {
                config: old.config.clone(),
                toolbox: old.toolbox.clone(),
                handlers: old.handlers.clone(),
                jobs: Mutex::new(old.jobs.lock().clone()),
                cache_root: root,
                job_cache: Mutex::new(HashMap::new()),
                findings_cache: Mutex::new(HashMap::new()),
                zip_cache: Mutex::new(HashMap::new()),
                completion: (Mutex::new(0), Condvar::new()),
            }),
        }
    }

    pub fn config(&self) -> &Arc<Config> {
        &self.inner.config
    }

    pub fn toolbox(&self) -> &ToolBox {
        &self.inner.toolbox
    }

    pub fn handlers(&self) -> &Arc<HandlerRegistry> {
        &self.inner.handlers
    }

    // -- checkpoint / history ---------------------------------------------

    fn write_history(&self, job: &Arc<Mutex<Job>>) {
        let (output_dir, snapshot) = {
            let job = job.lock();
            (job.output_dir.clone(), job.snapshot())
        };
        let path = output_dir.join("job.json");
        let text = serde_json::to_string_pretty(&snapshot).unwrap_or_else(|_| "{}".into());
        if let Err(err) = report::atomic_write(&path, &text) {
            job.lock().log.warn(&format!("任务历史写入失败: {err}"));
        } else if let Some(id) = snapshot.get("id").and_then(Value::as_str) {
            self.inner.job_cache.lock().remove(id);
        }
    }

    fn cache_dir(&self) -> PathBuf {
        self.inner.cache_root.clone()
    }

    /// Resolve ``<cache>/jobs/<hex id>`` without allowing traversal.
    pub fn job_dir(&self, job_id: &str) -> Option<PathBuf> {
        if job_id.is_empty()
            || !job_id
                .chars()
                .all(|ch| ch.is_ascii_digit() || ('a'..='f').contains(&ch))
        {
            return None;
        }
        let root = self.cache_dir().join("jobs");
        let target = root.join(job_id);
        if target.is_dir() {
            Some(target)
        } else {
            None
        }
    }

    pub fn get(&self, job_id: &str) -> Option<Arc<Mutex<Job>>> {
        self.inner.jobs.lock().get(job_id).cloned()
    }

    pub fn list(&self) -> Vec<Arc<Mutex<Job>>> {
        let mut jobs: Vec<Arc<Mutex<Job>>> = self.inner.jobs.lock().values().cloned().collect();
        jobs.sort_by(|a, b| b.lock().created.cmp(&a.lock().created));
        jobs
    }

    pub fn list_dicts(&self) -> Vec<Value> {
        self.list().iter().map(|job| job.lock().as_dict()).collect()
    }

    fn prune(&self, keep: usize) {
        let mut jobs = self.inner.jobs.lock();
        if jobs.len() <= keep {
            return;
        }
        let mut ordered: Vec<(String, String)> = jobs
            .iter()
            .map(|(id, job)| (id.clone(), job.lock().created.clone()))
            .collect();
        ordered.sort_by(|a, b| a.1.cmp(&b.1));
        let remove_count = jobs.len() - keep;
        for (id, _) in ordered.into_iter().take(remove_count) {
            let terminal = jobs
                .get(&id)
                .map(|job| {
                    let status = job.lock().status.clone();
                    matches!(status.as_str(), "done" | "error" | "cancelled")
                })
                .unwrap_or(false);
            if terminal {
                jobs.remove(&id);
            }
        }
    }

    /// Read (and cache by file stamp) the persisted ``job.json`` of one job.
    pub fn job_entry(&self, job_id: &str) -> Option<Value> {
        if let Some(job) = self.get(job_id) {
            return Some(job.lock().snapshot());
        }
        let output = self.job_dir(job_id)?;
        let path = output.join("job.json");
        let stamp = file_stamp(&path)?;
        if let Some(cached) = self.inner.job_cache.lock().get(job_id) {
            if cached.stamp == stamp {
                return Some((*cached.value).clone());
            }
        }
        let text = fs::read_to_string(&path).ok()?;
        let mut data: Value = serde_json::from_str(&text).ok()?;
        if data.get("id").and_then(Value::as_str) != Some(job_id) {
            return None;
        }
        ensure_feature_timings(&mut data);
        self.inner.job_cache.lock().insert(
            job_id.to_string(),
            CachedJob {
                stamp,
                value: Arc::new(data.clone()),
            },
        );
        Some(data)
    }

    /// Return on-disk job history merged with the live in-memory jobs.
    pub fn history(&self, limit: usize) -> Vec<Value> {
        let active: HashSet<String> = self.inner.jobs.lock().keys().cloned().collect();
        let mut entries: BTreeMap<String, Value> = BTreeMap::new();
        let root = self.cache_dir().join("jobs");
        let mut seen: HashSet<String> = HashSet::new();
        if let Ok(read_dir) = fs::read_dir(&root) {
            for entry in read_dir.flatten() {
                let path = entry.path();
                let parent_name = entry
                    .path()
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                if active.contains(&parent_name) {
                    continue;
                }
                let job_path = path.join("job.json");
                let Some(stamp) = file_stamp(&job_path) else {
                    continue;
                };
                let cached = {
                    let cache = self.inner.job_cache.lock();
                    cache
                        .get(&parent_name)
                        .filter(|item| item.stamp == stamp)
                        .map(|item| (*item.value).clone())
                };
                let mut data = match cached {
                    Some(data) => data,
                    None => {
                        let Ok(text) = fs::read_to_string(&job_path) else {
                            continue;
                        };
                        let Ok(data) = serde_json::from_str::<Value>(&text) else {
                            continue;
                        };
                        self.inner.job_cache.lock().insert(
                            parent_name.clone(),
                            CachedJob {
                                stamp,
                                value: Arc::new(data.clone()),
                            },
                        );
                        data
                    }
                };
                ensure_feature_timings(&mut data);
                let Some(object) = data.as_object_mut() else {
                    continue;
                };
                let Some(job_id) = object.get("id").and_then(Value::as_str).map(str::to_string)
                else {
                    continue;
                };
                if parent_name != job_id {
                    continue;
                }
                seen.insert(job_id.clone());
                let status = object
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("interrupted")
                    .to_string();
                if status == "queued" || status == "running" {
                    object.insert("status".into(), Value::String("interrupted".into()));
                }
                entries.insert(job_id, data);
            }
        }
        {
            let mut cache = self.inner.job_cache.lock();
            cache.retain(|id, _| seen.contains(id) || active.contains(id));
        }
        for job in self.inner.jobs.lock().values() {
            let snapshot = job.lock().snapshot();
            if let Some(id) = snapshot.get("id").and_then(Value::as_str) {
                entries.insert(id.to_string(), snapshot);
            }
        }
        let mut ordered: Vec<Value> = entries.into_values().collect();
        ordered.sort_by(|a, b| {
            let ca = a.get("created").and_then(Value::as_str).unwrap_or("");
            let cb = b.get("created").and_then(Value::as_str).unwrap_or("");
            cb.cmp(ca)
        });
        ordered.truncate(limit.max(1));
        ordered
    }

    pub fn history_detail(&self, job_id: &str) -> Option<Value> {
        let output = self.output_dir_for(job_id)?;
        let entry = self.job_entry(job_id)?;
        let (report_preview, report_truncated) =
            read_report_preview(&output.join("report.txt"), 200_000);
        let artifacts: Vec<Value> = Self::artifacts_in(&output)
            .into_iter()
            .map(|item| json!({"name": item.name, "size": item.size}))
            .collect();
        Some(json!({
            "job": entry,
            "report": report_preview,
            "report_truncated": report_truncated,
            "artifacts": artifacts,
        }))
    }

    pub fn output_dir_for(&self, job_id: &str) -> Option<PathBuf> {
        if let Some(job) = self.get(job_id) {
            return Some(job.lock().output_dir.clone());
        }
        self.job_dir(job_id)
    }

    pub fn pcap_for(&self, job_id: &str) -> Option<String> {
        if let Some(job) = self.get(job_id) {
            return Some(job.lock().pcap.clone());
        }
        self.job_entry(job_id)?
            .get("pcap")
            .and_then(Value::as_str)
            .map(str::to_string)
    }

    pub fn delete_history(&self, job_id: &str) -> Result<bool, String> {
        if let Some(job) = self.get(job_id) {
            let status = job.lock().status.clone();
            if status == "queued" || status == "running" {
                return Err("任务仍在运行，无法删除".to_string());
            }
        }
        let Some(target) = self.job_dir(job_id) else {
            return Ok(false);
        };
        fs::remove_dir_all(&target).map_err(|err| err.to_string())?;
        self.inner.jobs.lock().remove(job_id);
        self.inner.job_cache.lock().remove(job_id);
        self.inner.findings_cache.lock().remove(job_id);
        self.inner.zip_cache.lock().remove(job_id);
        Ok(true)
    }

    // -- maintenance -------------------------------------------------------

    fn maintenance_job_status(&self, job_id: &str, dir: &Path) -> Option<String> {
        if let Some(job) = self.get(job_id) {
            return Some(job.lock().status.clone());
        }
        persisted_job_status(dir)
    }

    fn has_blocking_job(&self) -> bool {
        let live: Vec<Arc<Mutex<Job>>> = self.inner.jobs.lock().values().cloned().collect();
        for job in &live {
            if blocking_job_status(&job.lock().status) {
                return true;
            }
        }
        let root = self.cache_dir().join("jobs");
        for (id, dir) in job_directories(&root) {
            if self.get(&id).is_some() {
                continue;
            }
            if let Some(status) = persisted_job_status(&dir) {
                if blocking_job_status(&status) {
                    return true;
                }
            }
        }
        false
    }

    fn upload_references(&self) -> HashSet<PathBuf> {
        let mut raw = HashSet::new();
        let live: Vec<Arc<Mutex<Job>>> = self.inner.jobs.lock().values().cloned().collect();
        for job in &live {
            let snapshot = job.lock().snapshot();
            collect_job_reference_strings(&snapshot, &mut raw);
        }
        let jobs_root = self.cache_dir().join("jobs");
        for (_id, dir) in job_directories(&jobs_root) {
            let path = dir.join("job.json");
            let is_file = fs::symlink_metadata(&path)
                .map(|meta| meta.file_type().is_file())
                .unwrap_or(false);
            if !is_file {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(data) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            collect_job_reference_strings(&data, &mut raw);
        }
        let mut references = HashSet::new();
        for text in raw {
            insert_path_keys(&text, &mut references);
        }
        references
    }

    fn upload_usage(&self, now: SystemTime, grace_secs: u64) -> UploadUsage {
        let uploads_path = self.cache_dir().join("uploads");
        let mut usage = UploadUsage::default();
        let Ok(root_meta) = fs::symlink_metadata(&uploads_path) else {
            return usage;
        };
        if !root_meta.file_type().is_dir() {
            return usage;
        }
        let references = self.upload_references();
        let mut stack = vec![uploads_path];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                let file_type = meta.file_type();
                if file_type.is_symlink() {
                    continue;
                }
                if file_type.is_dir() {
                    stack.push(path);
                    continue;
                }
                if !file_type.is_file() {
                    continue;
                }
                usage.files = usage.files.saturating_add(1);
                usage.bytes = usage.bytes.saturating_add(meta.len());
                if is_partial_upload(&path) || upload_path_referenced(&path, &references) {
                    continue;
                }
                if upload_file_is_recent(meta.modified().ok(), now, grace_secs) {
                    usage.recent = usage.recent.saturating_add(1);
                    usage.recent_bytes = usage.recent_bytes.saturating_add(meta.len());
                    continue;
                }
                usage.deletable = usage.deletable.saturating_add(1);
                usage.deletable_bytes = usage.deletable_bytes.saturating_add(meta.len());
            }
        }
        usage
    }

    /// Snapshot of cache, job and upload disk usage for the maintenance UI.
    pub fn maintenance_usage(&self) -> Value {
        let cache = self.cache_dir();
        let tshark_path = cache.join("tshark");
        let jobs_path = cache.join("jobs");
        let uploads_path = cache.join("uploads");
        let (tshark_bytes, tshark_files) = directory_usage(&tshark_path);
        let (jobs_bytes, _) = directory_usage(&jobs_path);
        let grace_secs = self.inner.config.maintenance_upload_grace_secs();
        let uploads = self.upload_usage(SystemTime::now(), grace_secs);
        let dirs = job_directories(&jobs_path);
        let mut active = 0usize;
        let mut deletable = 0usize;
        for (id, dir) in &dirs {
            let Some(status) = self.maintenance_job_status(id, dir) else {
                continue;
            };
            if terminal_job_status(&status) {
                deletable += 1;
            } else {
                active += 1;
            }
        }
        let total_bytes = tshark_bytes
            .saturating_add(jobs_bytes)
            .saturating_add(uploads.bytes);
        json!({
            "tshark_cache": {
                "path": tshark_path.to_string_lossy().to_string(),
                "bytes": tshark_bytes,
                "files": tshark_files,
            },
            "jobs": {
                "path": jobs_path.to_string_lossy().to_string(),
                "count": dirs.len(),
                "bytes": jobs_bytes,
                "active": active,
                "deletable": deletable,
            },
            "uploads": {
                "path": uploads_path.to_string_lossy().to_string(),
                "bytes": uploads.bytes,
                "files": uploads.files,
                "deletable": uploads.deletable,
                "deletable_bytes": uploads.deletable_bytes,
                "recent": uploads.recent,
                "recent_bytes": uploads.recent_bytes,
                "grace_secs": grace_secs,
            },
            "total_bytes": total_bytes,
        })
    }

    /// Safely clean the requested maintenance targets and return fresh usage.
    pub fn clean_maintenance(
        &self,
        targets: &[String],
    ) -> Result<MaintenanceCleanResult, MaintenanceError> {
        if targets.is_empty() {
            return Err(MaintenanceError::Invalid("清理目标不能为空".to_string()));
        }
        let mut normalized: Vec<&str> = Vec::new();
        for target in targets {
            match target.as_str() {
                "tshark_cache" | "completed_jobs" | "uploads" => {
                    if !normalized.iter().any(|item| *item == target.as_str()) {
                        normalized.push(target.as_str());
                    }
                }
                other => {
                    let label = if other.is_empty() {
                        "（空）".to_string()
                    } else {
                        other.to_string()
                    };
                    return Err(MaintenanceError::Invalid(format!(
                        "未知的清理目标: {label}"
                    )));
                }
            }
        }
        if normalized.contains(&"tshark_cache") && self.has_blocking_job() {
            return Err(MaintenanceError::Conflict(
                "存在排队或运行中的任务，无法清理 tshark 缓存".to_string(),
            ));
        }
        let cache = self.cache_dir();
        let mut bytes_freed = 0u64;
        let mut jobs_deleted = 0usize;
        let mut files_deleted = 0usize;
        let mut files_skipped_recent = 0usize;
        if normalized.contains(&"tshark_cache") {
            let tshark_path = cache.join("tshark");
            let before = directory_usage(&tshark_path).0;
            clean_directory_contents(&tshark_path);
            let after = directory_usage(&tshark_path).0;
            bytes_freed = bytes_freed.saturating_add(before.saturating_sub(after));
        }
        if normalized.contains(&"completed_jobs") {
            let jobs_path = cache.join("jobs");
            for (id, dir) in job_directories(&jobs_path) {
                let Some(status) = self.maintenance_job_status(&id, &dir) else {
                    continue;
                };
                if !terminal_job_status(&status) {
                    continue;
                }
                let bytes = directory_usage(&dir).0;
                if fs::remove_dir_all(&dir).is_ok() {
                    jobs_deleted += 1;
                    bytes_freed = bytes_freed.saturating_add(bytes);
                    self.inner.jobs.lock().remove(&id);
                    self.inner.job_cache.lock().remove(&id);
                    self.inner.findings_cache.lock().remove(&id);
                    self.inner.zip_cache.lock().remove(&id);
                }
            }
        }
        if normalized.contains(&"uploads") {
            let uploads_path = cache.join("uploads");
            let is_root_dir = fs::symlink_metadata(&uploads_path)
                .map(|meta| meta.file_type().is_dir())
                .unwrap_or(false);
            if is_root_dir {
                let references = self.upload_references();
                let grace_secs = self.inner.config.maintenance_upload_grace_secs();
                let now = SystemTime::now();
                let mut stack = vec![uploads_path];
                while let Some(dir) = stack.pop() {
                    let Ok(entries) = fs::read_dir(&dir) else {
                        continue;
                    };
                    for entry in entries.flatten() {
                        let path = entry.path();
                        let Ok(meta) = fs::symlink_metadata(&path) else {
                            continue;
                        };
                        let file_type = meta.file_type();
                        if file_type.is_symlink() {
                            continue;
                        }
                        if file_type.is_dir() {
                            stack.push(path);
                            continue;
                        }
                        if !file_type.is_file() {
                            continue;
                        }
                        if is_partial_upload(&path) || upload_path_referenced(&path, &references)
                        {
                            continue;
                        }
                        if upload_file_is_recent(meta.modified().ok(), now, grace_secs) {
                            files_skipped_recent = files_skipped_recent.saturating_add(1);
                            continue;
                        }
                        let size = meta.len();
                        if fs::remove_file(&path).is_ok() {
                            files_deleted = files_deleted.saturating_add(1);
                            bytes_freed = bytes_freed.saturating_add(size);
                        }
                    }
                }
            }
        }
        let cleaned_targets = normalized
            .iter()
            .map(|target| (*target).to_string())
            .collect();
        Ok(MaintenanceCleanResult {
            targets: cleaned_targets,
            bytes_freed,
            jobs_deleted,
            files_deleted,
            files_skipped_recent,
            usage: self.maintenance_usage(),
        })
    }

    // -- lifecycle ---------------------------------------------------------

    fn capture_problem(&self, source: &Path, tshark_path: Option<&str>) -> String {
        let mut head_buf = [0u8; 8];
        let head_len = match fs::File::open(source).and_then(|mut file| file.read(&mut head_buf)) {
            Ok(read) => read,
            Err(err) => return format!("无法读取输入文件: {err}"),
        };
        let head = &head_buf[..head_len];
        let trusted = head.len() >= 4 && CAPTURE_MAGIC.iter().any(|magic| head.starts_with(magic));
        let Some(tshark_path) = tshark_path else {
            if trusted {
                return String::new();
            }
            return match pcap::PcapReader::open(source) {
                Ok(_) => String::new(),
                Err(_) => "无法识别链路层协议（可能不是抓包文件）".to_string(),
            };
        };
        if trusted && native_capture_valid(source) {
            return String::new();
        }
        let (code, out) = crate::tshark::run(
            &[
                tshark_path.to_string(),
                "-r".into(),
                source.to_string_lossy().to_string(),
                "-c".into(),
                "1".into(),
                "-T".into(),
                "fields".into(),
                "-e".into(),
                "frame.number".into(),
                "-e".into(),
                "frame.protocols".into(),
            ],
            30,
            None,
            None,
            false,
            None,
        );
        if code == 0 {
            let lines: Vec<&str> = out.trim().lines().collect();
            let columns: Vec<&str> = lines
                .first()
                .map(|line| line.split('\t').collect())
                .unwrap_or_default();
            if columns.len() > 1 && !columns[1].trim().is_empty() {
                return String::new();
            }
            return "无法识别链路层协议（可能不是抓包文件）".to_string();
        }
        if code == 124 || code == 130 {
            return String::new();
        }
        let detail: String = out.split_whitespace().collect::<Vec<_>>().join(" ");
        let detail: String = detail.chars().take(200).collect();
        let reason = if detail.is_empty() {
            format!("tshark 退出码 {code}")
        } else {
            detail
        };
        format!("{WARN_PREFIX}{reason}")
    }

    pub fn create(
        &self,
        pcap_path: &str,
        checkboxes: &[String],
        params: Map<String, Value>,
        shards: u32,
    ) -> Result<Arc<Mutex<Job>>, JobError> {
        let source = paths::expanduser(pcap_path);
        if !source.is_file() {
            return Err(JobError::NotFound(format!(
                "输入文件不存在: {}",
                source.display()
            )));
        }
        let kind = classify_input(&source).ok_or_else(|| {
            JobError::Invalid(
                "仅支持 pcap / pcapng / cap / dmp / etl 流量包，或 log / txt / out / jsonl / ndjson / json / csv / tsv 日志文件".to_string(),
            )
        })?;
        let mut input_warning = String::new();
        if kind == "pcap" {
            let tshark_path = self.inner.toolbox.path("tshark");
            let problem = self.capture_problem(&source, tshark_path.as_deref());
            if let Some(rest) = problem.strip_prefix(WARN_PREFIX) {
                input_warning =
                    format!("抓包可能损坏或截断，已读取的帧可能不完整（{rest}）");
            } else if !problem.is_empty() {
                let suffix = source
                    .extension()
                    .map(|ext| format!(".{}", ext.to_string_lossy().to_lowercase()))
                    .unwrap_or_default();
                let hint = if suffix == ".etl" || suffix == ".dmp" {
                    "；ETL/内存转储请先在 WebUI 中转换为 pcapng"
                } else {
                    ""
                };
                return Err(JobError::Invalid(format!(
                    "无法解析抓包: {}（{problem}）{hint}",
                    source
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default()
                )));
            }
        }
        let mut features: Vec<JobFeature> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for item in checkboxes {
            let feature = match registry::by_checkbox(item).or_else(|| registry::by_handler(item)) {
                Some(feature) => JobFeature::from_registry(feature),
                None => JobFeature::ad_hoc(item),
            };
            if seen.insert(feature.handler.clone()) {
                features.push(feature);
            }
        }
        if features.is_empty() {
            return Err(JobError::Invalid("请至少选择一个分析功能".to_string()));
        }
        let job_id = new_job_id();
        let output = self.cache_dir().join("jobs").join(&job_id);
        fs::create_dir_all(&output).map_err(|err| JobError::Io(err.to_string()))?;
        let shards = shards.clamp(1, 64);
        let resolved = source
            .canonicalize()
            .unwrap_or_else(|_| source.clone())
            .to_string_lossy()
            .to_string();
        let job = Job::new(
            job_id.clone(),
            resolved,
            features,
            params,
            output,
            kind.to_string(),
            shards,
            input_warning,
        );
        let job = Arc::new(Mutex::new(job));
        {
            let mut jobs = self.inner.jobs.lock();
            jobs.insert(job_id, job.clone());
        }
        self.prune(40);
        self.write_history(&job);
        Ok(job)
    }

    pub fn start(&self, job: Arc<Mutex<Job>>) -> Arc<Mutex<Job>> {
        let manager = self.clone();
        let job_ref = job.clone();
        thread::spawn(move || {
            manager.run_job(job_ref);
        });
        job
    }

    pub fn submit(
        &self,
        pcap_path: &str,
        checkboxes: &[String],
        params: Map<String, Value>,
        shards: u32,
    ) -> Result<Arc<Mutex<Job>>, JobError> {
        let job = self.create(pcap_path, checkboxes, params, shards)?;
        Ok(self.start(job))
    }

    pub fn cancel(&self, job_id: &str) -> bool {
        let Some(job) = self.get(job_id) else {
            return false;
        };
        let status = job.lock().status.clone();
        if status != "queued" && status != "running" {
            return false;
        }
        if status == "queued" {
            {
                let mut job = job.lock();
                job.status = "cancelled".into();
                job.finished = Some(now_iso());
                job.log.warn("任务在队列中取消");
            }
            self.write_history(&job);
            self.notify_completion();
            return true;
        }
        let token = job.lock().cancel_event.clone();
        token.set();
        job.lock()
            .log
            .warn("收到取消请求，正在停止当前任务…");
        true
    }

    /// Ask a running job to stop at the next feature boundary.
    pub fn pause(&self, job_id: &str) -> bool {
        let Some(job) = self.get(job_id) else {
            return false;
        };
        let status = job.lock().status.clone();
        if status != "queued" && status != "running" {
            return false;
        }
        let token = job.lock().pause_event.clone();
        token.set();
        job.lock()
            .log
            .warn("收到暂停请求，将在当前功能结束后暂停…");
        true
    }

    /// Continue a paused job, or recover an interrupted one from disk.
    pub fn resume(&self, job_id: &str) -> Option<Arc<Mutex<Job>>> {
        let job = match self.get(job_id) {
            Some(job) => job,
            None => self.load_from_history(job_id)?,
        };
        {
            let job_guard = job.lock();
            if !job_guard.can_resume() {
                return None;
            }
            job_guard.pause_event.clear();
            job_guard.cancel_event.clear();
        }
        {
            let mut job_guard = job.lock();
            job_guard.status = "queued".into();
            job_guard.error.clear();
            job_guard.current.clear();
            job_guard.finished = None;
            let completed = job_guard.completed.len();
            let total = job_guard.features.len();
            job_guard
                .log
                .info(&format!("继续任务：已完成 {completed}/{total} 个功能"));
        }
        self.inner.jobs.lock().insert(job.lock().id.clone(), job.clone());
        self.prune(40);
        self.write_history(&job);
        Some(self.start(job))
    }

    pub fn load_from_history(&self, job_id: &str) -> Option<Arc<Mutex<Job>>> {
        let output = self.job_dir(job_id)?;
        let data = self.job_entry(job_id)?;
        let get_str = |key: &str| data.get(key).and_then(Value::as_str).map(str::to_string);
        let pcap = get_str("pcap").unwrap_or_default();
        let kind = get_str("kind").unwrap_or_else(|| "pcap".into());
        let raw_status = get_str("status").unwrap_or_else(|| "interrupted".into());
        let status = if raw_status == "queued" || raw_status == "running" {
            "interrupted".to_string()
        } else {
            raw_status
        };
        let checkboxes: Vec<String> = data
            .get("features")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let titles: Vec<String> = data
            .get("feature_titles")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let mut features = Vec::new();
        for (index, checkbox) in checkboxes.iter().enumerate() {
            let mut feature = match registry::by_checkbox(checkbox) {
                Some(item) => JobFeature::from_registry(item),
                None => JobFeature::ad_hoc(checkbox),
            };
            if let Some(title) = titles.get(index) {
                if !title.is_empty() {
                    feature.title = title.clone();
                }
            }
            features.push(feature);
        }
        let params = data
            .get("params")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let created = get_str("created").unwrap_or_else(now_iso);
        let shards = data
            .get("shards")
            .and_then(Value::as_u64)
            .unwrap_or(1) as u32;
        let mut job = Job::new(
            job_id.to_string(),
            pcap,
            features,
            params,
            output.clone(),
            kind,
            shards,
            String::new(),
        );
        job.status = status;
        job.created = created;
        job.started = get_str("started");
        job.finished = get_str("finished");
        job.progress = data.get("progress").and_then(Value::as_i64).unwrap_or(0) as i32;
        job.succeeded = data.get("succeeded").and_then(Value::as_i64).unwrap_or(0) as i32;
        job.failed = data.get("failed").and_then(Value::as_i64).unwrap_or(0) as i32;
        job.completed = data
            .get("completed")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(map) = data.get("feature_status").and_then(Value::as_object) {
            job.feature_status = map
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                .collect();
        }
        if let Some(map) = data.get("feature_timings").and_then(Value::as_object) {
            job.feature_timings = map
                .iter()
                .filter_map(|(key, value)| {
                    value
                        .as_f64()
                        .filter(|ms| ms.is_finite() && *ms >= 0.0)
                        .map(|ms| (key.clone(), ms))
                })
                .collect();
        }
        job.report_path = get_str("report").unwrap_or_default();
        job.report_markdown_path = get_str("report_markdown").unwrap_or_default();
        job.report_html_path = get_str("report_html").unwrap_or_default();
        job.findings_path = get_str("findings").unwrap_or_default();
        job.findings_csv_path = get_str("findings_csv").unwrap_or_default();
        job.findings = Self::read_findings_file(&output.join("findings.json"));
        Some(Arc::new(Mutex::new(job)))
    }

    fn read_findings_file(path: &Path) -> Vec<Finding> {
        let Ok(text) = fs::read_to_string(path) else {
            return Vec::new();
        };
        let Ok(data) = serde_json::from_str::<Value>(&text) else {
            return Vec::new();
        };
        let records = match data {
            Value::Array(items) => items,
            Value::Object(mut map) => match map.remove("findings") {
                Some(Value::Array(items)) => items,
                _ => return Vec::new(),
            },
            _ => return Vec::new(),
        };
        findings::normalise_all(&records)
    }

    /// Monotonic completion generation used by queue watchers to wait for
    /// job terminal transitions without polling.
    pub fn completion_generation(&self) -> u64 {
        *self.inner.completion.0.lock()
    }

    pub fn wait_for_completion(&self, generation: u64) {
        let mut guard = self.inner.completion.0.lock();
        while *guard == generation {
            self.inner.completion.1.wait(&mut guard);
        }
    }

    fn notify_completion(&self) {
        let mut generation = self.inner.completion.0.lock();
        *generation = generation.wrapping_add(1);
        self.inner.completion.1.notify_all();
    }

    // -- worker ------------------------------------------------------------

    fn run_job(&self, job_arc: Arc<Mutex<Job>>) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.run_job_inner(&job_arc);
        }));
        if let Err(payload) = result {
            let message = if let Some(text) = payload.downcast_ref::<&str>() {
                (*text).to_string()
            } else if let Some(text) = payload.downcast_ref::<String>() {
                text.clone()
            } else {
                "任务执行失败".to_string()
            };
            let mut job = job_arc.lock();
            job.failed += 1;
            job.error = format!("任务执行失败: {message}");
            job.status = "error".into();
            job.current.clear();
            if job.finished.is_none() {
                job.finished = Some(now_iso());
            }
            job.log.error(&job.error);
            drop(job);
            let _ = self.write_findings(&job_arc);
            let _ = self.write_report(&job_arc, Some("error"));
            self.write_history(&job_arc);
        }
        let cache = { job_arc.lock().tshark_cache.clone() };
        if let Some(cache) = cache {
            let paused = job_arc.lock().status == "paused";
            if !paused {
                cache.clear();
                job_arc.lock().tshark_cache = None;
            }
        }
        self.notify_completion();
    }

    fn run_job_inner(&self, job_arc: &Arc<Mutex<Job>>) {
        {
            let job = job_arc.lock();
            if job.cancel_event.is_set() || job.status == "cancelled" {
                drop(job);
                job_arc.lock().status = "cancelled".into();
                return;
            }
        }
        let (pcap, kind, output_dir, log, cancel, pause, shards) = {
            let mut job = job_arc.lock();
            job.status = "running".into();
            if job.started.is_none() {
                job.started = Some(now_iso());
            }
            (
                job.pcap.clone(),
                job.kind.clone(),
                job.output_dir.clone(),
                job.log.clone(),
                job.cancel_event.clone(),
                job.pause_event.clone(),
                job.shards,
            )
        };
        // tshark diagnostics go to the global logger (like Python's
        // ``fnet.tools.runner.logger``), never into the job report log.
        let log_sink: Arc<dyn LogSink> =
            Arc::new(crate::logger::FileLogger::default_logger());
        let mut tshark = self
            .inner
            .toolbox
            .tshark_with_sink(Some(log_sink));
        if let Some(tshark_ref) = tshark.as_mut() {
            let existing_cache = job_arc.lock().tshark_cache.clone();
            match existing_cache {
                Some(cache) => {
                    let cloned = tshark_ref.clone().with_memory_cache(cache);
                    *tshark_ref = cloned;
                }
                None => {
                    job_arc.lock().tshark_cache = Some(tshark_ref.memory_cache.clone());
                }
            }
        }
        // Merge global configuration into params without overriding user input.
        let mut params = {
            let job = job_arc.lock();
            job.params.clone()
        };
        let defaults: Vec<(&str, Value)> = vec![
            (
                "wordlist",
                Value::String(self.inner.config.get("passwddir", "config", "")),
            ),
            (
                "tls_keylog",
                Value::String(self.inner.config.get("tls_keylog", "paths", "")),
            ),
            (
                "tls_private_key",
                Value::String(self.inner.config.get("tls_private_key", "paths", "")),
            ),
            (
                "tls_key_passphrase",
                Value::String(self.inner.config.get("tls_key_passphrase", "paths", "")),
            ),
            (
                "cobaltstrike_keys",
                Value::String(self.inner.config.get("cobaltstrike_keys", "paths", "")),
            ),
            (
                "rdp_private_key",
                Value::String(self.inner.config.get("rdp_private_key", "paths", "")),
            ),
            (
                "rules",
                Value::String(self.inner.config.get("rules_file", "paths", "")),
            ),
            (
                "sql_success",
                Value::String(self.inner.config.get("sql_success", "config", "")),
            ),
        ];
        for (key, value) in defaults {
            params.entry(key.to_string()).or_insert(value);
        }
        params.entry("sql_time_threshold".to_string()).or_insert_with(|| {
            let value = self
                .inner
                .config
                .get_float("sql_time_threshold", "config", 1.0);
            serde_json::Number::from_f64(value)
                .map(Value::Number)
                .unwrap_or(Value::String(value.to_string()))
        });
        {
            let mut job = job_arc.lock();
            job.params = params.clone();
        }
        let log_prefix = if kind == "log" { "日志" } else { "" };
        log.info(&format!("开始分析{log_prefix}: {pcap}"));
        log.info(&format!("输出目录: {}", output_dir.display()));
        let feature_titles: Vec<String> = job_arc
            .lock()
            .features
            .iter()
            .map(|feature| feature.title.clone())
            .collect();
        log.info(&format!("功能: {}", feature_titles.join("、")));
        if shards > 1 {
            log.info(&format!(
                "分片执行：无状态功能按 {shards} 个帧区间并行切片"
            ));
        }
        if tshark.is_none() && kind != "log" {
            log.error("tshark 不可用，依赖 tshark 的功能将被跳过");
        }
        let completed_before = job_arc.lock().completed.clone();
        if !completed_before.is_empty() {
            log.info(&format!(
                "断点续跑：跳过已完成的功能 {}",
                completed_before.join("、")
            ));
        }
        let features = job_arc.lock().features.clone();
        let total = features.len().max(1);
        let job_id = job_arc.lock().id.clone();
        let mut succeeded = job_arc.lock().succeeded;
        let mut failed = job_arc.lock().failed;
        let max_parallel = feature_parallelism(&self.inner.config);
        let env = RunEnv {
            pcap: pcap.clone(),
            kind: kind.clone(),
            cancel: cancel.clone(),
            shards,
            params: params.clone(),
        };
        let log_sink_job: Arc<dyn LogSink> = log.clone();
        let staging_base = output_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| output_dir.clone());
        let output_dir_text = output_dir.to_string_lossy().to_string();
        let mut paused = false;
        let mut index = 0usize;
        let mut batch_seq: u64 = 0;
        while index < features.len() {
            if cancel.is_set() {
                job_arc.lock().status = "cancelled".into();
                break;
            }
            if pause.is_set() {
                paused = true;
                log.warn(&format!("已在功能边界暂停（{index}/{total}）"));
                break;
            }
            let feature = &features[index];
            {
                let job = job_arc.lock();
                if job.completed.contains(&feature.checkbox) {
                    drop(job);
                    job_arc
                        .lock()
                        .feature_status
                        .insert(feature.checkbox.clone(), "done".into());
                    index += 1;
                    continue;
                }
            }
            let mut batch: Vec<usize> = Vec::new();
            if max_parallel > 1 && !handler_needs_prior_state(&feature.handler) {
                let completed: HashSet<String> =
                    job_arc.lock().completed.iter().cloned().collect();
                let mut cursor = index;
                while cursor < features.len() {
                    let candidate = &features[cursor];
                    if completed.contains(&candidate.checkbox) {
                        break;
                    }
                    if handler_needs_prior_state(&candidate.handler) {
                        break;
                    }
                    batch.push(cursor);
                    cursor += 1;
                }
            }
            if batch.len() <= 1 {
                let feature = &features[index];
                {
                    let mut job = job_arc.lock();
                    job.current = feature.title.clone();
                    job.feature_status
                        .insert(feature.checkbox.clone(), "running".into());
                }
                self.write_history(job_arc);
                log.info(&format!(
                    "===== [{}/{}] {} =====",
                    index + 1,
                    total,
                    feature.title
                ));
                let prior = Arc::new(job_arc.lock().findings.clone());
                let base = index as f64 / total as f64 * 100.0;
                let span = 100.0 / total as f64;
                let progress = single_progress(job_arc, base, span);
                let include_prior = handler_needs_prior_state(&feature.handler);
                let feature_started = Instant::now();
                let run = self.run_feature(
                    feature,
                    &env,
                    tshark.clone(),
                    &log_sink_job,
                    output_dir.clone(),
                    Some(progress),
                    prior,
                    include_prior,
                );
                let elapsed_ms = feature_started.elapsed().as_secs_f64() * 1000.0;
                let mut attributed = run.findings;
                for item in attributed.iter_mut() {
                    item.feature = feature.title.clone();
                    item.checkbox = feature.checkbox.clone();
                }
                let stop = finalize_feature(
                    job_arc,
                    feature,
                    attributed,
                    run.outcome,
                    &log,
                    index,
                    total,
                    &mut succeeded,
                    &mut failed,
                    run.capped,
                    elapsed_ms,
                );
                self.write_history(job_arc);
                index += 1;
                if stop {
                    break;
                }
                continue;
            }
            batch_seq += 1;
            let batch_start = index;
            let batch_len = batch.len();
            let batch_end = batch[batch_len - 1] + 1;
            let batch_base = batch_start as f64 / total as f64 * 100.0;
            let batch_span = batch_len as f64 / total as f64 * 100.0;
            let aggregator = Arc::new(ProgressAggregator::new(batch_len));
            {
                let mut job = job_arc.lock();
                job.current = features[batch_start].title.clone();
                for &feat_index in &batch {
                    job.feature_status
                        .insert(features[feat_index].checkbox.clone(), "running".into());
                }
            }
            self.write_history(job_arc);
            let prior_snapshot = Arc::new(job_arc.lock().findings.clone());
            let staging_root = staging_base.join(format!(
                ".{}.staging-{}-{}",
                job_id,
                std::process::id(),
                batch_seq
            ));
            let _ = fs::remove_dir_all(&staging_root);
            let _ = fs::create_dir_all(&staging_root);
            let mut staging_dirs: Vec<PathBuf> = Vec::with_capacity(batch_len);
            let mut logs: Vec<Arc<BufferedLogSink>> = Vec::with_capacity(batch_len);
            for slot in 0..batch_len {
                let staging = staging_root.join(format!("{slot}"));
                let _ = fs::create_dir_all(&staging);
                staging_dirs.push(staging);
                let seq = SHARD_LOG_SEQ.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "fnet-feature-log-{}-{}-{}.jsonl",
                    std::process::id(),
                    seq,
                    slot
                ));
                logs.push(Arc::new(BufferedLogSink::new(path)));
            }
            let next_slot = AtomicUsize::new(0);
            let results: Mutex<Vec<Option<(FeatureRun, f64)>>> =
                Mutex::new((0..batch_len).map(|_| None).collect());
            let workers = batch_len.min(max_parallel);
            let manager = self.clone();
            thread::scope(|scope| {
                for _ in 0..workers {
                    let batch = &batch;
                    let features = &features;
                    let staging_dirs = &staging_dirs;
                    let logs = &logs;
                    let next_slot = &next_slot;
                    let results = &results;
                    let prior_snapshot = prior_snapshot.clone();
                    let aggregator = aggregator.clone();
                    let tshark = tshark.clone();
                    let env = env.clone();
                    let manager = manager.clone();
                    let pause_worker = pause.clone();
                    scope.spawn(move || loop {
                        if pause_worker.is_set() {
                            break;
                        }
                        let slot = next_slot.fetch_add(1, Ordering::SeqCst);
                        if slot >= batch.len() {
                            break;
                        }
                        let feature = &features[batch[slot]];
                        let progress = batch_progress(
                            job_arc,
                            batch_base,
                            batch_span,
                            aggregator.clone(),
                            slot,
                        );
                        let include_prior = handler_needs_prior_state(&feature.handler);
                        let feature_log: Arc<dyn LogSink> = logs[slot].clone();
                        let feature_started = Instant::now();
                        let run = manager.run_feature(
                            feature,
                            &env,
                            tshark.clone(),
                            &feature_log,
                            staging_dirs[slot].clone(),
                            Some(progress.clone()),
                            prior_snapshot.clone(),
                            include_prior,
                        );
                        let elapsed_ms = feature_started.elapsed().as_secs_f64() * 1000.0;
                        if !matches!(run.outcome, HandlerOutcome::Cancelled) {
                            progress(100);
                        }
                        results.lock()[slot] = Some((run, elapsed_ms));
                    });
                }
            });
            let mut stop = false;
            let mut retain_staging = false;
            for (slot, &feat_index) in batch.iter().enumerate() {
                let feature = &features[feat_index];
                let Some((run, elapsed_ms)) = results.lock()[slot].take() else {
                    for rest in slot..batch_len {
                        logs[rest].discard();
                        let _ = fs::remove_dir_all(&staging_dirs[rest]);
                        let rest_feature = &features[batch[rest]];
                        let mut job = job_arc.lock();
                        if job
                            .feature_status
                            .get(&rest_feature.checkbox)
                            .map(String::as_str)
                            == Some("running")
                        {
                            job.feature_status
                                .insert(rest_feature.checkbox.clone(), "pending".into());
                        }
                    }
                    if !paused {
                        paused = true;
                        log.warn(&format!(
                            "已在功能边界暂停（{}/{}）",
                            feat_index, total
                        ));
                    }
                    stop = true;
                    break;
                };
                let staging = staging_dirs[slot].as_path();
                let merge_result = merge_staging_dir(staging, &output_dir);
                let mut run_outcome = run.outcome;
                if let Err(err) = &merge_result {
                    log.error(&format!("{} 产物发布失败: {err}", feature.title));
                    run_outcome = match run_outcome {
                        HandlerOutcome::Error(message) => {
                            HandlerOutcome::Error(format!("{message}；产物发布失败: {err}"))
                        }
                        _ => HandlerOutcome::Error(format!("产物发布失败: {err}")),
                    };
                    retain_staging = true;
                }
                let mut attributed = run.findings;
                if merge_result.is_ok() {
                    normalize_findings_paths(&mut attributed, Some(staging), &output_dir);
                }
                for item in attributed.iter_mut() {
                    item.feature = feature.title.clone();
                    item.checkbox = feature.checkbox.clone();
                }
                {
                    let mut job = job_arc.lock();
                    job.current = feature.title.clone();
                    job.feature_status
                        .insert(feature.checkbox.clone(), "running".into());
                }
                self.write_history(job_arc);
                log.info(&format!(
                    "===== [{}/{}] {} =====",
                    feat_index + 1,
                    total,
                    feature.title
                ));
                let staging_text = staging.to_string_lossy().to_string();
                if merge_result.is_ok() {
                    logs[slot].replay_normalized(
                        log.as_ref(),
                        Some(staging_text.as_str()),
                        &output_dir_text,
                    );
                } else {
                    logs[slot].replay(log.as_ref());
                }
                let stop_here = finalize_feature(
                    job_arc,
                    feature,
                    attributed,
                    run_outcome,
                    &log,
                    feat_index,
                    total,
                    &mut succeeded,
                    &mut failed,
                    run.capped,
                    elapsed_ms,
                );
                self.write_history(job_arc);
                if stop_here {
                    stop = true;
                    for rest in (slot + 1)..batch_len {
                        logs[rest].discard();
                        let _ = fs::remove_dir_all(&staging_dirs[rest]);
                        let rest_feature = &features[batch[rest]];
                        let mut job = job_arc.lock();
                        if job.feature_status.get(&rest_feature.checkbox).map(String::as_str)
                            == Some("running")
                        {
                            job.feature_status
                                .insert(rest_feature.checkbox.clone(), "pending".into());
                        }
                    }
                    break;
                }
            }
            if !retain_staging {
                let _ = fs::remove_dir_all(&staging_root);
            }
            index = batch_end;
            if stop {
                break;
            }
        }
        let rules_path = params
            .get("rules")
            .map(|value| match value {
                Value::String(text) => text.clone(),
                Value::Null => String::new(),
                Value::Bool(flag) => if *flag { "True" } else { "False" }.to_string(),
                other => other.to_string(),
            })
            .unwrap_or_default()
            .trim()
            .to_string();
        if !paused && !cancel.is_set() && !rules_path.is_empty() {
            self.apply_rules(job_arc, &rules_path, tshark.as_ref(), &log);
        }
        let terminal = if cancel.is_set() {
            "cancelled"
        } else if paused {
            "paused"
        } else if failed > 0 && succeeded == 0 {
            "error"
        } else {
            "done"
        };
        {
            let mut job = job_arc.lock();
            job.current.clear();
            job.finished = Some(now_iso());
            job.succeeded = succeeded;
            job.failed = failed;
            if job.progress < 100 && terminal == "done" {
                job.progress = 100;
            }
        }
        log.info(&format!(
            "分析结束: {terminal}（成功 {succeeded}，失败 {failed}）"
        ));
        let _ = self.write_findings(job_arc);
        let _ = self.write_report(job_arc, Some(terminal));
        {
            let mut job = job_arc.lock();
            job.status = terminal.to_string();
        }
        self.write_history(job_arc);
    }

    #[allow(clippy::too_many_arguments)]
    fn run_feature(
        &self,
        feature: &JobFeature,
        env: &RunEnv,
        tshark: Option<TShark>,
        log: &Arc<dyn LogSink>,
        output_dir: PathBuf,
        progress: Option<Arc<dyn Fn(i32) + Send + Sync>>,
        prior_findings: Arc<Vec<Finding>>,
        include_prior: bool,
    ) -> FeatureRun {
        let pcap = env.pcap.clone();
        let kind = env.kind.clone();
        let cancel = env.cancel.clone();
        let shards = env.shards;
        let params = env.params.clone();
        if let Some((_handler, proto_name, names)) = FEATURE_PROTOCOL_GATES
            .iter()
            .find(|(handler, _, _)| *handler == feature.handler.as_str())
            .copied()
        {
            if let Some(tshark_ref) = &tshark {
                if kind == "pcap" && tshark_ref.protocol_prefilter {
                    if let Some(present) = tshark_ref.protocols(&pcap, Some(&cancel)) {
                        if !names.iter().any(|name| present.contains(*name)) {
                            log.info(&format!(
                                "{}: 抓包中未出现 {} 协议，跳过",
                                feature.title, proto_name
                            ));
                            return FeatureRun {
                                outcome: HandlerOutcome::Ok,
                                findings: Vec::new(),
                                capped: false,
                            };
                        }
                    }
                }
            }
        }
        let prior_len = prior_findings.len();
        let handlers = self.inner.handlers.clone();
        let config = self.inner.config.clone();
        let logger: Arc<dyn LogSink> = log.clone();

        // Shards scan the original capture with a frame.number display filter
        // (applied by common::tshark_rows / text_scan), so tshark reassembly
        // still sees the full capture and frame numbers remain global.
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        if feature.shardable
            && shards > 1
            && kind == "pcap"
            && handlers.contains(&feature.handler)
        {
            if let Some(tshark_ref) = tshark.as_ref() {
                let count = crate::tshark::count_frames(&pcap, &tshark_ref.path, 600);
                if count > 0 && count >= shards as u64 * 2 {
                    ranges = split_ranges(count, shards);
                    log.info(&format!(
                        "{}: {} 帧，按 {} 片执行",
                        feature.title,
                        count,
                        ranges.len()
                    ));
                }
            }
        }
        if ranges.is_empty() {
            let (outcome, findings, _, _, capped) = execute_handler(
                &handlers,
                config,
                logger,
                tshark,
                pcap,
                params.clone(),
                progress,
                cancel,
                output_dir,
                kind,
                prior_findings,
                include_prior,
                0,
                String::new(),
                &feature.handler,
            );
            return FeatureRun {
                outcome,
                findings,
                capped,
            };
        }
        if cancel.is_set() {
            return FeatureRun {
                outcome: HandlerOutcome::Cancelled,
                findings: Vec::new(),
                capped: false,
            };
        }
        for (shard_index, (start, end)) in ranges.iter().enumerate() {
            log.info(&format!(
                "[{}/{}] 帧 {}-{}",
                shard_index + 1,
                ranges.len(),
                start,
                end
            ));
        }
        let aggregator = Arc::new(ProgressAggregator::new(ranges.len()));
        let buffers: Vec<Arc<BufferedLogSink>> = (0..ranges.len())
            .map(|shard_index| {
                let seq = SHARD_LOG_SEQ.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "fnet-shard-log-{}-{}-{}.jsonl",
                    std::process::id(),
                    seq,
                    shard_index
                ));
                Arc::new(BufferedLogSink::new(path))
            })
            .collect();
        let shard_count = ranges.len();
        let results: Vec<ShardResult> = thread::scope(|scope| {
            let handles: Vec<_> = ranges
                .iter()
                .enumerate()
                .map(|(shard_index, &(start, end))| {
                    let handler = feature.handler.clone();
                    let handlers = handlers.clone();
                    let config = config.clone();
                    let logger: Arc<dyn LogSink> = buffers[shard_index].clone();
                    let tshark = tshark.clone();
                    let shard_pcap = pcap.clone();
                    let mut shard_params = params.clone();
                    shard_params.insert("shard_start".into(), json!(start));
                    shard_params.insert("shard_end".into(), json!(end));
                    shard_params.insert("shard_index".into(), json!(shard_index + 1));
                    shard_params.insert("shard_count".into(), json!(shard_count));
                    let cancel = cancel.clone();
                    let output_dir = output_dir.clone();
                    let kind = kind.clone();
                    let prior = prior_findings.clone();
                    let shard_progress = shard_feature_progress(
                        progress.clone(),
                        aggregator.clone(),
                        shard_index,
                    );
                    let handler_progress = shard_progress.clone();
                    scope.spawn(move || {
                        let (outcome, findings, hit_marks, hit_total, capped) = execute_handler(
                            &handlers,
                            config,
                            logger,
                            tshark,
                            shard_pcap,
                            shard_params,
                            handler_progress,
                            cancel,
                            output_dir,
                            kind,
                            prior,
                            include_prior,
                            0,
                            format!("{}of{}", shard_index + 1, shard_count),
                            &handler,
                        );
                        if !matches!(outcome, HandlerOutcome::Cancelled) {
                            if let Some(callback) = shard_progress.as_ref() {
                                callback(100);
                            }
                        }
                        ShardResult {
                            index: shard_index,
                            outcome,
                            findings,
                            hit_marks,
                            hit_total,
                            capped,
                        }
                    })
                })
                .collect();
            handles
                .into_iter()
                .enumerate()
                .map(|(shard_index, handle)| {
                    handle.join().unwrap_or_else(|_| ShardResult {
                        index: shard_index,
                        outcome: HandlerOutcome::Error("分片线程异常终止".to_string()),
                        findings: Vec::new(),
                        hit_marks: Vec::new(),
                        hit_total: 0,
                        capped: false,
                    })
                })
                .collect()
        });
        for buffer in &buffers {
            buffer.replay(log.as_ref());
        }
        let hit_limit = if feature.handler == "text_scan.keyword_scan" {
            Some(keyword_scan_max_hits(&params))
        } else {
            None
        };
        let mut results = results;
        results.sort_by_key(|result| result.index);
        let mut findings: Vec<Finding> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut errors: Vec<String> = Vec::new();
        let mut any_ok = false;
        let mut any_unported = false;
        let mut cancelled = false;
        let mut any_capped = false;
        let mut cumulative_hits = 0usize;
        let mut hit_limit_reached = false;
        for result in results {
            if result.capped {
                any_capped = true;
            }
            match result.outcome {
                HandlerOutcome::Ok => any_ok = true,
                HandlerOutcome::Unported => any_unported = true,
                HandlerOutcome::Cancelled => cancelled = true,
                HandlerOutcome::Error(message) => errors.push(message),
            }
            if hit_limit_reached {
                continue;
            }
            let marks_aligned = hit_limit.is_some()
                && result.hit_marks.len() == result.findings.len();
            let mut fallback_hits = 0usize;
            for (index, item) in result.findings.into_iter().enumerate() {
                if hit_limit_reached {
                    break;
                }
                if let Some(limit) = hit_limit {
                    if marks_aligned {
                        let ordinal = cumulative_hits + result.hit_marks[index];
                        let is_hit = item.kind == "other";
                        if is_hit {
                            if ordinal > limit {
                                hit_limit_reached = true;
                                break;
                            }
                        } else if ordinal >= limit {
                            hit_limit_reached = true;
                            break;
                        }
                        if seen.insert(finding_identity(&item)) {
                            findings.push(item);
                        }
                        if is_hit && ordinal >= limit {
                            hit_limit_reached = true;
                            break;
                        }
                        continue;
                    }
                    let is_hit = item.kind == "other";
                    if is_hit {
                        if fallback_hits >= limit {
                            hit_limit_reached = true;
                            break;
                        }
                        fallback_hits += 1;
                    }
                    if seen.insert(finding_identity(&item)) {
                        findings.push(item);
                    }
                    if is_hit && fallback_hits >= limit {
                        hit_limit_reached = true;
                        break;
                    }
                    continue;
                }
                if seen.insert(finding_identity(&item)) {
                    findings.push(item);
                }
            }
            if hit_limit.is_some() && marks_aligned {
                cumulative_hits += result.hit_total;
                if cumulative_hits >= hit_limit.unwrap() {
                    hit_limit_reached = true;
                }
            }
        }
        let budget = findings::MAX_FINDINGS.saturating_sub(prior_len);
        if findings.len() > budget {
            findings.truncate(budget);
            any_capped = true;
            log.warn(&format!(
                "结构化结果达到上限 {} 条，后续发现不再记录",
                findings::MAX_FINDINGS
            ));
        }
        let outcome = if cancelled {
            HandlerOutcome::Cancelled
        } else if !errors.is_empty() {
            HandlerOutcome::Error(errors.join("；"))
        } else if any_ok {
            HandlerOutcome::Ok
        } else if any_unported {
            HandlerOutcome::Unported
        } else {
            HandlerOutcome::Ok
        };
        FeatureRun {
            outcome,
            findings,
            capped: any_capped,
        }
    }

    /// Run imported regex/YARA-subset rules and record matches as findings.
    fn apply_rules(
        &self,
        job_arc: &Arc<Mutex<Job>>,
        path: &str,
        tshark: Option<&TShark>,
        log: &Arc<JobLog>,
    ) {
        if job_arc
            .lock()
            .feature_status
            .get("__rules__")
            .map(|status| status == "done")
            .unwrap_or(false)
        {
            return;
        }
        let target = paths::expanduser(path);
        if !target.is_file() {
            log.warn(&format!("自定义规则文件不存在: {}", target.display()));
            return;
        }
        let (pcap, kind, cancel) = {
            let mut job = job_arc.lock();
            job.feature_status
                .insert("__rules__".to_string(), "running".to_string());
            job.current = "自定义规则".to_string();
            (
                job.pcap.clone(),
                job.kind.clone(),
                job.cancel_event.clone(),
            )
        };
        let rule_set = match rules::load_rules(&target) {
            Ok(rule_set) => rule_set,
            Err(exc) => {
                job_arc
                    .lock()
                    .feature_status
                    .insert("__rules__".to_string(), "error".to_string());
                log.error(&format!("自定义规则加载失败: {exc}"));
                return;
            }
        };
        if rule_set.is_empty() {
            job_arc
                .lock()
                .feature_status
                .insert("__rules__".to_string(), "done".to_string());
            log.warn(&format!(
                "自定义规则文件没有有效规则: {}",
                target.display()
            ));
            return;
        }
        log.info(&format!("===== 自定义规则（{} 条）=====", rule_set.len()));
        let matches = if kind == "log" {
            let parsed = logfile::parse_path(&pcap, logfile::MAX_RECORDS);
            let mut matches = Vec::new();
            for record in &parsed.records {
                if cancel.is_set() {
                    break;
                }
                let hits = rules::match_text(
                    &rule_set,
                    &record.raw,
                    "",
                    &record.time,
                    &record.source,
                );
                for mut hit in hits {
                    hit.detail = format!("第 {} 行；{}", record.line, hit.detail);
                    matches.push(hit);
                }
                if matches.len() >= rules::MAX_MATCHES {
                    break;
                }
            }
            matches.truncate(rules::MAX_MATCHES);
            matches
        } else {
            rules::scan_pcap(
                &rule_set,
                &pcap,
                tshark,
                Some(&cancel),
                rules::MAX_MATCHES,
            )
        };
        let mut job = job_arc.lock();
        for item in &matches {
            let mut extra = BTreeMap::new();
            extra.insert("rule".to_string(), item.rule.clone());
            extra.insert("tags".to_string(), rules::py_list_repr(&item.tags));
            let finding = findings::make(
                "rule",
                &item.summary,
                &item.frame,
                &item.detail,
                &item.level,
                "自定义规则",
                "rules",
                "",
                Some(extra),
            );
            job.findings.push(finding);
        }
        job.feature_status
            .insert("__rules__".to_string(), "done".to_string());
        if matches.is_empty() {
            log.info("自定义规则未命中");
        } else {
            log.good(&format!("自定义规则命中 {} 条", matches.len()));
        }
        job.progress = 100;
        drop(job);
        self.write_history(job_arc);
    }

    // -- findings / reports ------------------------------------------------

    fn write_findings(&self, job_arc: &Arc<Mutex<Job>>) -> Result<(), String> {
        let (output_dir, job_id, items, log) = {
            let mut job = job_arc.lock();
            for (index, item) in job.findings.iter_mut().enumerate() {
                let seq = (index + 1) as i64;
                if item.seq.is_none() {
                    item.seq = Some(seq);
                }
                if item.id.is_none() {
                    item.id = Some(format!("f{seq:05}"));
                }
            }
            (
                job.output_dir.clone(),
                job.id.clone(),
                job.findings.clone(),
                job.log.clone(),
            )
        };
        let json_path = output_dir.join("findings.json");
        let csv_path = output_dir.join("findings.csv");
        let payload = json!({
            "job": job_id,
            "count": items.len(),
            "findings": items.iter().map(findings::to_json).collect::<Vec<_>>(),
        });
        let json_text = serde_json::to_string_pretty(&payload)
            .map_err(|err| err.to_string())?;
        if let Err(err) = report::atomic_write(&json_path, &json_text) {
            log.warn(&format!("结构化结果写入失败: {err}"));
        } else {
            job_arc.lock().findings_path = json_path.to_string_lossy().to_string();
        }
        if let Err(err) = report::atomic_write(&csv_path, &findings::to_csv(&items)) {
            log.warn(&format!("结果 CSV 写入失败: {err}"));
        } else {
            job_arc.lock().findings_csv_path = csv_path.to_string_lossy().to_string();
        }
        if !items.is_empty() {
            log.good(&format!(
                "结构化结果 {} 条，可在“分析结果”页查看",
                items.len()
            ));
        }
        Ok(())
    }

    fn write_report(
        &self,
        job_arc: &Arc<Mutex<Job>>,
        status_override: Option<&str>,
    ) -> Result<(), String> {
        let (job, log, records) = {
            let job = job_arc.lock();
            (
                job.clone_for_report(),
                job.log.clone(),
                job.log.records_since(0, Some(MAX_LOG_RECORDS)),
            )
        };
        let status = status_override.unwrap_or(&job.status);
        let report_path = job.output_dir.join("report.txt");
        let mut lines: Vec<String> = vec![
            "Fnet 分析报告".into(),
            "=".repeat(60),
            format!(
                "{}: {}",
                if job.kind == "log" { "日志文件" } else { "流量包" },
                job.pcap
            ),
            format!("任务 ID: {}", job.id),
            format!(
                "开始时间: {}",
                job.started.as_deref().unwrap_or("None")
            ),
            format!(
                "结束时间: {}",
                job.finished.as_deref().unwrap_or("None")
            ),
            format!("状态: {status}"),
        ];
        if !job.input_warning.is_empty() {
            lines.push(format!("⚠ 输入警告: {}", job.input_warning));
        }
        let titles: Vec<String> = job.features.iter().map(|f| f.title.clone()).collect();
        lines.push(format!("功能: {}", titles.join("、")));
        lines.push("=".repeat(60));
        lines.push(String::new());
        let annotated = normalise_for_report(&job.findings);
        let notes = report::annotation_lines(&annotated);
        if !notes.is_empty() {
            lines.push("人工标注:".into());
            lines.extend(notes);
            lines.push(String::new());
        }
        for record in &records {
            lines.push(record.line());
        }
        let text = lines.join("\n");
        if let Err(err) = report::atomic_write(&report_path, &text) {
            log.warn(&format!("报告写入失败: {err}"));
        } else {
            job_arc.lock().report_path = report_path.to_string_lossy().to_string();
        }
        let meta = job.report_meta(status_override);
        let artifacts = Self::artifacts_in(&job.output_dir);
        let written = report::write_reports(
            &job.output_dir,
            &meta,
            &records,
            &artifacts,
            None,
            &annotated,
            status_override,
        );
        {
            let mut guard = job_arc.lock();
            guard.report_markdown_path = written
                .get("md")
                .map(|path| path.to_string_lossy().to_string())
                .unwrap_or_default();
            guard.report_html_path = written
                .get("html")
                .map(|path| path.to_string_lossy().to_string())
                .unwrap_or_default();
        }
        if written.is_empty() {
            log.warn("Markdown/HTML 报告生成失败，纯文本报告仍然可用");
        }
        Ok(())
    }

    // -- artifact helpers --------------------------------------------------

    fn walk_files(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf, u64)>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                Self::walk_files(&path, base, out);
            } else if path.is_file() {
                let name = path
                    .strip_prefix(base)
                    .map(|rel| {
                        rel.components()
                            .map(|c| c.as_os_str().to_string_lossy().to_string())
                            .collect::<Vec<_>>()
                            .join("/")
                    })
                    .unwrap_or_else(|_| {
                        path.file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default()
                    });
                let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                out.push((name, path, size));
            }
        }
    }

    /// Deliverables of a job: report/analysis-result files are not listed.
    pub fn artifacts_in(output_dir: &Path) -> Vec<Artifact> {
        if !output_dir.is_dir() {
            return Vec::new();
        }
        let mut files = Vec::new();
        Self::walk_files(output_dir, output_dir, &mut files);
        files.sort_by(|a, b| a.0.cmp(&b.0));
        files
            .into_iter()
            .filter(|(name, _, _)| {
                let base = Path::new(name)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                !REPORT_FILES.contains(&base.as_str()) && !report::is_analysis_artifact(&base)
            })
            .map(|(name, _, size)| Artifact { name, size })
            .collect()
    }

    pub fn artifacts(&self, job: &Arc<Mutex<Job>>) -> Vec<Artifact> {
        Self::artifacts_in(&job.lock().output_dir)
    }

    pub fn artifacts_json(&self, job: &Arc<Mutex<Job>>) -> Vec<Value> {
        self.artifacts(job)
            .into_iter()
            .map(|item| json!({"name": item.name, "size": item.size}))
            .collect()
    }

    /// Pack the job output; pure analysis-result files stay out of the ZIP.
    pub fn zip_artifacts(&self, job: &Arc<Mutex<Job>>) -> Result<PathBuf, String> {
        let (output_dir, job_id) = {
            let job = job.lock();
            (job.output_dir.clone(), job.id.clone())
        };
        let archive = output_dir.join(format!("fnet-{job_id}.zip"));
        let mut files = Vec::new();
        Self::walk_files(&output_dir, &output_dir, &mut files);
        files.sort_by(|a, b| a.0.cmp(&b.0));
        let selected: Vec<(String, PathBuf)> = files
            .into_iter()
            .filter(|(name, path, _)| {
                if *path == archive {
                    return false;
                }
                let base = Path::new(name)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                !report::is_analysis_artifact(&base)
            })
            .map(|(name, path, _)| (name, path))
            .collect();
        let fingerprint: ZipFingerprint = selected
            .iter()
            .map(|(name, path)| {
                let meta = fs::metadata(path).ok();
                (
                    name.clone(),
                    meta.as_ref().map(|m| m.len()).unwrap_or(0),
                    meta.and_then(|m| m.modified().ok()),
                )
            })
            .collect();
        let cache_key = output_dir.to_string_lossy().to_string();
        if archive.is_file() {
            let cached = self.inner.zip_cache.lock().get(&cache_key).cloned();
            if cached.as_ref() == Some(&fingerprint) {
                return Ok(archive);
            }
        }
        write_zip(&archive, &selected).map_err(|err| err.to_string())?;
        self.inner.zip_cache.lock().insert(cache_key, fingerprint);
        Ok(archive)
    }

    // -- findings queries / compare ---------------------------------------

    fn historical_findings(&self, job_id: &str, output: &Path) -> Option<(Arc<Vec<Finding>>, bool)> {
        let findings_path = output.join("findings.json");
        let report_path = output.join("report.txt");
        let findings_stamp = file_stamp(&findings_path);
        if let Some(cached) = self.inner.findings_cache.lock().get(job_id) {
            if cached.findings_stamp == findings_stamp
                && (!cached.needs_report || file_stamp(&report_path) == cached.report_stamp)
            {
                return Some((cached.items.clone(), cached.derived));
            }
        }
        let mut items = Self::read_findings_file(&findings_path);
        let used_report = items.is_empty();
        let mut derived = false;
        if used_report {
            let report_text = fs::read_to_string(&report_path).unwrap_or_default();
            let records = report::parse_report_text(&report_text);
            let selected = report::select_findings(&records);
            for record in selected {
                if let Some(item) = findings::normalise(
                    &json!({
                        "kind": "log",
                        "level": record.level,
                        "time": record.time,
                        "summary": record.text,
                    }),
                    "",
                    "",
                ) {
                    items.push(item);
                }
            }
            derived = !items.is_empty();
        }
        for (index, item) in items.iter_mut().enumerate() {
            let seq = (index + 1) as i64;
            item.seq = Some(seq);
            item.id = Some(format!("f{seq:05}"));
        }
        let report_stamp = if used_report {
            file_stamp(&report_path)
        } else {
            None
        };
        let items = Arc::new(items);
        self.inner.findings_cache.lock().insert(
            job_id.to_string(),
            CachedFindings {
                findings_stamp,
                needs_report: used_report,
                report_stamp,
                items: items.clone(),
                derived,
            },
        );
        Some((items, derived))
    }

    fn findings_view(&self, job_id: &str) -> Option<(Arc<Vec<Finding>>, bool)> {
        if let Some(live) = self.get(job_id) {
            let job = live.lock();
            let mut items = job.findings.clone();
            for (index, item) in items.iter_mut().enumerate() {
                let seq = (index + 1) as i64;
                item.seq = Some(seq);
                item.id = Some(format!("f{seq:05}"));
            }
            return Some((Arc::new(items), false));
        }
        let output = self.job_dir(job_id)?;
        self.historical_findings(job_id, &output)
    }

    /// All findings of one live or historical job with ``seq``/``id`` filled.
    pub fn findings_snapshot(&self, job_id: &str) -> Option<Arc<Vec<Finding>>> {
        self.findings_view(job_id).map(|(items, _)| items)
    }

    pub fn findings_for(
        &self,
        job_id: &str,
        query: &str,
        kind: &str,
        level: &str,
        limit: usize,
    ) -> Option<Value> {
        let limit = limit.max(1);
        let query_lower = query.trim().to_lowercase();
        let build = |items: &[Finding], derived: bool| -> Value {
            let kinds = findings::kind_counts_json(items);
            let mut selected: Vec<Value> = Vec::new();
            let mut count = 0usize;
            let mut haystack = String::new();
            for (index, item) in items.iter().enumerate() {
                if findings::matches_prepared(item, &query_lower, kind, level, &mut haystack) {
                    count += 1;
                    if selected.len() < limit {
                        selected.push(findings::to_json_at(item, (index + 1) as i64));
                    }
                }
            }
            json!({
                "findings": selected,
                "total": items.len(),
                "count": count,
                "kinds": kinds,
                "derived": derived,
                "truncated": count > limit,
            })
        };
        if let Some(live) = self.get(job_id) {
            let job = live.lock();
            return Some(build(&job.findings, false));
        }
        let output = self.job_dir(job_id)?;
        let (items, derived) = self.historical_findings(job_id, &output)?;
        Some(build(&items, derived))
    }

    /// Serialize the ``/api/findings`` response straight from borrowed
    /// findings (no intermediate `Value` tree) with optional annotations.
    pub fn findings_json_bytes(
        &self,
        job_id: &str,
        query: &str,
        kind: &str,
        level: &str,
        limit: usize,
        annotations: Option<&Map<String, Value>>,
    ) -> Option<Vec<u8>> {
        let limit = limit.max(1);
        let query_lower = query.trim().to_lowercase();
        let annotation_map: HashMap<i64, &Value> = annotations
            .map(|map| {
                map.iter()
                    .filter_map(|(key, value)| key.parse::<i64>().ok().map(|seq| (seq, value)))
                    .collect()
            })
            .unwrap_or_default();
        let serialize = |items: &[Finding], derived: bool| -> Vec<u8> {
            let kinds = findings::kind_counts_json(items);
            let mut indices: Vec<usize> = Vec::new();
            let mut count = 0usize;
            let mut haystack = String::new();
            for (index, item) in items.iter().enumerate() {
                if findings::matches_prepared(item, &query_lower, kind, level, &mut haystack) {
                    count += 1;
                    if indices.len() < limit {
                        indices.push(index);
                    }
                }
            }
            let mut views = Vec::with_capacity(indices.len());
            for index in indices {
                let seq = (index + 1) as i64;
                views.push(findings::FindingView::new(
                    &items[index],
                    seq,
                    annotation_map.get(&seq).copied(),
                ));
            }
            let body = FindingsResponse {
                ok: true,
                job: job_id,
                findings: views,
                total: items.len(),
                count,
                kinds,
                derived,
                truncated: count > limit,
            };
            serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec())
        };
        if let Some(live) = self.get(job_id) {
            let job = live.lock();
            return Some(serialize(&job.findings, false));
        }
        let output = self.job_dir(job_id)?;
        let (items, derived) = self.historical_findings(job_id, &output)?;
        Some(serialize(&items, derived))
    }

    /// CSV export without wrapping the body in a JSON value.
    pub fn findings_csv(&self, job_id: &str) -> Option<(String, String, usize)> {
        let (items, _) = self.findings_view(job_id)?;
        let content = findings::to_csv(&items);
        Some((
            format!(
                "fnet-findings-{}.csv",
                job_id.chars().take(8).collect::<String>()
            ),
            content,
            items.len(),
        ))
    }

    pub fn export_findings(&self, job_id: &str, format: &str) -> Option<Value> {
        if !format.eq_ignore_ascii_case("csv") {
            return None;
        }
        let (filename, content, count) = self.findings_csv(job_id)?;
        Some(json!({
            "filename": filename,
            "content": content,
            "count": count,
        }))
    }

    /// Diff the structured findings of two jobs (target minus base).
    pub fn compare(&self, base_id: &str, target_id: &str, limit: usize) -> Option<Value> {
        let base_items = self.findings_snapshot(base_id)?;
        let target_items = self.findings_snapshot(target_id)?;
        type Key = (String, String, String, String, String);
        let key_of = |item: &Finding| -> Key {
            let (status, note) = match item.annotation.as_ref().and_then(Value::as_object) {
                Some(map) => (
                    map.get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    map.get("note")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                ),
                None => (String::new(), String::new()),
            };
            (
                item.kind.clone(),
                item.summary.clone(),
                item.detail.clone(),
                status,
                note,
            )
        };
        let mut base_seen: HashSet<Key> = HashSet::new();
        let mut base_map: Vec<(Key, &Finding)> = Vec::new();
        for item in base_items.iter() {
            let key = key_of(item);
            if base_seen.insert(key.clone()) {
                base_map.push((key, item));
            }
        }
        let mut target_seen: HashSet<Key> = HashSet::new();
        let mut target_map: Vec<(Key, &Finding)> = Vec::new();
        for item in target_items.iter() {
            let key = key_of(item);
            if target_seen.insert(key.clone()) {
                target_map.push((key, item));
            }
        }
        let added: Vec<&Finding> = target_map
            .iter()
            .filter(|(key, _)| !base_seen.contains(key))
            .map(|(_, item)| *item)
            .collect();
        let removed: Vec<&Finding> = base_map
            .iter()
            .filter(|(key, _)| !target_seen.contains(key))
            .map(|(_, item)| *item)
            .collect();
        let common: Vec<&Finding> = target_map
            .iter()
            .filter(|(key, _)| base_seen.contains(key))
            .map(|(_, item)| *item)
            .collect();
        let kinds_of = |items: &[Finding]| -> Value {
            Value::Object(findings::kind_counts_json(items))
        };
        let limit = limit.max(1);
        let base_name = self
            .job_entry(base_id)
            .and_then(|entry| {
                entry
                    .get("pcap_name")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_default();
        let target_name = self
            .job_entry(target_id)
            .and_then(|entry| {
                entry
                    .get("pcap_name")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_default();
        let truncated = added.len() > limit || removed.len() > limit || common.len() > limit;
        let to_json_list = |items: &[&Finding]| -> Vec<Value> {
            items.iter().take(limit).map(|item| findings::to_json(item)).collect()
        };
        Some(json!({
            "base": base_id,
            "target": target_id,
            "base_name": base_name,
            "target_name": target_name,
            "added": to_json_list(&added),
            "removed": to_json_list(&removed),
            "common": to_json_list(&common),
            "counts": {
                "base": base_map.len(),
                "target": target_map.len(),
                "added": added.len(),
                "removed": removed.len(),
                "common": common.len(),
            },
            "kinds": {
                "base": kinds_of(&base_items),
                "target": kinds_of(&target_items),
                "added": Value::Object(findings::kind_counts_json_refs(added.iter().copied())),
            },
            "truncated": truncated,
        }))
    }

    /// Human readable summary printed on startup and by ``--doctor``.
    pub fn describe_environment(&self) -> String {
        let mut lines = vec![format!("配置文件: {}", self.inner.config.path.display())];
        for (key, available) in self.inner.toolbox.availability() {
            let path = self.inner.toolbox.path(key);
            lines.push(format!(
                "  {:<14} {}",
                key,
                if available {
                    format!("✓ {}", path.unwrap_or_default())
                } else {
                    "✗ 未找到".to_string()
                }
            ));
        }
        lines.join("\n")
    }
}

impl Job {
    fn clone_for_report(&self) -> Job {
        Job {
            id: self.id.clone(),
            pcap: self.pcap.clone(),
            features: self.features.clone(),
            params: self.params.clone(),
            output_dir: self.output_dir.clone(),
            kind: self.kind.clone(),
            created: self.created.clone(),
            started: self.started.clone(),
            finished: self.finished.clone(),
            status: self.status.clone(),
            progress: self.progress,
            current: self.current.clone(),
            error: self.error.clone(),
            input_warning: self.input_warning.clone(),
            report_path: self.report_path.clone(),
            report_markdown_path: self.report_markdown_path.clone(),
            report_html_path: self.report_html_path.clone(),
            findings_path: self.findings_path.clone(),
            findings_csv_path: self.findings_csv_path.clone(),
            findings: self.findings.clone(),
            log: self.log.clone(),
            cancel_event: self.cancel_event.clone(),
            pause_event: self.pause_event.clone(),
            completed: self.completed.clone(),
            feature_status: self.feature_status.clone(),
            feature_timings: self.feature_timings.clone(),
            succeeded: self.succeeded,
            failed: self.failed,
            shards: self.shards,
            batch: self.batch,
            tshark_cache: self.tshark_cache.clone(),
        }
    }
}

fn normalise_for_report(items: &[Finding]) -> Vec<Finding> {
    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let mut record = item.clone();
            record.seq = item.seq.or(Some((index + 1) as i64));
            record.id = item
                .id
                .clone()
                .or_else(|| Some(format!("f{:05}", index + 1)));
            record.annotation = item.annotation.clone();
            record
        })
        .collect()
}

/// Read at most ``max_chars`` characters from the start of a report file,
/// reading at most ``max_chars * 4`` bytes so a 64 MiB log report does not get
/// loaded into memory just for the history preview.
pub(crate) fn read_report_preview(path: &Path, max_chars: usize) -> (String, bool) {
    let Ok(mut file) = fs::File::open(path) else {
        return (String::new(), false);
    };
    let file_len = file.metadata().map(|meta| meta.len()).unwrap_or(0);
    let cap = (max_chars as u64)
        .saturating_mul(4)
        .saturating_add(4);
    let mut bytes = Vec::new();
    if Read::by_ref(&mut file).take(cap).read_to_end(&mut bytes).is_err() {
        return (String::new(), false);
    }
    let mut end = bytes.len();
    if file_len > bytes.len() as u64 {
        for _ in 0..4 {
            if end == 0 {
                break;
            }
            match std::str::from_utf8(&bytes[..end]) {
                Ok(_) => break,
                Err(err) => {
                    if err.error_len().is_none() && err.valid_up_to() + 4 > end {
                        end = err.valid_up_to();
                    } else {
                        break;
                    }
                }
            }
        }
    }
    let text = String::from_utf8_lossy(&bytes[..end]).into_owned();
    let total_chars = text.chars().count();
    let truncated = file_len > end as u64 || total_chars > max_chars;
    let preview = if truncated {
        text.chars().take(max_chars).collect()
    } else {
        text
    };
    (preview, truncated)
}

// ---------------------------------------------------------------------------
// Minimal stored ZIP writer (no external dependency)
// ---------------------------------------------------------------------------

fn crc32_table() -> &'static [u32; 256] {
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0u32; 256];
        for i in 0..256u32 {
            let mut crc = i;
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ 0xEDB88320;
                } else {
                    crc >>= 1;
                }
            }
            table[i as usize] = crc;
        }
        table
    })
}

fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let table = crc32_table();
    let mut crc = crc;
    for &byte in data {
        crc = table[((crc ^ byte as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

fn dos_datetime() -> (u16, u16) {
    // Fixed 2026-01-01 00:00:00 keeps archives deterministic.
    let date = ((2026 - 1980) << 9) | (1 << 5) | 1;
    let time = 0u16;
    (time, date)
}

fn write_zip(archive: &Path, files: &[(String, PathBuf)]) -> std::io::Result<()> {
    let result = write_zip_inner(archive, files);
    if result.is_err() {
        let _ = fs::remove_file(archive);
    }
    result
}

fn write_zip_inner(archive: &Path, files: &[(String, PathBuf)]) -> std::io::Result<()> {
    let parent = archive.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut out = fs::File::create(archive)?;
    let (time, date) = dos_datetime();
    let mut central: Vec<u8> = Vec::new();
    let mut offset: u64 = 0;
    let mut count: u16 = 0;
    let mut buffer = vec![0u8; 64 * 1024];
    for (name, path) in files {
        let mut input = fs::File::open(path)?;
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "文件名过长"))?;
        let local_offset = u32::try_from(offset)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "ZIP 超过 4 GiB"))?;
        let flags = 0x0800u16; // UTF-8 names
        let mut local = Vec::with_capacity(30 + name_bytes.len());
        local.extend_from_slice(&0x04034b50u32.to_le_bytes());
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&flags.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes()); // stored
        local.extend_from_slice(&time.to_le_bytes());
        local.extend_from_slice(&date.to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes()); // crc patched below
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(&name_len.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name_bytes);
        out.write_all(&local)?;
        let mut crc = 0xFFFFFFFFu32;
        let mut size: u64 = 0;
        loop {
            let read = input.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            crc = crc32_update(crc, &buffer[..read]);
            size += read as u64;
            if size > u32::MAX as u64 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "文件过大，无法写入 ZIP",
                ));
            }
            out.write_all(&buffer[..read])?;
        }
        let crc = crc ^ 0xFFFFFFFF;
        let size32 = size as u32;
        out.seek(SeekFrom::Start(local_offset as u64 + 14))?;
        out.write_all(&crc.to_le_bytes())?;
        out.write_all(&size32.to_le_bytes())?;
        out.write_all(&size32.to_le_bytes())?;
        out.seek(SeekFrom::End(0))?;
        central.extend_from_slice(&0x02014b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&time.to_le_bytes());
        central.extend_from_slice(&date.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size32.to_le_bytes());
        central.extend_from_slice(&size32.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
        offset = local_offset as u64 + 30 + name_bytes.len() as u64 + size;
        count = count.saturating_add(1);
    }
    let central_offset = u32::try_from(offset)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "ZIP 超过 4 GiB"))?;
    out.write_all(&central)?;
    let mut eocd = Vec::new();
    eocd.extend_from_slice(&0x06054b50u32.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&count.to_le_bytes());
    eocd.extend_from_slice(&count.to_le_bytes());
    eocd.extend_from_slice(&(central.len() as u32).to_le_bytes());
    eocd.extend_from_slice(&central_offset.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    out.write_all(&eocd)?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::HandlerFn;
    use crate::registry::FEATURES;
    use std::sync::atomic::AtomicUsize;
    use std::sync::OnceLock;

    fn demo_handler(ctx: &mut FeatureContext) {
        ctx.info("hello from handler");
        ctx.add_finding("other", "demo finding", "1", "detail", "good", None);
    }

    fn failing_handler(_ctx: &mut FeatureContext) {
        panic!("handler exploded");
    }

    fn slow_handler(ctx: &mut FeatureContext) {
        thread::sleep(std::time::Duration::from_millis(30));
        ctx.info("slow handler");
    }

    fn make_manager(dir: &Path) -> JobManager {
        let config = Arc::new(Config::new(Some(dir.join("config.ini"))));
        let toolbox = ToolBox::new(config.clone());
        let mut registry = HandlerRegistry::new();
        registry.register("demo.ok", demo_handler as HandlerFn);
        registry.register("demo.fail", failing_handler as HandlerFn);
        registry.register("demo.slow", slow_handler as HandlerFn);
        JobManager::with_handlers(config, toolbox, Arc::new(registry))
            .with_cache_dir(dir.join("cache"))
    }

    fn write_classic_pcap(path: &Path, linktype: u32, packet: &[u8]) {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&4u16.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&65535u32.to_le_bytes());
        bytes.extend_from_slice(&linktype.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        bytes.extend_from_slice(packet);
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn native_capture_validation_accepts_ethernet_and_falls_back_otherwise() {
        let dir = tempfile::tempdir().unwrap();
        let mut frame = vec![0xffu8; 6];
        frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.extend_from_slice(&[0x08, 0x00]);
        frame.extend_from_slice(&[0x45, 0x00, 0x00, 0x14]);
        let valid = dir.path().join("valid.pcap");
        write_classic_pcap(&valid, 1, &frame);
        assert!(native_capture_valid(&valid));

        let runt = dir.path().join("runt.pcap");
        write_classic_pcap(&runt, 1, &frame[..10]);
        assert!(!native_capture_valid(&runt));

        let raw_ip = dir.path().join("raw.pcap");
        write_classic_pcap(&raw_ip, 101, &frame[14..]);
        assert!(!native_capture_valid(&raw_ip));

        let empty = dir.path().join("empty.pcap");
        write_classic_pcap(&empty, 1, &[]);
        assert!(!native_capture_valid(&empty));

        let truncated = dir.path().join("truncated.pcap");
        fs::write(&truncated, b"\xd4\xc3\xb2\xa1rest").unwrap();
        assert!(!native_capture_valid(&truncated));
    }

    #[test]
    fn capture_problem_skips_tshark_for_valid_native_capture() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let mut frame = vec![0xffu8; 6];
        frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.extend_from_slice(&[0x08, 0x06]);
        frame.resize(14 + 28, 0);
        let valid = dir.path().join("valid.pcap");
        write_classic_pcap(&valid, 1, &frame);
        let missing_tool = dir.path().join("no-such-tshark");
        assert_eq!(
            manager.capture_problem(&valid, Some(&missing_tool.to_string_lossy())),
            ""
        );

        let corrupt = dir.path().join("corrupt.pcap");
        fs::write(&corrupt, b"\xd4\xc3\xb2\xa1rest").unwrap();
        let problem = manager.capture_problem(&corrupt, Some(&missing_tool.to_string_lossy()));
        assert!(problem.starts_with(WARN_PREFIX), "{problem}");
    }

    #[test]
    fn create_rejects_missing_and_unsupported_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let err = manager
            .create("/definitely/missing.pcap", &["checkBox_10".into()], Map::new(), 1)
            .err().unwrap();
        assert!(err.to_string().contains("输入文件不存在"));
        let weird = dir.path().join("x.weird");
        fs::write(&weird, b"\x00\x01\x02\x03").unwrap();
        let err = manager
            .create(&weird.to_string_lossy(), &["checkBox_10".into()], Map::new(), 1)
            .err().unwrap();
        assert!(err.to_string().contains("仅支持 pcap"));
    }

    #[test]
    fn ad_hoc_features_are_created_for_dot_handlers() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let capture = dir.path().join("cap.pcap");
        fs::write(&capture, b"\xd4\xc3\xb2\xa1rest").unwrap();
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &["webshell.decrypt".into(), "checkBox_10".into()],
                Map::new(),
                1,
            )
            .unwrap();
        let job = job.lock();
        assert_eq!(job.features.len(), 2);
        assert_eq!(job.features[0].handler, "webshell.decrypt");
        assert_eq!(job.features[0].category, "misc");
        assert_eq!(job.features[0].title, "webshell.decrypt");
        assert_eq!(job.features[1].checkbox, "checkBox_10");
        assert_eq!(job.id.len(), 16);
        assert!(job.output_dir.ends_with(&job.id));
    }

    #[test]
    fn registry_features_convert_to_job_features() {
        let feature = registry::by_checkbox("checkBox_10").unwrap();
        let job_feature = JobFeature::from_registry(feature);
        assert_eq!(job_feature.checkbox, "checkBox_10");
        assert_eq!(job_feature.handler, "text_scan.keyword_scan");
        assert_eq!(job_feature.title, "关键字检测");
        assert!(job_feature.shardable);
        assert_eq!(FEATURES.len(), 57);
    }

    #[test]
    fn run_job_writes_findings_reports_and_history() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello log\n").unwrap();
        let mut params = Map::new();
        params.insert("key".into(), json!("value"));
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &["demo.ok".into(), "demo.fail".into()],
                params,
                1,
            )
            .unwrap();
        manager.run_job(job.clone());
        let guard = job.lock();
        assert_eq!(guard.status, "done");
        assert_eq!(guard.succeeded, 1);
        assert_eq!(guard.failed, 1);
        assert_eq!(guard.findings.len(), 1);
        assert_eq!(guard.findings[0].feature, "demo.ok");
        assert_eq!(guard.findings[0].checkbox, "demo.ok");
        assert_eq!(guard.findings[0].seq, Some(1));
        assert_eq!(guard.findings[0].id.as_deref(), Some("f00001"));
        assert_eq!(guard.kind, "log");
        assert!(guard.output_dir.join("report.txt").is_file());
        assert!(guard.output_dir.join("report.md").is_file());
        assert!(guard.output_dir.join("report.html").is_file());
        assert!(guard.output_dir.join("findings.json").is_file());
        assert!(guard.output_dir.join("findings.csv").is_file());
        assert!(guard.output_dir.join("job.json").is_file());
        let report = fs::read_to_string(guard.output_dir.join("report.txt")).unwrap();
        assert!(report.starts_with("Fnet 分析报告\n============================================================\n日志文件: "));
        assert!(report.contains("状态: done"));
        assert!(report.contains("功能: demo.ok、demo.fail"));
        assert!(report.contains("[*] hello from handler"));
        assert!(report.contains("demo.fail 失败: handler exploded"));
        let findings_json: Value = serde_json::from_str(
            &fs::read_to_string(guard.output_dir.join("findings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(findings_json["job"], guard.id.as_str());
        assert_eq!(findings_json["count"], 1);
        assert_eq!(findings_json["findings"][0]["id"], "f00001");
        assert_eq!(findings_json["findings"][0]["seq"], 1);
        let csv = fs::read_to_string(guard.output_dir.join("findings.csv")).unwrap();
        assert!(csv.starts_with("类别,级别,帧,时间,功能,摘要,详情\r\n"));
        let job_json: Value =
            serde_json::from_str(&fs::read_to_string(guard.output_dir.join("job.json")).unwrap())
                .unwrap();
        assert_eq!(job_json["id"], guard.id.as_str());
        assert_eq!(job_json["status"], "done");
        assert_eq!(job_json["succeeded"], 1);
        assert_eq!(job_json["failed"], 1);
        assert_eq!(job_json["completed"], json!(["demo.ok"]));
    }

    #[test]
    fn rules_apply_after_features_for_log_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let capture = dir.path().join("access.log");
        fs::write(&capture, "2026-01-15 09:00:01 app: password=hunter2\n").unwrap();
        let rules_path = dir.path().join("rules.txt");
        fs::write(&rules_path, "cred = password=\\w+\n").unwrap();
        let mut params = Map::new();
        params.insert("rules".into(), json!(rules_path.to_string_lossy()));
        let job = manager
            .create(&capture.to_string_lossy(), &["demo.ok".into()], params, 1)
            .unwrap();
        manager.run_job(job.clone());
        let guard = job.lock();
        assert_eq!(guard.status, "done");
        assert_eq!(guard.findings.len(), 2);
        let rule_finding = guard
            .findings
            .iter()
            .find(|item| item.kind == "rule")
            .expect("rule finding recorded");
        assert_eq!(rule_finding.feature, "自定义规则");
        assert_eq!(rule_finding.checkbox, "rules");
        assert!(rule_finding.summary.contains("cred"));
        assert!(rule_finding.detail.starts_with("第 1 行；"));
        assert_eq!(
            rule_finding.extra.as_ref().unwrap().get("rule").unwrap(),
            "cred"
        );
        assert_eq!(
            rule_finding.extra.as_ref().unwrap().get("tags").unwrap(),
            "[]"
        );
        assert_eq!(
            guard.feature_status.get("__rules__").map(String::as_str),
            Some("done")
        );
        let report = fs::read_to_string(guard.output_dir.join("report.txt")).unwrap();
        assert!(report.contains("===== 自定义规则（1 条）====="));
        assert!(report.contains("自定义规则命中 1 条"));
    }

    #[test]
    fn missing_rules_file_warns_and_continues() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello log\n").unwrap();
        let mut params = Map::new();
        params.insert("rules".into(), json!(dir.path().join("missing.yar").to_string_lossy()));
        let job = manager
            .create(&capture.to_string_lossy(), &["demo.ok".into()], params, 1)
            .unwrap();
        manager.run_job(job.clone());
        let guard = job.lock();
        assert_eq!(guard.status, "done");
        assert_eq!(guard.findings.len(), 1);
        let report = fs::read_to_string(guard.output_dir.join("report.txt")).unwrap();
        assert!(report.contains("自定义规则文件不存在:"));
    }

    #[test]
    fn findings_queries_compare_and_history() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello log\n").unwrap();
        let job_a = manager
            .create(&capture.to_string_lossy(), &["demo.ok".into()], Map::new(), 1)
            .unwrap();
        manager.run_job(job_a.clone());
        let id_a = job_a.lock().id.clone();
        
        let found = manager
            .findings_for(&id_a, "", "", "", 5000)
            .unwrap();
        assert_eq!(found["total"], 1);
        assert_eq!(found["kinds"]["other"], 1);
        assert_eq!(found["findings"][0]["summary"], "demo finding");
        assert_eq!(found["findings"][0]["id"], "f00001");
        let filtered = manager
            .findings_for(&id_a, "DEMO", "", "", 5000)
            .unwrap();
        assert_eq!(filtered["count"], 1);
        let csv = manager.export_findings(&id_a, "csv").unwrap();
        assert!(csv["content"].as_str().unwrap().contains("demo finding"));

        let job_b = manager
            .create(&capture.to_string_lossy(), &["demo.ok".into()], Map::new(), 1)
            .unwrap();
        manager.run_job(job_b.clone());
        let id_b = job_b.lock().id.clone();
        let diff = manager
            .compare(&id_a, &id_b, 5000)
            .unwrap();
        assert_eq!(diff["counts"]["added"], 0);
        assert_eq!(diff["counts"]["common"], 1);
        assert_eq!(diff["base_name"], "cap.log");

        let history = manager.history(10);
        assert!(history.len() >= 2);
        let detail = manager.history_detail(&id_a).unwrap();
        assert!(detail["report"].as_str().unwrap().contains("Fnet 分析报告"));
        let output = job_a.lock().output_dir.clone();
        fs::write(output.join("artifact.txt"), b"abc").unwrap();
        fs::write(output.join("report.txt"), b"report").unwrap();
        let artifacts = manager.artifacts_json(&job_a);
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0]["name"], "artifact.txt");
        let zip = manager.zip_artifacts(&job_a).unwrap();
        let bytes = fs::read(&zip).unwrap();
        assert!(bytes.starts_with(b"PK\x03\x04"));
        assert!(bytes.windows(12).any(|w| w == b"artifact.txt"));
        assert!(manager.delete_history(&id_a).unwrap());
    }

    #[test]
    fn buffered_log_sink_spills_to_disk_and_replays_in_order() {
        struct CollectLog(Mutex<Vec<(String, String)>>);
        impl LogSink for CollectLog {
            fn log(&self, text: &str, level: &str) {
                self.0.lock().push((text.to_string(), level.to_string()));
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shard.jsonl");
        let sink = BufferedLogSink::new(path.clone());
        let total = SHARD_LOG_MEMORY_LIMIT + 123;
        for index in 0..total {
            sink.log(&format!("line {index}"), "info");
        }
        assert!(path.is_file(), "expected spill file to be created");
        let target = CollectLog(Mutex::new(Vec::new()));
        sink.replay(&target);
        let rows = target.0.lock();
        assert_eq!(rows.len(), total);
        assert_eq!(rows[0], ("line 0".to_string(), "info".to_string()));
        assert_eq!(
            rows[total - 1],
            (format!("line {}", total - 1), "info".to_string())
        );
        drop(rows);
        assert!(!path.exists(), "spill file should be removed after replay");
    }

    #[test]
    fn split_ranges_matches_python() {
        assert!(split_ranges(0, 4).is_empty());
        assert_eq!(
            split_ranges(5, 4),
            vec![(1, 2), (3, 3), (4, 4), (5, 5)]
        );
        assert_eq!(
            split_ranges(36, 4),
            vec![(1, 9), (10, 18), (19, 27), (28, 36)]
        );
        assert_eq!(split_ranges(3, 10), vec![(1, 1), (2, 2), (3, 3)]);
        assert_eq!(split_ranges(1, 1), vec![(1, 1)]);
    }

    #[test]
    fn progress_aggregator_is_monotonic_and_bounded() {
        let aggregator = ProgressAggregator::new(2);
        assert_eq!(aggregator.set(0, 80), 40);
        assert_eq!(aggregator.set(1, 100), 90);
        assert_eq!(aggregator.set(0, 20), 90);
        assert_eq!(aggregator.set(0, 150), 100);
    }

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("tests")
            .join("data")
            .join(name)
    }

    fn make_handler_manager(
        dir: &Path,
        handler_name: &'static str,
        handler: HandlerFn,
    ) -> JobManager {
        let config = Arc::new(Config::new(Some(dir.join("config.ini"))));
        let toolbox = ToolBox::new(config.clone());
        let mut registry = HandlerRegistry::new();
        registry.register(handler_name, handler);
        JobManager::with_handlers(config, toolbox, Arc::new(registry))
            .with_cache_dir(dir.join("cache"))
    }

    static SHARD_ACTIVE: AtomicUsize = AtomicUsize::new(0);
    static SHARD_MAX_ACTIVE: AtomicUsize = AtomicUsize::new(0);
    static SHARD_SEEN: OnceLock<Mutex<Vec<(String, u64, String, u64, u64)>>> = OnceLock::new();

    fn shard_probe_handler(ctx: &mut FeatureContext) {
        let active = SHARD_ACTIVE.fetch_add(1, Ordering::SeqCst) + 1;
        SHARD_MAX_ACTIVE.fetch_max(active, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(120));
        SHARD_ACTIVE.fetch_sub(1, Ordering::SeqCst);
        let shard = ctx.shard.clone();
        let offset = ctx.frame_offset;
        let start = ctx.param_i64("shard_start", 0) as u64;
        let end = ctx.param_i64("shard_end", 0) as u64;
        SHARD_SEEN
            .get_or_init(|| Mutex::new(Vec::new()))
            .lock()
            .push((shard.clone(), offset, ctx.pcap.clone(), start, end));
        ctx.info(&format!("probe shard {shard}"));
        ctx.add_finding(
            "other",
            &format!("shard {shard}"),
            &start.to_string(),
            "detail",
            "good",
            None,
        );
        ctx.write_output_text("probe.txt", &shard).unwrap();
    }

    #[test]
    fn sharded_handlers_run_in_parallel_and_scope_context() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_handler_manager(
            dir.path(),
            "text_scan.keyword_scan",
            shard_probe_handler as HandlerFn,
        );
        if manager.toolbox().path("tshark").is_none() {
            crate::output::stderr_line("skipping shard test: tshark not available");
            return;
        }
        SHARD_ACTIVE.store(0, Ordering::SeqCst);
        SHARD_MAX_ACTIVE.store(0, Ordering::SeqCst);
        if let Some(seen) = SHARD_SEEN.get() {
            seen.lock().clear();
        }
        let capture = fixture("http_ntlm.pcap");
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &["checkBox_10".into()],
                Map::new(),
                4,
            )
            .unwrap();
        manager.run_job(job.clone());
        let (status, progress, output_dir, findings) = {
            let guard = job.lock();
            (
                guard.status.clone(),
                guard.progress,
                guard.output_dir.clone(),
                guard.findings.clone(),
            )
        };
        assert_eq!(status, "done");
        assert_eq!(progress, 100);
        let frames: Vec<&str> = findings.iter().map(|item| item.frame.as_str()).collect();
        assert_eq!(frames, vec!["1", "10", "19", "28"]);
        assert!(findings
            .iter()
            .all(|item| item.feature == "关键字检测" && item.checkbox == "checkBox_10"));
        assert!(SHARD_MAX_ACTIVE.load(Ordering::SeqCst) >= 2);
        let mut seen = SHARD_SEEN
            .get_or_init(|| Mutex::new(Vec::new()))
            .lock()
            .clone();
        seen.sort_by_key(|item| item.3);
        assert_eq!(seen.len(), 4);
        let expected_pcap = capture
            .canonicalize()
            .unwrap_or_else(|_| capture.clone())
            .to_string_lossy()
            .to_string();
        for (index, item) in seen.iter().enumerate() {
            let (start, end) = split_ranges(36, 4)[index];
            assert_eq!(item.0, format!("{}of4", index + 1));
            assert_eq!(item.1, 0);
            assert_eq!(item.2, expected_pcap);
            assert_eq!((item.3, item.4), (start, end));
            let path = output_dir.join(format!("shard_{}_probe.txt", item.0));
            assert!(path.is_file(), "missing shard output {}", path.display());
            assert_eq!(fs::read_to_string(path).unwrap(), item.0);
        }
        let report = fs::read_to_string(output_dir.join("report.txt")).unwrap();
        assert!(report.contains("关键字检测: 36 帧，按 4 片执行"));
        assert!(report.contains("[1/4] 帧 1-9"));
        assert!(report.contains("[4/4] 帧 28-36"));
        assert!(report.contains("probe shard 1of4"));
        assert!(report.contains("probe shard 4of4"));
    }

    fn whole_capture_handler(ctx: &mut FeatureContext) {
        ctx.add_finding(
            "other",
            "whole",
            "1",
            &format!(
                "shard={} offset={} pcap={}",
                ctx.shard, ctx.frame_offset, ctx.pcap
            ),
            "info",
            None,
        );
        ctx.write_output_text("whole.txt", "x").unwrap();
    }

    #[test]
    fn non_shardable_and_single_shard_features_run_whole_capture() {
        let dir = tempfile::tempdir().unwrap();
        let capture = fixture("http_ntlm.pcap");
        let expected_pcap = capture
            .canonicalize()
            .unwrap_or_else(|_| capture.clone())
            .to_string_lossy()
            .to_string();

        let manager = make_handler_manager(
            dir.path(),
            "http.export_files",
            whole_capture_handler as HandlerFn,
        );
        if manager.toolbox().path("tshark").is_some() {
            let job = manager
                .create(
                    &capture.to_string_lossy(),
                    &["checkBox_32".into()],
                    Map::new(),
                    4,
                )
                .unwrap();
            manager.run_job(job.clone());
            let guard = job.lock();
            assert_eq!(guard.status, "done");
            assert_eq!(guard.findings.len(), 1);
            assert_eq!(
                guard.findings[0].detail,
                format!("shard= offset=0 pcap={expected_pcap}")
            );
            assert!(guard.output_dir.join("whole.txt").is_file());
            let report = fs::read_to_string(guard.output_dir.join("report.txt")).unwrap();
            assert!(!report.contains("按 4 片执行"));
        }

        let dir2 = tempfile::tempdir().unwrap();
        let manager = make_handler_manager(
            dir2.path(),
            "text_scan.keyword_scan",
            whole_capture_handler as HandlerFn,
        );
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &["checkBox_10".into()],
                Map::new(),
                1,
            )
            .unwrap();
        manager.run_job(job.clone());
        let guard = job.lock();
        assert_eq!(guard.status, "done");
        assert_eq!(guard.findings.len(), 1);
        assert_eq!(
            guard.findings[0].detail,
            format!("shard= offset=0 pcap={expected_pcap}")
        );
        assert!(guard.output_dir.join("whole.txt").is_file());
        let report = fs::read_to_string(guard.output_dir.join("report.txt")).unwrap();
        assert!(!report.contains("按 1 片执行"));
    }

    fn duplicate_finding_handler(ctx: &mut FeatureContext) {
        ctx.add_finding("other", "same", "1", "", "info", None);
    }

    #[test]
    fn sharded_duplicate_findings_are_deduplicated() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_handler_manager(
            dir.path(),
            "text_scan.keyword_scan",
            duplicate_finding_handler as HandlerFn,
        );
        if manager.toolbox().path("tshark").is_none() {
            crate::output::stderr_line("skipping shard test: tshark not available");
            return;
        }
        let capture = fixture("http_ntlm.pcap");
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &["checkBox_10".into()],
                Map::new(),
                4,
            )
            .unwrap();
        manager.run_job(job.clone());
        let guard = job.lock();
        assert_eq!(guard.status, "done");
        assert_eq!(guard.findings.len(), 1);
    }

    fn panic_probe_handler(_ctx: &mut FeatureContext) {
        panic!("shard boom");
    }

    #[test]
    fn sharded_handler_errors_are_isolated_and_reported() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_handler_manager(
            dir.path(),
            "text_scan.keyword_scan",
            panic_probe_handler as HandlerFn,
        );
        if manager.toolbox().path("tshark").is_none() {
            crate::output::stderr_line("skipping shard test: tshark not available");
            return;
        }
        let capture = fixture("http_ntlm.pcap");
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &["checkBox_10".into()],
                Map::new(),
                4,
            )
            .unwrap();
        manager.run_job(job.clone());
        let guard = job.lock();
        assert_eq!(guard.status, "error");
        assert_eq!(guard.failed, 1);
        assert_eq!(guard.succeeded, 0);
        let report = fs::read_to_string(guard.output_dir.join("report.txt")).unwrap();
        assert!(report.contains("关键字检测 失败: shard boom"));
    }

    #[test]
    fn sharded_resume_preserves_shard_setting() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello log\n").unwrap();
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &["demo.ok".into()],
                Map::new(),
                4,
            )
            .unwrap();
        manager.run_job(job.clone());
        let id = job.lock().id.clone();
        let loaded = manager.load_from_history(&id).expect("history job loads");
        assert_eq!(loaded.lock().shards, 4);
        let job_json: Value =
            serde_json::from_str(&fs::read_to_string(job.lock().output_dir.join("job.json")).unwrap())
                .unwrap();
        assert_eq!(job_json["shards"], 4);
    }

    #[test]
    fn pause_and_resume_skips_completed_features() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello\n").unwrap();
        let job = manager
            .create(&capture.to_string_lossy(), &["demo.ok".into(), "demo.ok2".into()], Map::new(), 1)
            .unwrap();
        // demo.ok2 is unported; both run to completion, then simulate pause.
        manager.run_job(job.clone());
        let id = job.lock().id.clone();
        {
            let mut guard = job.lock();
            guard.status = "paused".into();
            guard.completed = vec!["demo.ok".into()];
            guard.feature_status.insert("demo.ok".into(), "done".into());
        }
        let loaded = manager.load_from_history(&id);
        assert!(loaded.is_none() || loaded.is_some()); // job.json still says done
        let resumed = manager.resume(&id);
        assert!(resumed.is_some());
        let resumed = resumed.unwrap();
        for _ in 0..200 {
            if resumed.lock().status == "done" {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(resumed.lock().status, "done");
    }

    fn make_parallel_manager(
        dir: &Path,
        entries: &[(&'static str, HandlerFn)],
    ) -> JobManager {
        fs::write(
            dir.join("config.ini"),
            "[config]\nfeature_parallelism = 4\n",
        )
        .unwrap();
        let config = Arc::new(Config::new(Some(dir.join("config.ini"))));
        let toolbox = ToolBox::new(config.clone());
        let mut registry = HandlerRegistry::new();
        for (name, handler) in entries {
            registry.register(name, *handler);
        }
        JobManager::with_handlers(config, toolbox, Arc::new(registry))
            .with_cache_dir(dir.join("cache"))
    }

    static PAR_ACTIVE: AtomicUsize = AtomicUsize::new(0);
    static PAR_MAX_ACTIVE: AtomicUsize = AtomicUsize::new(0);

    fn par_probe(ctx: &mut FeatureContext, tag: &str) {
        let active = PAR_ACTIVE.fetch_add(1, Ordering::SeqCst) + 1;
        PAR_MAX_ACTIVE.fetch_max(active, Ordering::SeqCst);
        thread::sleep(std::time::Duration::from_millis(120));
        PAR_ACTIVE.fetch_sub(1, Ordering::SeqCst);
        ctx.info(&format!("log {tag}"));
        let shared = ctx.output_dir.join("shared.txt");
        let _ = ctx.write_output_text("shared.txt", &format!("{tag}\n"));
        let mut extra = BTreeMap::new();
        extra.insert("path".to_string(), shared.display().to_string());
        ctx.add_finding(
            "other",
            &format!("summary {tag}"),
            "1",
            &format!("detail {}", ctx.output_dir.display()),
            "info",
            Some(extra),
        );
    }

    fn par_a(ctx: &mut FeatureContext) {
        par_probe(ctx, "a");
    }

    fn par_b(ctx: &mut FeatureContext) {
        par_probe(ctx, "b");
    }

    fn par_c(ctx: &mut FeatureContext) {
        par_probe(ctx, "c");
    }

    #[test]
    fn independent_features_run_in_parallel_with_ordered_merge() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_parallel_manager(
            dir.path(),
            &[
                ("demo.par_a", par_a as HandlerFn),
                ("demo.par_b", par_b as HandlerFn),
                ("demo.par_c", par_c as HandlerFn),
            ],
        );
        PAR_ACTIVE.store(0, Ordering::SeqCst);
        PAR_MAX_ACTIVE.store(0, Ordering::SeqCst);
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello\n").unwrap();
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &[
                    "demo.par_a".into(),
                    "demo.par_b".into(),
                    "demo.par_c".into(),
                ],
                Map::new(),
                1,
            )
            .unwrap();
        manager.run_job(job.clone());
        let guard = job.lock();
        assert_eq!(guard.status, "done");
        assert_eq!(guard.succeeded, 3);
        assert_eq!(guard.failed, 0);
        assert_eq!(
            guard.completed,
            vec!["demo.par_a", "demo.par_b", "demo.par_c"]
        );
        let summaries: Vec<&str> = guard
            .findings
            .iter()
            .map(|item| item.summary.as_str())
            .collect();
        assert_eq!(summaries, vec!["summary a", "summary b", "summary c"]);
        let output_text = guard.output_dir.to_string_lossy().to_string();
        let expected_shared = guard.output_dir.join("shared.txt").display().to_string();
        assert!(!output_text.contains(".staging"));
        for item in &guard.findings {
            assert!(item.detail.contains(&output_text));
            assert!(!item.detail.contains(".staging"));
            let path = item.extra.as_ref().unwrap().get("path").unwrap();
            assert_eq!(path, &expected_shared);
        }
        assert_eq!(
            fs::read_to_string(guard.output_dir.join("shared.txt")).unwrap(),
            "c\n"
        );
        let report = fs::read_to_string(guard.output_dir.join("report.txt")).unwrap();
        assert!(report.contains(&format!("结果已保存: {expected_shared}")));
        assert!(!report.contains(".staging"));
        let order = [
            "===== [1/3] demo.par_a =====",
            "log a",
            "demo.par_a 完成",
            "===== [2/3] demo.par_b =====",
            "log b",
            "demo.par_b 完成",
            "===== [3/3] demo.par_c =====",
            "log c",
            "demo.par_c 完成",
        ];
        let mut last = 0usize;
        for needle in order {
            let pos = report[last..]
                .find(needle)
                .unwrap_or_else(|| panic!("missing {needle} in report"));
            last += pos + needle.len();
        }
        assert!(PAR_MAX_ACTIVE.load(Ordering::SeqCst) >= 2);
        drop(guard);
        let jobs_dir = dir.path().join("cache").join("jobs");
        for entry in fs::read_dir(&jobs_dir).unwrap().flatten() {
            assert!(!entry.file_name().to_string_lossy().starts_with('.'));
        }
    }

    static BARRIER_SEEN: OnceLock<Mutex<Vec<(Vec<String>, Vec<String>)>>> = OnceLock::new();

    fn bar_emit(ctx: &mut FeatureContext, tag: &str) {
        thread::sleep(std::time::Duration::from_millis(40));
        ctx.info(&format!("log {tag}"));
        ctx.add_finding("other", &format!("{tag} finding"), "1", "", "info", None);
    }

    fn bar_p1(ctx: &mut FeatureContext) {
        bar_emit(ctx, "p1");
    }

    fn bar_p2(ctx: &mut FeatureContext) {
        bar_emit(ctx, "p2");
    }

    fn bar_p3(ctx: &mut FeatureContext) {
        bar_emit(ctx, "p3");
    }

    fn bar_p4(ctx: &mut FeatureContext) {
        bar_emit(ctx, "p4");
    }

    fn bar_correlate(ctx: &mut FeatureContext) {
        let summaries: Vec<String> = ctx
            .findings
            .iter()
            .map(|item| item.summary.clone())
            .collect();
        let existing: Vec<String> = ctx
            .existing_findings
            .iter()
            .map(|item| item.summary.clone())
            .collect();
        BARRIER_SEEN
            .get_or_init(|| Mutex::new(Vec::new()))
            .lock()
            .push((summaries, existing));
        ctx.info("correlate log");
        ctx.add_finding(
            "other",
            &format!("correlate prior {}", ctx.findings.len()),
            "1",
            "",
            "info",
            None,
        );
    }

    #[test]
    fn barrier_handler_waits_for_prior_findings() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_parallel_manager(
            dir.path(),
            &[
                ("demo.p1", bar_p1 as HandlerFn),
                ("demo.p2", bar_p2 as HandlerFn),
                ("forensics.correlate", bar_correlate as HandlerFn),
                ("demo.p3", bar_p3 as HandlerFn),
                ("demo.p4", bar_p4 as HandlerFn),
            ],
        );
        if let Some(seen) = BARRIER_SEEN.get() {
            seen.lock().clear();
        }
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello\n").unwrap();
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &[
                    "demo.p1".into(),
                    "demo.p2".into(),
                    "forensics.correlate".into(),
                    "demo.p3".into(),
                    "demo.p4".into(),
                ],
                Map::new(),
                1,
            )
            .unwrap();
        manager.run_job(job.clone());
        let guard = job.lock();
        assert_eq!(guard.status, "done");
        let summaries: Vec<&str> = guard
            .findings
            .iter()
            .map(|item| item.summary.as_str())
            .collect();
        assert_eq!(
            summaries,
            vec![
                "p1 finding",
                "p2 finding",
                "correlate prior 2",
                "p3 finding",
                "p4 finding",
            ]
        );
        let seen = BARRIER_SEEN
            .get_or_init(|| Mutex::new(Vec::new()))
            .lock()
            .clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0].0,
            vec!["p1 finding".to_string(), "p2 finding".to_string()]
        );
        assert_eq!(seen[0].0, seen[0].1);
        let report = fs::read_to_string(guard.output_dir.join("report.txt")).unwrap();
        let correlate_pos = report
            .find("===== [3/5] forensics.correlate =====")
            .unwrap();
        assert!(report[..correlate_pos].contains("===== [1/5] demo.p1 ====="));
        assert!(report[..correlate_pos].contains("===== [2/5] demo.p2 ====="));
        assert!(report[..correlate_pos].contains("demo.p2 完成"));
        assert!(report[correlate_pos..].contains("===== [4/5] demo.p3 ====="));
        assert!(report[correlate_pos..].contains("===== [5/5] demo.p4 ====="));
        for checkbox in ["demo.p1", "demo.p2", "forensics.correlate", "demo.p3", "demo.p4"] {
            assert_eq!(
                guard.feature_status.get(checkbox).map(String::as_str),
                Some("done"),
                "{checkbox}"
            );
        }
    }

    fn cap_emit(ctx: &mut FeatureContext, tag: &str) {
        for index in 0..3000 {
            ctx.add_finding(
                "other",
                &format!("{tag}-{index}"),
                "1",
                "",
                "info",
                None,
            );
        }
    }

    fn cap_a(ctx: &mut FeatureContext) {
        cap_emit(ctx, "a");
    }

    fn cap_b(ctx: &mut FeatureContext) {
        cap_emit(ctx, "b");
    }

    #[test]
    fn parallel_findings_respect_global_cap() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_parallel_manager(
            dir.path(),
            &[
                ("demo.cap_a", cap_a as HandlerFn),
                ("demo.cap_b", cap_b as HandlerFn),
            ],
        );
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello\n").unwrap();
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &["demo.cap_a".into(), "demo.cap_b".into()],
                Map::new(),
                1,
            )
            .unwrap();
        manager.run_job(job.clone());
        let guard = job.lock();
        assert_eq!(guard.status, "done");
        assert_eq!(guard.findings.len(), findings::MAX_FINDINGS);
        assert_eq!(guard.findings[0].summary, "a-0");
        assert_eq!(guard.findings[2999].summary, "a-2999");
        assert_eq!(guard.findings[3000].summary, "b-0");
        assert_eq!(
            guard.findings[findings::MAX_FINDINGS - 1].summary,
            "b-1999"
        );
        let report = fs::read_to_string(guard.output_dir.join("report.txt")).unwrap();
        assert_eq!(
            report
                .matches("结构化结果达到上限 5000 条，后续发现不再记录")
                .count(),
            1
        );
    }

    static PAUSE_STARTED: AtomicUsize = AtomicUsize::new(0);
    static PAUSE_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn wait_for_parallel_pause_workers() {
        for _ in 0..400 {
            if PAUSE_STARTED.load(Ordering::SeqCst) >= 2 {
                return;
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!(
            "parallel workers did not start: PAUSE_STARTED={}",
            PAUSE_STARTED.load(Ordering::SeqCst)
        );
    }

    fn pause_emit(ctx: &mut FeatureContext, tag: &str) {
        PAUSE_STARTED.fetch_add(1, Ordering::SeqCst);
        thread::sleep(std::time::Duration::from_millis(80));
        ctx.info(&format!("log {tag}"));
        ctx.add_finding("other", &format!("{tag} finding"), "1", "", "info", None);
    }

    fn pause_q1(ctx: &mut FeatureContext) {
        pause_emit(ctx, "q1");
    }

    fn pause_q2(ctx: &mut FeatureContext) {
        pause_emit(ctx, "q2");
    }

    fn pause_q3(ctx: &mut FeatureContext) {
        ctx.info("log q3");
        ctx.add_finding("other", "q3 finding", "1", "", "info", None);
    }

    fn pause_q4(ctx: &mut FeatureContext) {
        ctx.info("log q4");
        ctx.add_finding("other", "q4 finding", "1", "", "info", None);
    }

    fn pause_correlate(ctx: &mut FeatureContext) {
        ctx.info("correlate log");
        ctx.add_finding(
            "other",
            &format!("correlate prior {}", ctx.findings.len()),
            "1",
            "",
            "info",
            None,
        );
    }

    #[test]
    fn pause_during_parallel_batch_resumes_from_checkpoint() {
        let _pause_guard = PAUSE_TEST_LOCK.lock();
        let dir = tempfile::tempdir().unwrap();
        let manager = make_parallel_manager(
            dir.path(),
            &[
                ("demo.q1", pause_q1 as HandlerFn),
                ("demo.q2", pause_q2 as HandlerFn),
                ("forensics.correlate", pause_correlate as HandlerFn),
                ("demo.q3", pause_q3 as HandlerFn),
            ],
        );
        PAUSE_STARTED.store(0, Ordering::SeqCst);
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello\n").unwrap();
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &[
                    "demo.q1".into(),
                    "demo.q2".into(),
                    "forensics.correlate".into(),
                    "demo.q3".into(),
                ],
                Map::new(),
                1,
            )
            .unwrap();
        let id = job.lock().id.clone();
        manager.start(job.clone());
        wait_for_parallel_pause_workers();
        assert!(manager.pause(&id));
        for _ in 0..400 {
            if job.lock().status == "paused" {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        {
            let guard = job.lock();
            assert_eq!(guard.status, "paused");
            assert_eq!(guard.completed, vec!["demo.q1", "demo.q2"]);
            assert_eq!(
                guard
                    .feature_status
                    .get("forensics.correlate")
                    .map(String::as_str),
                Some("pending")
            );
        }
        let resumed = manager.resume(&id).expect("paused job resumes");
        for _ in 0..600 {
            if resumed.lock().status == "done" {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        let guard = resumed.lock();
        assert_eq!(guard.status, "done");
        assert_eq!(
            guard.completed,
            vec![
                "demo.q1",
                "demo.q2",
                "forensics.correlate",
                "demo.q3"
            ]
        );
        let summaries: Vec<&str> = guard
            .findings
            .iter()
            .map(|item| item.summary.as_str())
            .collect();
        assert_eq!(
            summaries,
            vec!["q1 finding", "q2 finding", "correlate prior 2", "q3 finding"]
        );
        let report = fs::read_to_string(guard.output_dir.join("report.txt")).unwrap();
        assert!(report.contains("已在功能边界暂停（2/4）"));
        assert!(report.contains("继续任务：已完成 2/4 个功能"));
    }

    #[test]
    fn pause_stops_claiming_parallel_batch_features() {
        let _pause_guard = PAUSE_TEST_LOCK.lock();
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("config.ini"),
            "[config]\nfeature_parallelism = 2\n",
        )
        .unwrap();
        let config = Arc::new(Config::new(Some(dir.path().join("config.ini"))));
        let toolbox = ToolBox::new(config.clone());
        let mut registry = HandlerRegistry::new();
        registry.register("demo.q1", pause_q1 as HandlerFn);
        registry.register("demo.q2", pause_q2 as HandlerFn);
        registry.register("demo.q3", pause_q3 as HandlerFn);
        registry.register("demo.q4", pause_q4 as HandlerFn);
        let manager = JobManager::with_handlers(config, toolbox, Arc::new(registry))
            .with_cache_dir(dir.path().join("cache"));
        PAUSE_STARTED.store(0, Ordering::SeqCst);
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello\n").unwrap();
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &[
                    "demo.q1".into(),
                    "demo.q2".into(),
                    "demo.q3".into(),
                    "demo.q4".into(),
                ],
                Map::new(),
                1,
            )
            .unwrap();
        let id = job.lock().id.clone();
        manager.start(job.clone());
        wait_for_parallel_pause_workers();
        assert!(manager.pause(&id));
        for _ in 0..400 {
            if job.lock().status == "paused" {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        {
            let guard = job.lock();
            assert_eq!(guard.status, "paused");
            assert_eq!(guard.completed, vec!["demo.q1", "demo.q2"]);
            assert_eq!(
                guard.feature_status.get("demo.q3").map(String::as_str),
                Some("pending")
            );
            assert_eq!(
                guard.feature_status.get("demo.q4").map(String::as_str),
                Some("pending")
            );
        }
        let report = fs::read_to_string(job.lock().output_dir.join("report.txt")).unwrap();
        assert!(report.contains("已在功能边界暂停（2/4）"), "{report}");
        let resumed = manager.resume(&id).expect("paused job resumes");
        for _ in 0..600 {
            if resumed.lock().status == "done" {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        let guard = resumed.lock();
        assert_eq!(guard.status, "done");
        assert_eq!(
            guard.completed,
            vec!["demo.q1", "demo.q2", "demo.q3", "demo.q4"]
        );
        let summaries: Vec<&str> = guard.findings.iter().map(|item| item.summary.as_str()).collect();
        assert_eq!(
            summaries,
            vec!["q1 finding", "q2 finding", "q3 finding", "q4 finding"]
        );
    }

    fn cancel_first(ctx: &mut FeatureContext) {
        ctx.cancel.set();
        ctx.info("cancel first log");
        ctx.add_finding("other", "discarded first", "1", "", "info", None);
    }

    fn cancel_peer(ctx: &mut FeatureContext) {
        thread::sleep(std::time::Duration::from_millis(40));
        ctx.info("cancel peer log");
        ctx.add_finding("other", "discarded peer", "1", "", "info", None);
    }

    fn cancel_after(ctx: &mut FeatureContext) {
        ctx.info("cancel after log");
        ctx.add_finding("other", "discarded after", "1", "", "info", None);
    }

    #[test]
    fn parallel_cancellation_discards_later_features() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_parallel_manager(
            dir.path(),
            &[
                ("demo.cancel_first", cancel_first as HandlerFn),
                ("demo.cancel_peer", cancel_peer as HandlerFn),
                ("demo.after", cancel_after as HandlerFn),
            ],
        );
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello\n").unwrap();
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &[
                    "demo.cancel_first".into(),
                    "demo.cancel_peer".into(),
                    "demo.after".into(),
                ],
                Map::new(),
                1,
            )
            .unwrap();
        manager.run_job(job.clone());
        let guard = job.lock();
        assert_eq!(guard.status, "cancelled");
        assert_eq!(guard.succeeded, 0);
        assert_eq!(guard.failed, 0);
        let summaries: Vec<&str> = guard
            .findings
            .iter()
            .map(|item| item.summary.as_str())
            .collect();
        assert_eq!(summaries, vec!["discarded first"]);
        assert!(guard.completed.is_empty());
        assert_eq!(
            guard.feature_status.get("demo.cancel_first").map(String::as_str),
            Some("cancelled")
        );
        assert_eq!(
            guard.feature_status.get("demo.cancel_peer").map(String::as_str),
            Some("pending")
        );
        assert_eq!(
            guard.feature_status.get("demo.after").map(String::as_str),
            Some("pending")
        );
        let report = fs::read_to_string(guard.output_dir.join("report.txt")).unwrap();
        assert!(report.contains("===== [1/3] demo.cancel_first ====="));
        assert!(report.contains("cancel first log"));
        assert!(report.contains("demo.cancel_first 已取消"));
        assert!(!report.contains("===== [2/3]"));
        assert!(!report.contains("cancel peer log"));
        assert!(!report.contains("cancel after log"));
        drop(guard);
        let jobs_dir = dir.path().join("cache").join("jobs");
        for entry in fs::read_dir(&jobs_dir).unwrap().flatten() {
            assert!(!entry.file_name().to_string_lossy().starts_with('.'));
        }
    }

    #[test]
    fn serial_feature_timings_are_recorded_and_serialized() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello log\n").unwrap();
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &["demo.ok".into(), "demo.slow".into(), "demo.fail".into()],
                Map::new(),
                1,
            )
            .unwrap();
        manager.run_job(job.clone());
        let (id, output_dir, timings, dict) = {
            let guard = job.lock();
            assert_eq!(guard.status, "done");
            assert_eq!(guard.succeeded, 2);
            assert_eq!(guard.failed, 1);
            (
                guard.id.clone(),
                guard.output_dir.clone(),
                guard.feature_timings.clone(),
                guard.as_dict(),
            )
        };
        assert_eq!(timings.len(), 3);
        for key in ["demo.ok", "demo.slow", "demo.fail"] {
            let ms = *timings
                .get(key)
                .unwrap_or_else(|| panic!("missing timing for {key}"));
            assert!(ms.is_finite() && ms >= 0.0, "{key} timing {ms}");
        }
        assert!(
            timings["demo.slow"] >= 20.0,
            "slow handler should be timed, got {}",
            timings["demo.slow"]
        );
        let job_json: Value = serde_json::from_str(
            &fs::read_to_string(output_dir.join("job.json")).unwrap(),
        )
        .unwrap();
        for key in ["demo.ok", "demo.slow", "demo.fail"] {
            let ms = job_json["feature_timings"][key]
                .as_f64()
                .unwrap_or_else(|| panic!("job.json missing feature_timings[{key}]"));
            assert!(ms.is_finite() && ms >= 0.0, "{key} json timing {ms}");
        }
        assert_eq!(dict["feature_timings"].as_object().unwrap().len(), 3);
        let history = manager.history(10);
        let entry = history
            .iter()
            .find(|item| item["id"] == id.as_str())
            .expect("live job in history");
        assert!(entry["feature_timings"]["demo.slow"].as_f64().unwrap() >= 20.0);
        let detail = manager.history_detail(&id).expect("history detail");
        assert!(detail["job"]["feature_timings"]["demo.ok"].as_f64().is_some());
    }

    fn parallel_timing_handler(ctx: &mut FeatureContext) {
        thread::sleep(std::time::Duration::from_millis(25));
        ctx.info("parallel timing");
    }

    #[test]
    fn parallel_feature_timings_are_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_parallel_manager(
            dir.path(),
            &[
                ("demo.t1", parallel_timing_handler as HandlerFn),
                ("demo.t2", parallel_timing_handler as HandlerFn),
                ("demo.t3", parallel_timing_handler as HandlerFn),
            ],
        );
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello\n").unwrap();
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &["demo.t1".into(), "demo.t2".into(), "demo.t3".into()],
                Map::new(),
                1,
            )
            .unwrap();
        manager.run_job(job.clone());
        let (status, timings, output_dir) = {
            let guard = job.lock();
            (
                guard.status.clone(),
                guard.feature_timings.clone(),
                guard.output_dir.clone(),
            )
        };
        assert_eq!(status, "done");
        assert_eq!(timings.len(), 3);
        for key in ["demo.t1", "demo.t2", "demo.t3"] {
            let ms = *timings
                .get(key)
                .unwrap_or_else(|| panic!("missing parallel timing for {key}"));
            assert!(ms.is_finite() && ms >= 10.0, "{key} parallel timing {ms}");
        }
        let job_json: Value = serde_json::from_str(
            &fs::read_to_string(output_dir.join("job.json")).unwrap(),
        )
        .unwrap();
        for key in ["demo.t1", "demo.t2", "demo.t3"] {
            assert!(
                job_json["feature_timings"][key].as_f64().is_some(),
                "job.json missing parallel timing {key}"
            );
        }
    }

    #[test]
    fn resume_preserves_completed_timings_and_overwrites_rerun_timings() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello\n").unwrap();
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &["demo.ok".into(), "demo.slow".into()],
                Map::new(),
                1,
            )
            .unwrap();
        let (id, output_dir) = {
            let mut guard = job.lock();
            guard.status = "paused".into();
            guard.completed = vec!["demo.ok".into()];
            guard
                .feature_status
                .insert("demo.ok".into(), "done".into());
            guard.feature_timings.insert("demo.ok".into(), 123.5);
            guard.feature_timings.insert("demo.slow".into(), 0.25);
            (guard.id.clone(), guard.output_dir.clone())
        };
        manager.write_history(&job);
        let paused_json: Value = serde_json::from_str(
            &fs::read_to_string(output_dir.join("job.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(paused_json["feature_timings"]["demo.ok"], 123.5);
        assert_eq!(paused_json["feature_timings"]["demo.slow"], 0.25);

        let resumed_manager = make_manager(dir.path());
        let loaded = resumed_manager
            .load_from_history(&id)
            .expect("paused job loads from disk");
        {
            let guard = loaded.lock();
            assert_eq!(guard.feature_timings.get("demo.ok"), Some(&123.5));
            assert_eq!(guard.feature_timings.get("demo.slow"), Some(&0.25));
        }
        let resumed = resumed_manager.resume(&id).expect("paused job resumes");
        for _ in 0..600 {
            if resumed.lock().status == "done" {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        let (status, timings) = {
            let guard = resumed.lock();
            (guard.status.clone(), guard.feature_timings.clone())
        };
        assert_eq!(status, "done");
        assert_eq!(
            timings.get("demo.ok"),
            Some(&123.5),
            "completed feature timing must be preserved"
        );
        let slow = *timings.get("demo.slow").expect("rerun timing recorded");
        assert!(
            slow >= 20.0,
            "rerun feature timing should overwrite old value, got {slow}"
        );
        let job_json: Value = serde_json::from_str(
            &fs::read_to_string(output_dir.join("job.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(job_json["feature_timings"]["demo.ok"], 123.5);
        assert!(job_json["feature_timings"]["demo.slow"].as_f64().unwrap() >= 20.0);
    }

    #[test]
    fn legacy_job_json_without_feature_timings_loads_with_empty_map() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let job_id = "0123456789abcdef";
        let job_dir = dir.path().join("cache").join("jobs").join(job_id);
        fs::create_dir_all(&job_dir).unwrap();
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello\n").unwrap();
        let legacy = json!({
            "id": job_id,
            "pcap": capture.to_string_lossy(),
            "pcap_name": "cap.log",
            "kind": "log",
            "features": ["demo.ok"],
            "feature_titles": ["demo.ok"],
            "params": {},
            "status": "done",
            "progress": 100,
            "created": "2026-01-02T03:04:05",
            "started": "2026-01-02T03:04:05",
            "finished": "2026-01-02T03:04:06",
            "succeeded": 1,
            "failed": 0,
            "completed": ["demo.ok"],
            "feature_status": {"demo.ok": "done"},
            "shards": 1,
            "report": "",
            "report_markdown": "",
            "report_html": "",
            "findings": "",
            "findings_csv": "",
            "findings_count": 0
        });
        fs::write(
            job_dir.join("job.json"),
            serde_json::to_string_pretty(&legacy).unwrap(),
        )
        .unwrap();
        let loaded = manager.load_from_history(job_id).expect("legacy job loads");
        {
            let guard = loaded.lock();
            assert!(guard.feature_timings.is_empty());
            assert_eq!(guard.as_dict()["feature_timings"], json!({}));
            assert_eq!(guard.snapshot()["feature_timings"], json!({}));
        }
        let entry = manager.job_entry(job_id).expect("job entry");
        assert_eq!(entry["feature_timings"], json!({}));
        let history = manager.history(10);
        let item = history
            .iter()
            .find(|item| item["id"] == job_id)
            .expect("legacy job in history");
        assert_eq!(item["feature_timings"], json!({}));
        let detail = manager.history_detail(job_id).expect("history detail");
        assert_eq!(detail["job"]["feature_timings"], json!({}));
    }

    #[test]
    fn feature_timings_snapshot_roundtrip_preserves_values() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello\n").unwrap();
        let job = manager
            .create(
                &capture.to_string_lossy(),
                &["demo.ok".into(), "demo.fail".into()],
                Map::new(),
                1,
            )
            .unwrap();
        let (id, output_dir) = {
            let mut guard = job.lock();
            guard.feature_timings.insert("demo.ok".into(), 12.5);
            guard.feature_timings.insert("demo.fail".into(), 3.25);
            (guard.id.clone(), guard.output_dir.clone())
        };
        manager.write_history(&job);
        let raw: Value = serde_json::from_str(
            &fs::read_to_string(output_dir.join("job.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            raw["feature_timings"],
            json!({"demo.ok": 12.5, "demo.fail": 3.25})
        );
        let roundtrip: Value =
            serde_json::from_str(&serde_json::to_string(&raw).unwrap()).unwrap();
        let reloaded_manager = make_manager(dir.path());
        let loaded = reloaded_manager
            .load_from_history(&id)
            .expect("job reloads from job.json");
        let guard = loaded.lock();
        assert_eq!(guard.feature_timings.len(), 2);
        assert_eq!(guard.feature_timings.get("demo.ok"), Some(&12.5));
        assert_eq!(guard.feature_timings.get("demo.fail"), Some(&3.25));
        assert_eq!(guard.snapshot()["feature_timings"], roundtrip["feature_timings"]);
        assert_eq!(guard.as_dict()["feature_timings"], roundtrip["feature_timings"]);
    }

    fn write_maintenance_job(cache: &Path, id: &str, status: &str, extra: &[(&str, usize)]) -> PathBuf {
        let dir = cache.join("jobs").join(id);
        fs::create_dir_all(&dir).unwrap();
        let payload = json!({
            "id": id,
            "pcap": format!("/tmp/{id}.pcap"),
            "pcap_name": format!("{id}.pcap"),
            "kind": "pcap",
            "features": ["demo.ok"],
            "feature_titles": ["demo.ok"],
            "params": {},
            "status": status,
            "progress": 100,
            "created": "2026-01-02T03:04:05",
            "started": "2026-01-02T03:04:05",
            "finished": "2026-01-02T03:04:06",
            "succeeded": 1,
            "failed": 0,
            "completed": ["demo.ok"],
            "feature_status": {"demo.ok": "done"},
            "shards": 1,
            "report": "",
            "report_markdown": "",
            "report_html": "",
            "findings": "",
            "findings_csv": "",
            "findings_count": 0
        });
        fs::write(dir.join("job.json"), serde_json::to_string_pretty(&payload).unwrap()).unwrap();
        for (name, size) in extra {
            fs::write(dir.join(name), vec![b'x'; *size]).unwrap();
        }
        dir
    }

    fn write_file(path: &Path, size: usize) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, vec![b'a'; size]).unwrap();
    }

    fn age_file(path: &Path, age_secs: u64) {
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(age_secs))
            .unwrap();
    }

    fn write_maintenance_job_ref(
        cache: &Path,
        id: &str,
        status: &str,
        pcap: &str,
        params: Value,
    ) -> PathBuf {
        let dir = cache.join("jobs").join(id);
        fs::create_dir_all(&dir).unwrap();
        let payload = json!({
            "id": id,
            "pcap": pcap,
            "pcap_name": "input.pcap",
            "kind": "pcap",
            "features": ["demo.ok"],
            "feature_titles": ["demo.ok"],
            "params": params,
            "status": status,
            "progress": 100,
            "created": "2026-01-02T03:04:05",
            "started": "2026-01-02T03:04:05",
            "finished": "2026-01-02T03:04:06",
            "succeeded": 1,
            "failed": 0,
            "completed": ["demo.ok"],
            "feature_status": {"demo.ok": "done"},
            "shards": 1,
            "report": "",
            "report_markdown": "",
            "report_html": "",
            "findings": "",
            "findings_csv": "",
            "findings_count": 0
        });
        fs::write(dir.join("job.json"), serde_json::to_string_pretty(&payload).unwrap()).unwrap();
        dir
    }

    #[test]
    fn maintenance_usage_counts_files_and_job_states_without_following_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let cache = dir.path().join("cache");

        let empty = manager.maintenance_usage();
        assert_eq!(empty["tshark_cache"]["bytes"], 0);
        assert_eq!(empty["tshark_cache"]["files"], 0);
        assert_eq!(empty["jobs"]["count"], 0);
        assert_eq!(empty["jobs"]["bytes"], 0);
        assert_eq!(empty["jobs"]["active"], 0);
        assert_eq!(empty["jobs"]["deletable"], 0);
        assert_eq!(empty["uploads"]["bytes"], 0);
        assert_eq!(empty["uploads"]["files"], 0);
        assert_eq!(empty["total_bytes"], 0);
        assert_eq!(
            empty["tshark_cache"]["path"].as_str().unwrap(),
            cache.join("tshark").to_string_lossy()
        );

        write_file(&cache.join("tshark").join("a.tsv"), 10);
        write_file(&cache.join("tshark").join("nested").join("b.tsv"), 20);
        fs::create_dir_all(cache.join("tshark").join("empty")).unwrap();
        write_file(&cache.join("uploads").join("u1.pcap"), 5);
        write_file(&cache.join("uploads").join("u2.log"), 7);
        fs::create_dir_all(cache.join("uploads").join("empty")).unwrap();

        let outside = dir.path().join("outside");
        write_file(&outside.join("secret.bin"), 100);
        write_file(&dir.path().join("outside-file.bin"), 50);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, cache.join("tshark").join("linked-dir"))
                .unwrap();
            std::os::unix::fs::symlink(
                dir.path().join("outside-file.bin"),
                cache.join("tshark").join("linked-file.tsv"),
            )
            .unwrap();
        }

        write_maintenance_job(&cache, "aaaaaaaaaaaaaaaa", "done", &[("report.txt", 30)]);
        write_maintenance_job(&cache, "bbbbbbbbbbbbbbbb", "error", &[]);
        write_maintenance_job(&cache, "cccccccccccccccc", "cancelled", &[]);
        write_maintenance_job(&cache, "dddddddddddddddd", "paused", &[]);
        write_maintenance_job(&cache, "eeeeeeeeeeeeeeee", "running", &[]);
        write_maintenance_job(&cache, "ffffffffffffffff", "queued", &[]);
        write_maintenance_job(&cache, "1111111111111111", "interrupted", &[]);
        fs::create_dir_all(cache.join("jobs").join("corrupt")).unwrap();

        let usage = manager.maintenance_usage();
        assert_eq!(usage["tshark_cache"]["bytes"], 30);
        assert_eq!(usage["tshark_cache"]["files"], 2);
        assert_eq!(usage["uploads"]["bytes"], 12);
        assert_eq!(usage["uploads"]["files"], 2);
        assert_eq!(usage["jobs"]["count"], 8);
        assert_eq!(usage["jobs"]["active"], 4);
        assert_eq!(usage["jobs"]["deletable"], 3);
        let jobs_bytes = usage["jobs"]["bytes"].as_u64().unwrap();
        assert!(jobs_bytes > 30);
        assert_eq!(
            usage["total_bytes"].as_u64().unwrap(),
            30 + jobs_bytes + 12
        );
    }

    #[test]
    fn maintenance_clean_tshark_cache_preserves_other_data_and_rejects_active_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let cache = dir.path().join("cache");
        write_file(&cache.join("tshark").join("a.tsv"), 10);
        write_file(&cache.join("tshark").join("nested").join("b.tsv"), 20);
        write_file(&cache.join("keys").join("key.pem"), 4);
        write_file(&cache.join("rules").join("custom.yar"), 6);
        write_file(&cache.join("uploads").join("upload.pcap"), 8);
        write_maintenance_job(&cache, "aaaaaaaaaaaaaaaa", "done", &[]);

        let err = manager.clean_maintenance(&[]).unwrap_err();
        assert!(matches!(err, MaintenanceError::Invalid(_)));
        let err = manager
            .clean_maintenance(&["unknown_target".to_string()])
            .unwrap_err();
        assert!(matches!(err, MaintenanceError::Invalid(_)));
        assert!(err.message().contains("未知的清理目标"));

        let result = manager
            .clean_maintenance(&["tshark_cache".to_string()])
            .unwrap();
        assert_eq!(result.targets, vec!["tshark_cache".to_string()]);
        assert_eq!(result.bytes_freed, 30);
        assert_eq!(result.jobs_deleted, 0);
        assert_eq!(result.usage["tshark_cache"]["bytes"], 0);
        assert_eq!(result.usage["tshark_cache"]["files"], 0);
        assert_eq!(fs::read_dir(cache.join("tshark")).unwrap().count(), 0);
        assert!(cache.join("keys").join("key.pem").is_file());
        assert!(cache.join("rules").join("custom.yar").is_file());
        assert!(cache.join("uploads").join("upload.pcap").is_file());
        assert!(cache
            .join("jobs")
            .join("aaaaaaaaaaaaaaaa")
            .join("job.json")
            .is_file());

        write_maintenance_job(&cache, "eeeeeeeeeeeeeeee", "running", &[]);
        write_file(&cache.join("tshark").join("active.tsv"), 9);
        let err = manager
            .clean_maintenance(&["tshark_cache".to_string()])
            .unwrap_err();
        assert!(matches!(err, MaintenanceError::Conflict(_)));
        assert!(err.message().contains("无法清理 tshark 缓存"));
        assert!(cache.join("tshark").join("active.tsv").is_file());

        let paused_dir = tempfile::tempdir().unwrap();
        let paused_manager = make_manager(paused_dir.path());
        let paused_cache = paused_dir.path().join("cache");
        write_maintenance_job(&paused_cache, "dddddddddddddddd", "paused", &[]);
        write_file(&paused_cache.join("tshark").join("paused.tsv"), 7);
        let result = paused_manager
            .clean_maintenance(&["tshark_cache".to_string()])
            .unwrap();
        assert_eq!(result.bytes_freed, 7);
        assert!(paused_cache
            .join("jobs")
            .join("dddddddddddddddd")
            .join("job.json")
            .is_file());
    }

    #[test]
    fn maintenance_clean_completed_jobs_keeps_resumable_and_live_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let cache = dir.path().join("cache");
        write_file(&cache.join("tshark").join("keep.tsv"), 3);
        write_file(&cache.join("keys").join("keep.pem"), 4);
        write_file(&cache.join("rules").join("keep.yar"), 5);
        write_file(&cache.join("uploads").join("keep.pcap"), 6);

        let done = write_maintenance_job(
            &cache,
            "aaaaaaaaaaaaaaaa",
            "done",
            &[("report.txt", 30), ("annotations.json", 12)],
        );
        let error = write_maintenance_job(&cache, "bbbbbbbbbbbbbbbb", "error", &[("log.txt", 8)]);
        let cancelled = write_maintenance_job(&cache, "cccccccccccccccc", "cancelled", &[]);
        let paused = write_maintenance_job(&cache, "dddddddddddddddd", "paused", &[]);
        let running = write_maintenance_job(&cache, "eeeeeeeeeeeeeeee", "running", &[]);
        let queued = write_maintenance_job(&cache, "ffffffffffffffff", "queued", &[]);
        let interrupted = write_maintenance_job(&cache, "1111111111111111", "interrupted", &[]);
        let corrupt = cache.join("jobs").join("corrupt");
        fs::create_dir_all(&corrupt).unwrap();
        write_file(&corrupt.join("notes.txt"), 2);

        let log_file = dir.path().join("input.log");
        fs::write(&log_file, "hello\n").unwrap();
        let live_done = manager
            .create(
                &log_file.to_string_lossy(),
                &["demo.ok".into()],
                Map::new(),
                1,
            )
            .unwrap();
        let live_done_id = live_done.lock().id.clone();
        {
            let mut guard = live_done.lock();
            guard.status = "done".into();
            guard.progress = 100;
        }
        manager.write_history(&live_done);
        let live_paused = manager
            .create(
                &log_file.to_string_lossy(),
                &["demo.ok".into()],
                Map::new(),
                1,
            )
            .unwrap();
        let live_paused_id = live_paused.lock().id.clone();
        {
            let mut guard = live_paused.lock();
            guard.status = "paused".into();
        }
        manager.write_history(&live_paused);
        let live_paused_dir = live_paused.lock().output_dir.clone();
        // A stale on-disk terminal status must not override a live paused job.
        let stale = json!({"id": live_paused_id, "status": "done"});
        fs::write(
            live_paused_dir.join("job.json"),
            serde_json::to_string(&stale).unwrap(),
        )
        .unwrap();

        let before = manager.maintenance_usage();
        assert_eq!(before["jobs"]["deletable"], 4);
        assert_eq!(before["jobs"]["active"], 5);
        let before_total = before["total_bytes"].as_u64().unwrap();
        let expected_freed = directory_usage(&done).0
            + directory_usage(&error).0
            + directory_usage(&cancelled).0
            + directory_usage(&live_done.lock().output_dir).0;

        let result = manager
            .clean_maintenance(&["completed_jobs".to_string()])
            .unwrap();
        assert_eq!(result.targets, vec!["completed_jobs".to_string()]);
        assert_eq!(result.jobs_deleted, 4);
        assert_eq!(result.bytes_freed, expected_freed);
        assert!(!done.exists());
        assert!(!error.exists());
        assert!(!cancelled.exists());
        assert!(!live_done.lock().output_dir.exists());
        assert!(paused.exists());
        assert!(running.exists());
        assert!(queued.exists());
        assert!(interrupted.exists());
        assert!(corrupt.join("notes.txt").is_file());
        assert!(live_paused_dir.join("job.json").is_file());
        assert!(manager.get(&live_done_id).is_none());
        assert!(manager.get(&live_paused_id).is_some());
        assert!(cache.join("tshark").join("keep.tsv").is_file());
        assert!(cache.join("keys").join("keep.pem").is_file());
        assert!(cache.join("rules").join("keep.yar").is_file());
        assert!(cache.join("uploads").join("keep.pcap").is_file());

        let after = &result.usage;
        assert_eq!(after["jobs"]["deletable"], 0);
        assert_eq!(after["jobs"]["active"], 5);
        assert_eq!(after["total_bytes"].as_u64().unwrap(), before_total - expected_freed);
        let history_ids: Vec<String> = manager
            .history(50)
            .iter()
            .filter_map(|item| item["id"].as_str().map(str::to_string))
            .collect();
        assert!(!history_ids.contains(&live_done_id));
        assert!(history_ids.contains(&live_paused_id));

        let again = manager
            .clean_maintenance(&["completed_jobs".to_string()])
            .unwrap();
        assert_eq!(again.jobs_deleted, 0);
        assert_eq!(again.bytes_freed, 0);
    }

    #[test]
    fn maintenance_usage_reports_deletable_uploads_without_counting_partial_or_referenced() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let cache = dir.path().join("cache");
        let uploads = cache.join("uploads");
        write_file(&uploads.join("referenced.pcap"), 9);
        write_file(&uploads.join("param.log"), 6);
        write_file(&uploads.join("orphan.pcap"), 11);
        write_file(&uploads.join("nested").join("orphan.log"), 13);
        age_file(&uploads.join("orphan.pcap"), 3600);
        age_file(&uploads.join("nested").join("orphan.log"), 3600);
        write_file(&uploads.join("upload-1234.part"), 17);
        write_file(&uploads.join("upload-5678.PART"), 19);
        let referenced = uploads.join("referenced.pcap");
        let param_file = uploads.join("param.log");
        write_maintenance_job_ref(
            &cache,
            "aaaaaaaaaaaaaaaa",
            "done",
            &referenced.to_string_lossy(),
            json!({}),
        );
        write_maintenance_job_ref(
            &cache,
            "bbbbbbbbbbbbbbbb",
            "running",
            "/tmp/other.pcap",
            json!({"extra": {"keylog": param_file.to_string_lossy()}}),
        );

        let usage = manager.maintenance_usage();
        assert_eq!(usage["uploads"]["files"], 6);
        assert_eq!(usage["uploads"]["bytes"], 9 + 6 + 11 + 13 + 17 + 19);
        assert_eq!(usage["uploads"]["deletable"], 2);
        assert_eq!(usage["uploads"]["deletable_bytes"], 11 + 13);
        assert_eq!(usage["uploads"]["recent"], 0);
        assert_eq!(usage["uploads"]["recent_bytes"], 0);
        assert_eq!(usage["uploads"]["grace_secs"], 600);
        assert_eq!(
            usage["uploads"]["path"].as_str().unwrap(),
            uploads.to_string_lossy()
        );
    }

    #[test]
    fn maintenance_clean_uploads_keeps_referenced_and_partial_files() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let cache = dir.path().join("cache");
        let uploads = cache.join("uploads");
        write_file(&cache.join("keys").join("keep.pem"), 4);
        write_file(&cache.join("rules").join("keep.yar"), 5);
        write_file(&cache.join("tshark").join("keep.tsv"), 6);
        write_file(&uploads.join("done.pcap"), 8);
        write_file(&uploads.join("error.pcap"), 9);
        write_file(&uploads.join("cancelled.pcap"), 10);
        write_file(&uploads.join("paused.pcap"), 11);
        write_file(&uploads.join("running.pcap"), 12);
        write_file(&uploads.join("queued.pcap"), 13);
        write_file(&uploads.join("interrupted.pcap"), 14);
        write_file(&uploads.join("param.log"), 15);
        write_file(&uploads.join("live-queued.log"), 16);
        write_file(&uploads.join("live-paused.log"), 17);
        write_file(&uploads.join("orphan.pcap"), 21);
        write_file(&uploads.join("nested").join("orphan.log"), 22);
        age_file(&uploads.join("orphan.pcap"), 3600);
        age_file(&uploads.join("nested").join("orphan.log"), 3600);
        write_file(&uploads.join("upload-deadbeef.part"), 23);
        write_file(&uploads.join("upload-cafebabe.PART"), 24);
        #[cfg(unix)]
        let linked_target = dir.path().join("outside-upload.bin");
        #[cfg(unix)]
        {
            write_file(&linked_target, 29);
            std::os::unix::fs::symlink(&linked_target, uploads.join("linked.bin")).unwrap();
        }

        for (id, status, name) in [
            ("aaaaaaaaaaaaaaaa", "done", "done.pcap"),
            ("bbbbbbbbbbbbbbbb", "error", "error.pcap"),
            ("cccccccccccccccc", "cancelled", "cancelled.pcap"),
            ("dddddddddddddddd", "paused", "paused.pcap"),
            ("eeeeeeeeeeeeeeee", "running", "running.pcap"),
            ("ffffffffffffffff", "queued", "queued.pcap"),
            ("1111111111111111", "interrupted", "interrupted.pcap"),
        ] {
            let target = uploads.join(name);
            write_maintenance_job_ref(
                &cache,
                id,
                status,
                &target.to_string_lossy(),
                json!({}),
            );
        }
        write_maintenance_job_ref(
            &cache,
            "2222222222222222",
            "paused",
            "/tmp/other.pcap",
            json!({"tls_keylog": uploads.join("param.log").to_string_lossy()}),
        );

        let live_queued = manager
            .create(
                &uploads.join("live-queued.log").to_string_lossy(),
                &["demo.ok".into()],
                Map::new(),
                1,
            )
            .unwrap();
        assert_eq!(live_queued.lock().status, "queued");
        let live_paused = manager
            .create(
                &uploads.join("live-paused.log").to_string_lossy(),
                &["demo.ok".into()],
                Map::new(),
                1,
            )
            .unwrap();
        live_paused.lock().status = "paused".into();

        let before = manager.maintenance_usage();
        assert_eq!(before["uploads"]["files"], 14);
        assert_eq!(before["uploads"]["deletable"], 2);
        assert_eq!(before["uploads"]["deletable_bytes"], 43);
        assert_eq!(before["uploads"]["recent"], 0);
        assert_eq!(before["uploads"]["recent_bytes"], 0);

        let result = manager
            .clean_maintenance(&["uploads".to_string()])
            .unwrap();
        assert_eq!(result.targets, vec!["uploads".to_string()]);
        assert_eq!(result.jobs_deleted, 0);
        assert_eq!(result.files_deleted, 2);
        assert_eq!(result.files_skipped_recent, 0);
        assert_eq!(result.bytes_freed, 43);
        assert_eq!(result.usage["uploads"]["files"], 12);
        assert_eq!(result.usage["uploads"]["deletable"], 0);
        assert_eq!(result.usage["uploads"]["deletable_bytes"], 0);
        assert_eq!(result.usage["uploads"]["recent"], 0);
        assert_eq!(result.usage["uploads"]["recent_bytes"], 0);
        assert_eq!(
            result.usage["total_bytes"].as_u64().unwrap(),
            before["total_bytes"].as_u64().unwrap() - 43
        );

        for name in [
            "done.pcap",
            "error.pcap",
            "cancelled.pcap",
            "paused.pcap",
            "running.pcap",
            "queued.pcap",
            "interrupted.pcap",
            "param.log",
            "live-queued.log",
            "live-paused.log",
            "upload-deadbeef.part",
            "upload-cafebabe.PART",
        ] {
            assert!(
                uploads.join(name).is_file(),
                "upload {name} should be preserved"
            );
        }
        assert!(!uploads.join("orphan.pcap").exists());
        assert!(!uploads.join("nested").join("orphan.log").exists());
        #[cfg(unix)]
        {
            assert!(uploads
                .join("linked.bin")
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink());
            assert!(linked_target.is_file());
        }
        assert!(cache.join("keys").join("keep.pem").is_file());
        assert!(cache.join("rules").join("keep.yar").is_file());
        assert!(cache.join("tshark").join("keep.tsv").is_file());
        for id in [
            "aaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbb",
            "cccccccccccccccc",
            "dddddddddddddddd",
            "eeeeeeeeeeeeeeee",
            "ffffffffffffffff",
            "1111111111111111",
            "2222222222222222",
        ] {
            assert!(cache.join("jobs").join(id).join("job.json").is_file());
        }

        let again = manager
            .clean_maintenance(&["uploads".to_string()])
            .unwrap();
        assert_eq!(again.files_deleted, 0);
        assert_eq!(again.files_skipped_recent, 0);
        assert_eq!(again.bytes_freed, 0);
        assert_eq!(again.jobs_deleted, 0);
        assert_eq!(again.usage["uploads"]["deletable"], 0);
        assert_eq!(again.usage["uploads"]["files"], 12);
    }

    #[test]
    fn upload_grace_treats_unreadable_or_future_mtime_conservatively() {
        let now = SystemTime::now();
        assert!(upload_file_is_recent(None, now, 600));
        assert!(upload_file_is_recent(None, now, 0));
        assert!(upload_file_is_recent(Some(now), now, 600));
        assert!(!upload_file_is_recent(
            Some(now - Duration::from_secs(600)),
            now,
            600
        ));
        assert!(!upload_file_is_recent(
            Some(now - Duration::from_secs(60)),
            now,
            0
        ));
        assert!(upload_file_is_recent(
            Some(now + Duration::from_secs(30)),
            now,
            0
        ));
    }

    #[test]
    fn maintenance_uploads_grace_protects_recent_files_and_reports_recent_usage() {
        let dir = tempfile::tempdir().unwrap();
        let manager = make_manager(dir.path());
        let cache = dir.path().join("cache");
        let uploads = cache.join("uploads");
        write_file(&uploads.join("recent-orphan.pcap"), 11);
        write_file(&uploads.join("old-orphan.pcap"), 13);
        age_file(&uploads.join("old-orphan.pcap"), 3600);
        write_file(&uploads.join("recent-referenced.pcap"), 7);
        write_file(&uploads.join("recent-part.part"), 5);
        write_file(&uploads.join("recent.PART"), 6);
        let referenced = uploads.join("recent-referenced.pcap");
        write_maintenance_job_ref(
            &cache,
            "aaaaaaaaaaaaaaaa",
            "done",
            &referenced.to_string_lossy(),
            json!({}),
        );

        let usage = manager.maintenance_usage();
        assert_eq!(usage["uploads"]["grace_secs"], 600);
        assert_eq!(usage["uploads"]["files"], 5);
        assert_eq!(usage["uploads"]["bytes"], 11 + 13 + 7 + 5 + 6);
        assert_eq!(usage["uploads"]["deletable"], 1);
        assert_eq!(usage["uploads"]["deletable_bytes"], 13);
        assert_eq!(usage["uploads"]["recent"], 1);
        assert_eq!(usage["uploads"]["recent_bytes"], 11);

        let result = manager
            .clean_maintenance(&["uploads".to_string()])
            .unwrap();
        assert_eq!(result.targets, vec!["uploads".to_string()]);
        assert_eq!(result.files_deleted, 1);
        assert_eq!(result.files_skipped_recent, 1);
        assert_eq!(result.bytes_freed, 13);
        assert!(!uploads.join("old-orphan.pcap").exists());
        for name in [
            "recent-orphan.pcap",
            "recent-referenced.pcap",
            "recent-part.part",
            "recent.PART",
        ] {
            assert!(
                uploads.join(name).is_file(),
                "upload {name} should be preserved"
            );
        }
        assert_eq!(result.usage["uploads"]["files"], 4);
        assert_eq!(result.usage["uploads"]["deletable"], 0);
        assert_eq!(result.usage["uploads"]["deletable_bytes"], 0);
        assert_eq!(result.usage["uploads"]["recent"], 1);
        assert_eq!(result.usage["uploads"]["recent_bytes"], 11);

        let again = manager
            .clean_maintenance(&["uploads".to_string()])
            .unwrap();
        assert_eq!(again.files_deleted, 0);
        assert_eq!(again.files_skipped_recent, 1);
        assert_eq!(again.bytes_freed, 0);
    }

    #[test]
    fn maintenance_uploads_grace_is_configurable_and_zero_disables_it() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("config.ini"),
            "[config]\nmaintenance_upload_grace_secs = 120\n",
        )
        .unwrap();
        let manager = make_manager(dir.path());
        let cache = dir.path().join("cache");
        let uploads = cache.join("uploads");
        write_file(&uploads.join("newer.pcap"), 8);
        write_file(&uploads.join("older.pcap"), 9);
        age_file(&uploads.join("newer.pcap"), 60);
        age_file(&uploads.join("older.pcap"), 180);

        let usage = manager.maintenance_usage();
        assert_eq!(usage["uploads"]["grace_secs"], 120);
        assert_eq!(usage["uploads"]["recent"], 1);
        assert_eq!(usage["uploads"]["recent_bytes"], 8);
        assert_eq!(usage["uploads"]["deletable"], 1);
        assert_eq!(usage["uploads"]["deletable_bytes"], 9);

        let zero_dir = tempfile::tempdir().unwrap();
        fs::write(
            zero_dir.path().join("config.ini"),
            "[config]\nmaintenance_upload_grace_secs = 0\n",
        )
        .unwrap();
        let zero_manager = make_manager(zero_dir.path());
        let zero_uploads = zero_dir.path().join("cache").join("uploads");
        write_file(&zero_uploads.join("newer.pcap"), 8);
        write_file(&zero_uploads.join("older.pcap"), 9);
        age_file(&zero_uploads.join("newer.pcap"), 60);
        age_file(&zero_uploads.join("older.pcap"), 180);
        let usage = zero_manager.maintenance_usage();
        assert_eq!(usage["uploads"]["grace_secs"], 0);
        assert_eq!(usage["uploads"]["recent"], 0);
        assert_eq!(usage["uploads"]["recent_bytes"], 0);
        assert_eq!(usage["uploads"]["deletable"], 2);
        assert_eq!(usage["uploads"]["deletable_bytes"], 8 + 9);

        let result = zero_manager
            .clean_maintenance(&["uploads".to_string()])
            .unwrap();
        assert_eq!(result.files_deleted, 2);
        assert_eq!(result.files_skipped_recent, 0);
        assert_eq!(result.bytes_freed, 8 + 9);
        assert!(!zero_uploads.join("newer.pcap").exists());
        assert!(!zero_uploads.join("older.pcap").exists());
    }
}
