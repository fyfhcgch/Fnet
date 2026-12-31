//! Minimal axum WebUI skeleton for the Rust port of Fnet.
//!
//! Serves the existing Python SPA (``fnet/webui/static`` with ``__TOKEN__``
//! substitution) and the core JSON API surface: ``/api/health`` (public),
//! token-protected ``/api/meta``, ``/api/jobs``, ``/api/analyze``,
//! ``/api/log``, ``/api/findings``, ``/api/report``, ``/api/download``.
//! W1f will complete the full route set.

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use fnet_core::config::Config;
use fnet_core::findings::{self, Finding};
use fnet_core::job::{JobError, JobManager};
use fnet_core::paths;
use fnet_core::registry::{self, CATEGORIES, FEATURES};
use fnet_core::report::{
    self, Artifact, ReportMeta, DEFAULT_SECTIONS, MAX_LOG_RECORDS,
};
use fnet_core::tshark::{ToolBox, TOOL_NAMES};
use fnet_core::{VERSION, APP_DISPLAY_NAME};
use fnet_features::handler_registry;
use rand::RngCore;
use serde_json::{json, Map, Value};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub toolbox: ToolBox,
    pub jobs: JobManager,
    pub token: String,
    pub static_dir: PathBuf,
}

fn random_token() -> String {
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_nonce() -> String {
    let mut bytes = [0u8; 18];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn find_static_dir() -> PathBuf {
    let mut candidates = Vec::new();
    if let Some(parent) = paths::assets_dir().parent() {
        candidates.push(parent.join("webui").join("static"));
    }
    candidates.push(paths::project_root().join("fnet").join("webui").join("static"));
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("fnet").join("webui").join("static"));
    }
    candidates.push(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("fnet")
            .join("webui")
            .join("static"),
    );
    for candidate in &candidates {
        if candidate.join("index.html").is_file() {
            return candidate.clone();
        }
    }
    candidates
        .into_iter()
        .next()
        .unwrap_or_else(|| PathBuf::from("fnet/webui/static"))
}

impl AppState {
    pub fn new(config: Arc<Config>, toolbox: ToolBox, jobs: JobManager) -> Self {
        AppState {
            config,
            toolbox,
            jobs,
            token: random_token(),
            static_dir: find_static_dir(),
        }
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = token.into();
        self
    }
}

fn token_matches(supplied: &str, token: &str) -> bool {
    let a = supplied.as_bytes();
    let b = token.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn token_ok(state: &AppState, headers: &HeaderMap, query: &HashMap<String, String>) -> bool {
    let supplied = headers
        .get("x-fnet-token")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        .or_else(|| query.get("token").cloned())
        .unwrap_or_default();
    token_matches(&supplied, &state.token)
}

fn error_response(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(json!({"ok": false, "error": message})),
    )
        .into_response()
}

fn require_token(
    state: &AppState,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
) -> Option<Response> {
    if token_ok(state, headers, query) {
        None
    } else {
        Some(error_response(
            StatusCode::FORBIDDEN,
            "无效的访问令牌，请刷新页面",
        ))
    }
}

async fn health() -> Json<Value> {
    Json(json!({"ok": true, "version": VERSION}))
}

async fn index(State(state): State<AppState>) -> Response {
    let template = match fs::read_to_string(state.static_dir.join("index.html")) {
        Ok(text) => text,
        Err(_) => return error_response(StatusCode::NOT_FOUND, "未找到"),
    };
    let nonce = random_nonce();
    let html = template
        .replace("__NONCE__", &nonce)
        .replace("__TOKEN__", &state.token)
        .replace("__VERSION__", VERSION)
        .replace("__APP__", APP_DISPLAY_NAME);
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (CACHE_CONTROL, "no-store".to_string()),
        ],
        html,
    )
        .into_response()
}

async fn favicon(State(state): State<AppState>) -> Response {
    match fs::read(state.static_dir.join("favicon.ico")) {
        Ok(bytes) => (
            StatusCode::OK,
            [(CONTENT_TYPE, "image/x-icon".to_string())],
            bytes,
        )
            .into_response(),
        Err(_) => error_response(StatusCode::NOT_FOUND, "未找到"),
    }
}

fn content_type_for(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_lowercase)
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

async fn static_file(
    State(state): State<AppState>,
    AxumPath(relative): AxumPath<String>,
) -> Response {
    let decoded = percent_decode(&relative);
    let base = match state.static_dir.canonicalize() {
        Ok(base) => base,
        Err(_) => return error_response(StatusCode::NOT_FOUND, "未找到"),
    };
    let target = match base.join(&decoded).canonicalize() {
        Ok(target) => target,
        Err(_) => return error_response(StatusCode::NOT_FOUND, "未找到"),
    };
    if !target.starts_with(&base) || !target.is_file() {
        return error_response(StatusCode::NOT_FOUND, "未找到");
    }
    match fs::read(&target) {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (CONTENT_TYPE, content_type_for(&target).to_string()),
                (CACHE_CONTROL, "public, max-age=300".to_string()),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => error_response(StatusCode::NOT_FOUND, "未找到"),
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
            if let Some(value) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(value);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

async fn meta(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let features: Vec<Value> = FEATURES.iter().map(registry::feature_dict).collect();
    let categories: Vec<Value> = CATEGORIES.iter().map(registry::category_dict).collect();
    let mut tools = Map::new();
    for (key, _) in TOOL_NAMES {
        let path = state.toolbox.path(key);
        tools.insert(
            key.to_string(),
            json!({"available": path.is_some(), "path": path}),
        );
    }
    let hashcat_available = state.toolbox.path("hashcat").is_some();
    let config_map = |section: &str| -> Value {
        let mut map = Map::new();
        for (key, value) in state.config.as_string_map(section) {
            map.insert(key, Value::String(value));
        }
        Value::Object(map)
    };
    let default_sections: Vec<&str> = DEFAULT_SECTIONS.to_vec();
    Json(json!({
        "app": APP_DISPLAY_NAME,
        "version": VERSION,
        "token": state.token,
        "features": features,
        "categories": categories,
        "themes": [],
        "theme": state.config.get("theme", "config", "dark"),
        "language": state.config.get("language", "config", "zh"),
        "tools": tools,
        "plugins": [],
        "rules": {"file": state.config.get("rules_file", "paths", ""), "count": 0},
        "live": {"available": state.toolbox.path("tshark").is_some()},
        "paths": {
            "user": paths::user_dir().to_string_lossy(),
            "logs": paths::log_dir().to_string_lossy(),
            "cache": paths::cache_dir().to_string_lossy(),
            "wordlist": paths::default_wordlist().to_string_lossy(),
        },
        "config": {
            "config": config_map("config"),
            "paths": config_map("paths"),
            "plugins": config_map("plugins"),
        },
        "recent": state.config.recent_files(),
        "report": {
            "sections": report::section_catalogue(),
            "default_sections": default_sections,
        },
        "findings": {"kinds": findings::kind_catalogue()},
        "crack": {
            "available": hashcat_available,
            "settings": {
                "wordlist": state.config.get("passwddir", "config", ""),
                "workload": state.config.get("hashcat_workload", "config", "3"),
                "optimized": state.config.get_bool("hashcat_optimized", "config", true),
                "force": state.config.get_bool("hashcat_force", "config", false),
                "timeout": state.config.get_int("hashcat_timeout", "config", 300),
                "extra": state.config.get("hashcat_extra", "config", ""),
            },
        },
        "smb": {"available": state.toolbox.path("tshark").is_some(), "hints": true},
        "initial": {"pcap": "", "features": []},
    }))
    .into_response()
}

async fn jobs_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    Json(json!({"ok": true, "jobs": state.jobs.list_dicts()})).into_response()
}

async fn analyze(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(body): Json<Value>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let Some(data) = body.as_object() else {
        return error_response(StatusCode::BAD_REQUEST, "JSON 必须是对象");
    };
    let pcap = data
        .get("pcap")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let features = match data.get("features").or_else(|| data.get("checkboxes")) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        Some(_) => return error_response(StatusCode::BAD_REQUEST, "features 必须是数组，params 必须是对象"),
    };
    let handlers = match data.get("handlers") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        Some(_) => return error_response(StatusCode::BAD_REQUEST, "features 必须是数组，params 必须是对象"),
    };
    let params = match data.get("params") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => return error_response(StatusCode::BAD_REQUEST, "features 必须是数组，params 必须是对象"),
    };
    let mut selection = features;
    selection.extend(handlers);
    if selection.is_empty() {
        let kind = fnet_core::logfile::classify_input(&pcap).unwrap_or("pcap");
        selection = registry::default_features_for(kind)
            .into_iter()
            .map(str::to_string)
            .collect();
    }
    let shards = data
        .get("shards")
        .and_then(Value::as_u64)
        .unwrap_or(1) as u32;
    match state.jobs.submit(&pcap, &selection, params, shards) {
        Ok(job) => Json(json!({"ok": true, "job": job.lock().as_dict()})).into_response(),
        Err(err) => {
            let message = match err {
                JobError::NotFound(text) | JobError::Invalid(text) | JobError::Io(text) => text,
            };
            error_response(StatusCode::BAD_REQUEST, &message)
        }
    }
}

async fn log_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let Some(job_id) = query.get("job").filter(|value| !value.is_empty()) else {
        let limit: usize = query
            .get("limit")
            .and_then(|value| value.parse().ok())
            .unwrap_or(300);
        let _ = limit;
        return Json(json!({"ok": true, "logs": []})).into_response();
    };
    let Some(job) = state.jobs.get(job_id) else {
        return error_response(StatusCode::NOT_FOUND, "任务不存在");
    };
    let cursor: u64 = query
        .get("cursor")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let guard = job.lock();
    let records = guard.log.records_since(cursor, None);
    let status = guard.status.clone();
    let job_dict = guard.as_dict();
    let last_seq = guard.log.last_seq();
    drop(guard);
    let artifacts = if matches!(status.as_str(), "done" | "error" | "cancelled") {
        state.jobs.artifacts_json(&job)
    } else {
        Vec::new()
    };
    Json(json!({
        "ok": true,
        "job": job_dict,
        "logs": records.iter().map(|record| record.as_dict()).collect::<Vec<_>>(),
        "cursor": last_seq,
        "artifacts": artifacts,
    }))
    .into_response()
}

async fn findings_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let job_id = query.get("job").cloned().unwrap_or_default();
    let format = query
        .get("format")
        .map(|value| value.to_lowercase())
        .unwrap_or_else(|| "json".into());
    if format == "csv" {
        let Some(result) = state.jobs.export_findings(&job_id, "csv") else {
            return error_response(StatusCode::NOT_FOUND, "任务不存在");
        };
        let content = result["content"].as_str().unwrap_or("").to_string();
        let filename = result["filename"].as_str().unwrap_or("findings.csv");
        return (
            StatusCode::OK,
            [
                (CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
                (
                    CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{filename}\""),
                ),
                (CACHE_CONTROL, "no-store".to_string()),
            ],
            content,
        )
            .into_response();
    }
    let limit = query
        .get("limit")
        .and_then(|value| value.parse::<usize>().ok())
        .map(|value| value.clamp(1, 50_000))
        .unwrap_or(5000);
    let Some(found) = state.jobs.findings_for(
        &job_id,
        query.get("q").map(String::as_str).unwrap_or(""),
        query.get("kind").map(String::as_str).unwrap_or(""),
        query.get("level").map(String::as_str).unwrap_or(""),
        limit,
    ) else {
        return error_response(StatusCode::NOT_FOUND, "任务不存在");
    };
    let mut payload = Map::new();
    payload.insert("ok".into(), Value::Bool(true));
    payload.insert("job".into(), Value::String(job_id));
    if let Value::Object(map) = found {
        for (key, value) in map {
            payload.insert(key, value);
        }
    }
    Json(Value::Object(payload)).into_response()
}

fn report_source(
    state: &AppState,
    job_id: &str,
) -> Option<(ReportMeta, Vec<fnet_core::logger::LogRecord>, Vec<Artifact>, Vec<Finding>)> {
    if let Some(job) = state.jobs.get(job_id) {
        let guard = job.lock();
        let meta = guard.report_meta(None);
        let logs = guard.log.records_since(0, Some(MAX_LOG_RECORDS));
        drop(guard);
        let artifacts = state.jobs.artifacts(&job);
        let found = state
            .jobs
            .findings_for(job_id, "", "", "", findings::MAX_FINDINGS)
            .unwrap_or_else(|| json!({"findings": []}));
        let items: Vec<Finding> = found
            .get("findings")
            .and_then(Value::as_array)
            .map(|array| findings::normalise_all(array))
            .unwrap_or_default();
        return Some((meta, logs, artifacts, items));
    }
    let detail = state.jobs.history_detail(job_id)?;
    let job_value = detail.get("job")?.clone();
    let meta = ReportMeta::from_value(&job_value);
    let logs = report::parse_report_text(detail.get("report").and_then(Value::as_str).unwrap_or(""));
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
    let found = state
        .jobs
        .findings_for(job_id, "", "", "", findings::MAX_FINDINGS)
        .unwrap_or_else(|| json!({"findings": []}));
    let items: Vec<Finding> = found
        .get("findings")
        .and_then(Value::as_array)
        .map(|array| findings::normalise_all(array))
        .unwrap_or_default();
    Some((meta, logs, artifacts, items))
}

async fn report_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let job_id = query.get("job").cloned().unwrap_or_default();
    let format = query
        .get("format")
        .map(|value| value.to_lowercase())
        .unwrap_or_else(|| "html".into());
    let sections = query.get("sections").map(String::as_str).filter(|s| !s.is_empty());
    if format == "txt" {
        let Some(output) = state.jobs.output_dir_for(&job_id) else {
            return error_response(StatusCode::NOT_FOUND, "任务不存在");
        };
        let text = fs::read_to_string(output.join("report.txt")).unwrap_or_default();
        return (
            StatusCode::OK,
            [
                (CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
                (CACHE_CONTROL, "no-store".to_string()),
            ],
            text,
        )
            .into_response();
    }
    let Some((meta, logs, artifacts, items)) = report_source(&state, &job_id) else {
        return error_response(StatusCode::NOT_FOUND, "任务不存在");
    };
    let (suffix, content_type, content) = if format == "md" || format == "markdown" {
        (
            "md",
            "text/markdown; charset=utf-8",
            report::render_markdown(&meta, &logs, &artifacts, sections, None, &items),
        )
    } else {
        (
            "html",
            "text/html; charset=utf-8",
            report::render_html(&meta, &logs, &artifacts, sections, None, &items),
        )
    };
    let inline = query
        .get("inline")
        .map(|value| matches!(value.to_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let disposition = if inline { "inline" } else { "attachment" };
    let filename = format!("fnet-report-{}.{suffix}", job_id.chars().take(8).collect::<String>());
    let mut response = (
        StatusCode::OK,
        [
            (CONTENT_TYPE, content_type.to_string()),
            (
                CONTENT_DISPOSITION,
                format!("{disposition}; filename=\"{filename}\""),
            ),
            (CACHE_CONTROL, "no-store".to_string()),
        ],
        content,
    )
        .into_response();
    if content_type.starts_with("text/html") {
        response.headers_mut().insert(
            "content-security-policy",
            "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
                .parse()
                .unwrap(),
        );
    }
    response
}

async fn download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let job_id = query.get("job").cloned().unwrap_or_default();
    let relative = query.get("path").cloned().unwrap_or_default();
    let job = match state.jobs.get(&job_id) {
        Some(job) => job,
        None => match state.jobs.load_from_history(&job_id) {
            Some(job) => job,
            None => return error_response(StatusCode::NOT_FOUND, "任务不存在"),
        },
    };
    let target = if relative.is_empty() {
        match state.jobs.zip_artifacts(&job) {
            Ok(path) => path,
            Err(err) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, &err),
        }
    } else {
        let output = job.lock().output_dir.clone();
        let base = match output.canonicalize() {
            Ok(base) => base,
            Err(_) => return error_response(StatusCode::NOT_FOUND, "任务不存在"),
        };
        let candidate = match base.join(&relative).canonicalize() {
            Ok(path) => path,
            Err(_) => return error_response(StatusCode::NOT_FOUND, "文件不存在"),
        };
        if !candidate.starts_with(&base) || !candidate.is_file() {
            return error_response(StatusCode::NOT_FOUND, "文件不存在");
        }
        candidate
    };
    match fs::read(&target) {
        Ok(bytes) => {
            let name = target
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "download".into());
            (
                StatusCode::OK,
                [
                    (CONTENT_TYPE, "application/octet-stream".to_string()),
                    (
                        CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{name}\""),
                    ),
                    (CACHE_CONTROL, "no-store".to_string()),
                ],
                bytes,
            )
                .into_response()
        }
        Err(_) => error_response(StatusCode::NOT_FOUND, "文件不存在"),
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/index.html", get(index))
        .route("/favicon.ico", get(favicon))
        .route("/static/{*path}", get(static_file))
        .route("/api/health", get(health))
        .route("/api/meta", get(meta))
        .route("/api/jobs", get(jobs_list))
        .route("/api/analyze", post(analyze))
        .route("/api/log", get(log_endpoint))
        .route("/api/findings", get(findings_endpoint))
        .route("/api/report", get(report_endpoint))
        .route("/api/download", get(download))
        .with_state(state)
}

pub async fn serve(state: AppState, host: &str, port: u16) -> Result<(), String> {
    let bind_host = if host.is_empty() { "127.0.0.1" } else { host };
    let addr: SocketAddr = format!("{bind_host}:{port}")
        .parse()
        .map_err(|err| format!("无效的监听地址 {bind_host}:{port}: {err}"))?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|err| format!("无法在 {bind_host}:{port} 启动服务: {err}"))?;
    let local = listener
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| format!("{bind_host}:{port}"));
    println!("Fnet WebUI 已启动: http://{local}");
    println!("访问令牌: {}", state.token);
    axum::serve(listener, build_router(state))
        .await
        .map_err(|err| format!("服务异常退出: {err}"))
}

/// Build a fresh state (registering the Rust handlers) and run the server.
pub fn serve_blocking(
    config: Arc<Config>,
    toolbox: ToolBox,
    jobs: Option<JobManager>,
    host: &str,
    port: u16,
) -> Result<(), String> {
    let jobs = jobs.unwrap_or_else(|| {
        JobManager::with_handlers(
            config.clone(),
            toolbox.clone(),
            Arc::new(handler_registry()),
        )
    });
    let state = AppState::new(config, toolbox, jobs);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("无法启动异步运行时: {err}"))?;
    runtime.block_on(serve(state, host, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn test_state() -> (tempfile::TempDir, AppState) {
        let dir = tempfile::tempdir().unwrap();
        let config = Arc::new(Config::new(Some(dir.path().join("config.ini"))));
        let toolbox = ToolBox::new(config.clone());
        let jobs = JobManager::with_handlers(
            config.clone(),
            toolbox.clone(),
            Arc::new(handler_registry()),
        )
        .with_cache_dir(dir.path().join("cache"));
        let state = AppState::new(config, toolbox, jobs).with_token("test-token");
        (dir, state)
    }

    async fn body_json(response: Response) -> Value {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn health_is_public_and_api_requires_token() {
        let (_dir, state) = test_state();
        let router = build_router(state);
        let response = router
            .clone()
            .oneshot(Request::builder().uri("/api/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["version"], VERSION);

        let response = router
            .clone()
            .oneshot(Request::builder().uri("/api/meta").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = body_json(response).await;
        assert_eq!(body["ok"], false);

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/meta")
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["features"].as_array().unwrap().len(), 57);
        assert_eq!(body["categories"].as_array().unwrap().len(), 14);
        assert_eq!(body["report"]["sections"].as_array().unwrap().len(), 9);

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/meta?token=test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn index_injects_token_and_static_serves_assets() {
        let (_dir, state) = test_state();
        let router = build_router(state);
        let response = router
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&bytes);
        assert!(!html.contains("__TOKEN__"));
        assert!(html.contains("test-token"));

        let response = router
            .clone()
            .oneshot(Request::builder().uri("/static/app.js").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(content_type.contains("javascript"));

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/static/..%2f..%2fCargo.toml")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn analyze_runs_job_and_endpoints_serve_results() {
        let (dir, state) = test_state();
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello\n").unwrap();
        let router = build_router(state);
        let payload = json!({
            "pcap": capture.to_string_lossy(),
            "features": ["checkBox_10"],
            "params": {"keywords": "hello"}
        });
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/analyze")
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["ok"], true);
        let job_id = body["job"]["id"].as_str().unwrap().to_string();
        assert_eq!(job_id.len(), 16);

        // Wait for the background worker to finish.
        let mut finished = false;
        for _ in 0..300 {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/log?job={job_id}"))
                        .header("X-Fnet-Token", "test-token")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let body = body_json(response).await;
            if body["job"]["status"] == "done" {
                assert!(!body["logs"].as_array().unwrap().is_empty());
                finished = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(finished, "job did not finish");

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/findings?job={job_id}"))
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = body_json(response).await;
        assert_eq!(body["ok"], true);
        assert!(body["total"].as_u64().unwrap() >= 1);

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/report?job={job_id}&format=md"))
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&bytes).contains("# Fnet 分析报告"));

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/download?job={job_id}&path=report.txt"))
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/analyze")
                    .method("POST")
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(json!({"pcap": "/no/such/file.pcap"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert_eq!(body["ok"], false);
        assert!(body["error"].as_str().unwrap().contains("输入文件不存在"));
    }

    #[test]
    fn tool_version_is_available_for_doctor() {
        if let Some(path) = fnet_core::tshark::find_tool("tshark", "") {
            let version = fnet_core::tshark::tool_version(&path, 10);
            assert!(!version.is_empty());
        }
    }
}
