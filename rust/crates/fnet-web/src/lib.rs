//! HTTP WebUI server for Fnet.
//!
//! Serves the bundled SPA (``rust/webui/static`` with ``__TOKEN__``,
//! ``__NONCE__``, ``__VERSION__`` and ``__APP__`` substitution) and the full
//! JSON API: token-protected endpoints behind ``X-Fnet-Token`` /
//! ``?token=``, streaming uploads, analysis jobs, batch queue, findings,
//! reports, packet navigation, live capture, rules, annotations and cracking
//! services.

pub mod compare;
pub mod crack;
pub mod live;
pub mod mcp;
pub mod output;
pub mod pcapoip;
pub mod services;

pub use compare::{
    compare_csv, compare_html, compare_json, compare_markdown, COMPARE_CSV_COLUMNS,
    COMPARE_HTML_CSP,
};

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{DefaultBodyLimit, OriginalUri, Path as AxumPath, Query, State};
use axum::http::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_TYPE, ETAG, HOST, IF_NONE_MATCH, ORIGIN, VARY,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use chrono::Local;
use fnet_core::config::Config;
use fnet_core::findings::{self, MAX_FINDINGS};
use fnet_core::job::{JobError, JobManager, MaintenanceError};
use fnet_core::logger::level_tag;
use fnet_core::paths;
use fnet_core::registry::{self, CATEGORIES, FEATURES};
use fnet_core::report::{self, DEFAULT_SECTIONS};
use fnet_core::tshark::{self, ToolBox, TOOL_NAMES};
use fnet_core::webapi::{self, BatchManager};
use fnet_core::{APP_DISPLAY_NAME, VERSION};
use fnet_features::handler_registry;
use fnet_features::smb3::{self, FieldsSource};
use futures_util::StreamExt;
use md5::{Digest, Md5};
use parking_lot::Mutex;
use rand::RngCore;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::crack::{CrackManager, NtlmCrackManager};
use crate::live::LiveCapture;

pub const MAX_JSON: usize = 4 * 1024 * 1024;
pub const MAX_DECODE_TEXT: usize = services::DECODE_MAX_BYTES;

const SMB_HINT_FIELDS: &[&str] = &["password", "nt_hash", "session_key", "user", "domain", "stream"];
const SMB_HINT_LABELS: &[(&str, &str)] = &[
    ("password", "明文密码"),
    ("nt_hash", "NT 哈希"),
    ("session_key", "会话密钥"),
    ("user", "账号"),
    ("domain", "域"),
    ("stream", "TCP 流"),
];

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Mutex<Config>>,
    pub toolbox: ToolBox,
    pub jobs: JobManager,
    pub batch: BatchManager,
    pub live: LiveCapture,
    pub crack: CrackManager,
    pub ntlmcrack: NtlmCrackManager,
    pub token: String,
    pub static_dir: PathBuf,
    pub initial_pcap: String,
    pub initial_features: Vec<String>,
    pub shutdown: Arc<tokio::sync::Notify>,
    host_policy: HostPolicy,
    static_cache: Arc<StaticAssetCache>,
}

/// Host allow-list policy enforced by the WebUI middleware.
///
/// Loopback binds only accept loopback host names unless `allowed_hosts`
/// adds custom names (for local reverse proxies). Non-loopback binds accept
/// any Host by default and switch to an explicit allow-list when
/// `allowed_hosts` is configured.
#[derive(Debug, Clone)]
pub struct HostPolicy {
    loopback_bind: bool,
    allow_any: bool,
    configured: bool,
    allowed: Vec<String>,
}

impl HostPolicy {
    pub fn loopback() -> Self {
        Self::from_bind(true, "")
    }

    pub fn from_bind(loopback_bind: bool, allowed_hosts: &str) -> Self {
        let mut configured = false;
        let mut allow_any = false;
        let mut allowed = Vec::new();
        for raw in allowed_hosts.split(',') {
            let entry = raw.trim();
            if entry.is_empty() {
                continue;
            }
            configured = true;
            if entry == "*" {
                allow_any = true;
                continue;
            }
            if let Some(host) = normalize_host(entry) {
                if !allowed.iter().any(|item| item == &host) {
                    allowed.push(host);
                }
            }
        }
        Self {
            loopback_bind,
            allow_any,
            configured,
            allowed,
        }
    }

    fn allows_normalized(&self, host: &str) -> bool {
        if self.allow_any {
            return true;
        }
        if self.allowed.iter().any(|item| item == host) {
            return true;
        }
        if self.loopback_bind {
            return matches!(host, "localhost" | "127.0.0.1" | "::1");
        }
        !self.configured
    }

    pub fn allows_host(&self, raw: &str) -> bool {
        normalize_host(raw)
            .map(|host| self.allows_normalized(&host))
            .unwrap_or(false)
    }

    pub fn allows_request(&self, host: Option<&str>) -> bool {
        match host {
            None => true,
            Some(raw) => self.allows_host(raw),
        }
    }
}

fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.chars().all(|c| c.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

fn valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
}

/// Extract the normalized hostname from a `Host`-style value (`host[:port]`
/// or `[ipv6][:port]`). Returns `None` for malformed values.
fn normalize_host(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (inner, tail) = rest.split_once(']')?;
        let ip = inner.parse::<std::net::Ipv6Addr>().ok()?;
        if !tail.is_empty() {
            let port = tail.strip_prefix(':')?;
            if !valid_port(port) {
                return None;
            }
        }
        return Some(ip.to_string());
    }
    let (host, port) = match raw.split_once(':') {
        Some((host, port)) => {
            if port.contains(':') {
                return raw
                    .parse::<std::net::Ipv6Addr>()
                    .ok()
                    .map(|ip| ip.to_string());
            }
            (host, Some(port))
        }
        None => (raw, None),
    };
    if let Some(port) = port {
        if !valid_port(port) {
            return None;
        }
    }
    let host = host.trim_end_matches('.');
    if !valid_hostname(host) {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Extract the normalized hostname from an `Origin` header value.
fn origin_host(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("null") {
        return None;
    }
    let (scheme, rest) = raw.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest
        .split(|c| matches!(c, '/' | '?' | '#'))
        .next()
        .unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    normalize_host(authority)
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

fn random_hex(bytes: usize) -> String {
    let mut data = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut data);
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn find_static_dir() -> PathBuf {
    let mut candidates = Vec::new();
    if let Some(parent) = paths::assets_dir().parent() {
        candidates.push(parent.join("webui").join("static"));
    }
    candidates.push(paths::project_root().join("rust").join("webui").join("static"));
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("rust").join("webui").join("static"));
    }
    candidates.push(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("rust")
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
        .unwrap_or_else(|| PathBuf::from("rust/webui/static"))
}

impl AppState {
    pub fn new(config: Arc<Config>, toolbox: ToolBox, jobs: JobManager) -> Self {
        let config_state = Arc::new(Mutex::new((*config).clone()));
        let batch = BatchManager::new(jobs.clone());
        let live = LiveCapture::new(toolbox.clone());
        let crack = CrackManager::new(jobs.clone(), toolbox.clone(), config_state.clone());
        let ntlmcrack = NtlmCrackManager::new(jobs.clone());
        AppState {
            config: config_state,
            toolbox,
            jobs,
            batch,
            live,
            crack,
            ntlmcrack,
            token: random_token(),
            static_dir: find_static_dir(),
            initial_pcap: String::new(),
            initial_features: Vec::new(),
            shutdown: Arc::new(tokio::sync::Notify::new()),
            host_policy: HostPolicy::loopback(),
            static_cache: Arc::new(StaticAssetCache::default()),
        }
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = token.into();
        self
    }

    pub fn with_host_policy(mut self, policy: HostPolicy) -> Self {
        self.host_policy = policy;
        self
    }

    pub fn with_allowed_hosts(mut self, allowed_hosts: &str) -> Self {
        self.host_policy = HostPolicy::from_bind(self.host_policy.loopback_bind, allowed_hosts);
        self
    }

    pub fn with_initial(mut self, pcap: String, features: Vec<String>) -> Self {
        self.initial_pcap = pcap;
        self.initial_features = features;
        self
    }

    pub fn with_static_dir(mut self, dir: PathBuf) -> Self {
        self.static_dir = dir;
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

fn apply_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "x-permitted-cross-domain-policies",
        HeaderValue::from_static("none"),
    );
}

/// Reject requests whose `Host` violates the configured policy and
/// cross-site writes whose `Origin` (or `Sec-Fetch-Site`) does not match the
/// request host. Missing `Host`/`Origin` headers are allowed for HTTP/1.0 and
/// non-browser clients.
fn host_origin_rejection(policy: &HostPolicy, req: &axum::extract::Request) -> Option<Response> {
    let headers = req.headers();
    let host_raw = match headers.get(HOST) {
        None => None,
        Some(value) => match value.to_str() {
            Ok(text) => Some(text),
            Err(_) => {
                return Some(error_response(
                    StatusCode::FORBIDDEN,
                    "不允许的主机名（Host）",
                ))
            }
        },
    };
    if let Some(raw) = host_raw {
        if !policy.allows_host(raw) {
            return Some(error_response(
                StatusCode::FORBIDDEN,
                "不允许的主机名（Host）",
            ));
        }
    }
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return None;
    }
    if let Some(site) = headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
    {
        if site.trim().eq_ignore_ascii_case("cross-site") {
            return Some(error_response(StatusCode::FORBIDDEN, "跨站请求被拒绝"));
        }
    }
    let Some(origin) = headers.get(ORIGIN) else {
        return None;
    };
    let Ok(origin_raw) = origin.to_str() else {
        return Some(error_response(StatusCode::FORBIDDEN, "跨站请求被拒绝"));
    };
    let Some(origin_host) = origin_host(origin_raw) else {
        return Some(error_response(StatusCode::FORBIDDEN, "跨站请求被拒绝"));
    };
    let Some(host_host) = host_raw.and_then(normalize_host) else {
        return Some(error_response(StatusCode::FORBIDDEN, "跨站请求被拒绝"));
    };
    if origin_host != host_host {
        return Some(error_response(StatusCode::FORBIDDEN, "跨站请求被拒绝"));
    }
    None
}

/// Middleware that enforces the Host/Origin guard, baseline security headers
/// on every response (including errors, 404/405 and future routes) and
/// prevents browsers or proxies from caching API results and the
/// token-bearing index page.
async fn security_headers(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let mut response = match host_origin_rejection(&state.host_policy, &req) {
        Some(rejection) => rejection,
        None => next.run(req).await,
    };
    let headers = response.headers_mut();
    apply_security_headers(headers);
    if !headers.contains_key(CACHE_CONTROL)
        && (path.starts_with("/api/") || path == "/" || path == "/index.html")
    {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

const MIN_GZIP_JSON_BYTES: usize = 1024;

fn parse_qvalue(raw: &str) -> Option<f32> {
    let value = raw.trim().parse::<f32>().ok()?;
    if value.is_finite() && (0.0..=1.0).contains(&value) {
        Some(value)
    } else {
        None
    }
}

/// Whether the request's `Accept-Encoding` header allows a gzip response.
///
/// Missing headers are treated as "no gzip" so identity clients and tests keep
/// receiving the original bytes. `q=0` (including on `gzip` or `*`) disables
/// gzip; coding names and parameters are matched case-insensitively.
fn accepts_gzip(headers: &HeaderMap) -> bool {
    let mut explicit: Option<f32> = None;
    let mut wildcard: Option<f32> = None;
    let mut saw_header = false;
    for value in headers.get_all(ACCEPT_ENCODING) {
        let Ok(text) = value.to_str() else { continue };
        for item in text.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            saw_header = true;
            let mut parts = item.split(';');
            let coding = parts.next().unwrap_or("").trim();
            if coding.is_empty() {
                continue;
            }
            let mut q = 1.0f32;
            for param in parts {
                let param = param.trim();
                if let Some((name, value)) = param.split_once('=') {
                    if name.trim().eq_ignore_ascii_case("q") {
                        q = parse_qvalue(value).unwrap_or(0.0);
                        break;
                    }
                }
            }
            if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
                explicit = Some(explicit.map_or(q, |prev| prev.max(q)));
            } else if coding == "*" {
                wildcard = Some(wildcard.map_or(q, |prev| prev.max(q)));
            }
        }
    }
    if !saw_header {
        return false;
    }
    explicit.or(wildcard).map(|q| q > 0.0).unwrap_or(false)
}

fn gzip_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).ok()?;
    encoder.finish().ok()
}

fn media_type(content_type: &str) -> &str {
    content_type.split(';').next().unwrap_or("").trim()
}

fn is_json_content_type(content_type: &str) -> bool {
    media_type(content_type).eq_ignore_ascii_case("application/json")
}

fn is_compressible_content_type(content_type: &str) -> bool {
    let media = media_type(content_type).to_ascii_lowercase();
    media.starts_with("text/")
        || matches!(
            media.as_str(),
            "application/json"
                | "application/javascript"
                | "application/xml"
                | "application/xhtml+xml"
                | "image/svg+xml"
                | "image/x-icon"
        )
}

fn add_vary_accept_encoding(headers: &mut HeaderMap) {
    let mut tokens: Vec<String> = Vec::new();
    for value in headers.get_all(VARY) {
        let Ok(text) = value.to_str() else { continue };
        for token in text.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if token == "*" || token.eq_ignore_ascii_case("accept-encoding") {
                return;
            }
            tokens.push(token.to_string());
        }
    }
    tokens.push("Accept-Encoding".to_string());
    if let Ok(value) = HeaderValue::from_str(&tokens.join(", ")) {
        headers.insert(VARY, value);
    }
}

fn content_length_value(len: usize) -> HeaderValue {
    HeaderValue::from_str(&len.to_string()).unwrap_or_else(|_| HeaderValue::from_static("0"))
}

/// Candidate size for gzip-compressing an API JSON response, or `None` when
/// the response must stay untouched (errors, small bodies, streaming bodies,
/// non-JSON downloads and already-encoded responses).
fn large_json_candidate(response: &Response) -> Option<usize> {
    if !response.status().is_success() {
        return None;
    }
    if response.headers().contains_key(CONTENT_ENCODING) {
        return None;
    }
    let is_json = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(is_json_content_type)
        .unwrap_or(false);
    if !is_json {
        return None;
    }
    let len = response.body().size_hint().exact()?;
    let len = usize::try_from(len).ok()?;
    (len >= MIN_GZIP_JSON_BYTES).then_some(len)
}

async fn compress_api_json(req: axum::extract::Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let eligible_path = path.starts_with("/api/") && path != "/api/stream";
    let gzip_ok = eligible_path && accepts_gzip(req.headers());
    let response = next.run(req).await;
    if !eligible_path {
        return response;
    }
    let Some(expected_len) = large_json_candidate(&response) else {
        return response;
    };
    let (mut parts, body) = response.into_parts();
    add_vary_accept_encoding(&mut parts.headers);
    if !gzip_ok {
        return Response::from_parts(parts, body);
    }
    let bytes = match axum::body::to_bytes(body, expected_len).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "响应压缩失败")
        }
    };
    let compressed = match gzip_bytes(&bytes) {
        Some(compressed) if compressed.len() < bytes.len() => compressed,
        _ => return Response::from_parts(parts, Body::from(bytes)),
    };
    let compressed_len = compressed.len();
    parts
        .headers
        .insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    parts
        .headers
        .insert(CONTENT_LENGTH, content_length_value(compressed_len));
    Response::from_parts(parts, Body::from(compressed))
}

fn json_response_with(status: StatusCode, value: &Value) -> Response {
    let body = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
    let mut response = (
        status,
        [
            (CONTENT_TYPE, "application/json; charset=utf-8".to_string()),
            (CACHE_CONTROL, "no-store".to_string()),
        ],
        body,
    )
        .into_response();
    apply_security_headers(response.headers_mut());
    response
}

fn json_reply(value: Value) -> Response {
    json_response_with(StatusCode::OK, &value)
}

fn error_response(status: StatusCode, message: &str) -> Response {
    json_response_with(status, &json!({"ok": false, "error": message}))
}

fn json_bytes_reply(bytes: Vec<u8>) -> Response {
    let mut response = (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "application/json; charset=utf-8".to_string()),
            (CACHE_CONTROL, "no-store".to_string()),
        ],
        bytes,
    )
        .into_response();
    apply_security_headers(response.headers_mut());
    response
}

async fn run_blocking<F>(task: F) -> Response
where
    F: FnOnce() -> Response + Send + 'static,
{
    match tokio::task::spawn_blocking(task).await {
        Ok(response) => response,
        Err(err) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("服务器内部错误，详情见日志: {err}"),
        ),
    }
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

pub(crate) fn value_text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(other) => other.to_string(),
    }
}

fn python_str(value: &Value) -> String {
    match value {
        Value::Null => "None".into(),
        Value::Bool(flag) => {
            if *flag {
                "True".into()
            } else {
                "False".into()
            }
        }
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        other => other.to_string(),
    }
}

fn py_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().map(|v| v != 0.0).unwrap_or(false),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    }
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().map(|v| v != 0.0).unwrap_or(false),
        Some(Value::String(text)) => {
            matches!(text.trim().to_lowercase().as_str(), "1" | "true" | "yes" | "on")
        }
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    }
}

pub(crate) fn parse_int_value(value: Option<&Value>, default: i64) -> i64 {
    match value {
        Some(Value::Number(number)) => number.as_i64().unwrap_or(default),
        Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(default),
        Some(other) if !other.is_null() => other
            .to_string()
            .trim()
            .parse::<i64>()
            .unwrap_or(default),
        _ => default,
    }
}

fn parse_shards(value: Option<&Value>) -> u32 {
    let number = parse_int_value(value, 1);
    number.max(1) as u32
}

fn is_empty_value(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(text)) => text.is_empty(),
        _ => false,
    }
}

fn is_hex_id(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii_digit() || ('a'..='f').contains(&ch))
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        let ch = *byte as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~') {
            out.push(ch);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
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

fn safe_name(filename: &str) -> String {
    let base = filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(filename);
    let base = if base.is_empty() { "capture.pcap" } else { base };
    Regex::new(r"[^A-Za-z0-9._\-\u{4e00}-\u{9fff}]+")
        .map(|re| re.replace_all(base, "_").to_string())
        .unwrap_or_else(|_| base.to_string())
}

fn config_snapshot(config: &Config) -> Value {
    json!({
        "config": config.as_dict("config"),
        "paths": config.as_dict("paths"),
        "plugins": config.as_dict("plugins"),
    })
}

fn crack_settings(config: &Config) -> Value {
    let wordlist = config.get("passwddir", "config", "");
    let wordlist = if wordlist.trim().is_empty() {
        paths::default_wordlist().to_string_lossy().to_string()
    } else {
        wordlist
    };
    let workload = config.get("hashcat_workload", "config", "");
    let workload = if workload.trim().is_empty() {
        "3".to_string()
    } else {
        workload
    };
    json!({
        "wordlist": wordlist,
        "workload": workload,
        "optimized": config.get_bool("hashcat_optimized", "config", true),
        "force": config.get_bool("hashcat_force", "config", false),
        "timeout": config.get_int("hashcat_timeout", "config", 300),
        "extra": config.get("hashcat_extra", "config", ""),
    })
}

fn rule_count(config: &Config) -> i64 {
    let path = config.get("rules_file", "paths", "");
    let path = path.trim();
    if path.is_empty() {
        return 0;
    }
    webapi::load_rules(path).map(|rules| rules.len() as i64).unwrap_or(0)
}

fn themes_payload() -> Vec<Value> {
    let themes: &[(&str, &str, &[(&str, &str)])] = &[
        (
            "dark",
            "暖夜",
            &[
                ("bg", "#141312"), ("panel", "#1d1b1a"), ("panel2", "#262322"),
                ("text", "#e9e4e0"), ("muted", "#a39d98"), ("border", "#3a3532"),
                ("accent", "#e08a70"), ("accent2", "#7bd3a0"), ("danger", "#ff8a80"),
                ("warn", "#ffc07a"), ("input", "#171514"), ("log", "#100f0e"),
            ],
        ),
        (
            "light",
            "暖昼",
            &[
                ("bg", "#f7f4f1"), ("panel", "#fffdfb"), ("panel2", "#f1ece8"),
                ("text", "#221f1d"), ("muted", "#726b65"), ("border", "#ddd5cf"),
                ("accent", "#8f3d33"), ("accent2", "#2f7d52"), ("danger", "#b3261e"),
                ("warn", "#a35a00"), ("input", "#fffdfb"), ("log", "#fbf9f7"),
            ],
        ),
        (
            "pink0",
            "浅樱",
            &[
                ("bg", "#fdf4f4"), ("panel", "#fffafa"), ("panel2", "#f8e7e5"),
                ("text", "#3d2422"), ("muted", "#8f6f6a"), ("border", "#ecd0cc"),
                ("accent", "#a84a3e"), ("accent2", "#3f7d5c"), ("danger", "#b3261e"),
                ("warn", "#985300"), ("input", "#fffbfb"), ("log", "#fdf8f7"),
            ],
        ),
        (
            "pink1",
            "暮玫",
            &[
                ("bg", "#1b1618"), ("panel", "#241d20"), ("panel2", "#2e2428"),
                ("text", "#f2e5e3"), ("muted", "#b39a97"), ("border", "#48383c"),
                ("accent", "#e0897a"), ("accent2", "#7ec9b0"), ("danger", "#ff9a90"),
                ("warn", "#ffc780"), ("input", "#171214"), ("log", "#120e10"),
            ],
        ),
        (
            "pink2blue",
            "莓紫",
            &[
                ("bg", "#211a20"), ("panel", "#2b222a"), ("panel2", "#362b34"),
                ("text", "#f4e6ee"), ("muted", "#bda1b2"), ("border", "#4a3a46"),
                ("accent", "#f0a0b8"), ("accent2", "#8ad9c0"), ("danger", "#ff9aae"),
                ("warn", "#ffd08a"), ("input", "#1b151a"), ("log", "#171116"),
            ],
        ),
    ];
    themes
        .iter()
        .map(|(key, name, colors)| {
            let mut map = Map::new();
            for (color_key, color_value) in *colors {
                map.insert((*color_key).to_string(), Value::String((*color_value).to_string()));
            }
            json!({"key": key, "name": name, "colors": Value::Object(map)})
        })
        .collect()
}

const BUILTIN_TOOLS: &[(&str, &str, &str, &str, &str)] = &[
    ("cyberchef", "CyberChef", "url", "https://gchq.github.io/CyberChef/", "浏览器中打开的 CyberChef（可离线替换为本地地址）"),
    ("wireshark", "Wireshark", "tool", "wireshark", "用 Wireshark 打开当前流量包"),
    ("foremost", "Foremost", "tool", "foremost", "文件分离 / 数据雕刻"),
    ("pcapfix", "PcapFix", "tool", "pcapfix", "修复损坏的 pcap/pcapng"),
    ("etl2pcapng", "ETL2PCAPNG", "tool", "etl2pcapng", "Windows ETL 转 pcapng"),
    ("hashcat", "Hashcat", "tool", "hashcat", "离线哈希破解"),
    ("john", "John the Ripper", "tool", "john", "离线哈希破解"),
];

fn split_command(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in command.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if let Some(mark) = quote {
            if ch == mark {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            continue;
        }
        if ch.is_whitespace() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn user_tools(config: &Config) -> BTreeMap<String, Vec<String>> {
    let raw = config.get("execute_cmd", "plugins", "{}");
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) else {
        return BTreeMap::new();
    };
    let mut result = BTreeMap::new();
    for (name, spec) in map {
        match spec {
            Value::String(text) => {
                result.insert(name, split_command(&text));
            }
            Value::Array(items) => {
                result.insert(
                    name,
                    items
                        .iter()
                        .map(|item| value_text(Some(item)))
                        .collect(),
                );
            }
            _ => {}
        }
    }
    result
}

fn plugins_list(config: &Config) -> Vec<Value> {
    let mut items: Vec<Value> = BUILTIN_TOOLS
        .iter()
        .map(|(key, name, kind, target, description)| {
            json!({
                "key": key,
                "name": name,
                "kind": kind,
                "target": target,
                "description": description,
                "source": "builtin",
            })
        })
        .collect();
    for (name, command) in user_tools(config) {
        items.push(json!({
            "key": name,
            "name": name,
            "kind": "command",
            "target": command.join(" "),
            "source": "user",
            "description": "用户添加的工具",
        }));
    }
    items
}

fn plugin_add(state: &AppState, name: &str, command: &str) -> Result<Vec<Value>, String> {
    let mut config = state.config.lock();
    let mut tools = user_tools(&config);
    tools.insert(name.to_string(), split_command(command));
    let mut map = Map::new();
    for (key, value) in tools {
        map.insert(key, json!(value));
    }
    let text = serde_json::to_string(&Value::Object(map)).map_err(|err| err.to_string())?;
    config.set("execute_cmd", &text, "plugins");
    config.save();
    Ok(plugins_list(&config))
}

fn plugin_remove(state: &AppState, name: &str) -> (bool, Vec<Value>) {
    let mut config = state.config.lock();
    let mut tools = user_tools(&config);
    let ok = tools.remove(name).is_some();
    if ok {
        let mut map = Map::new();
        for (key, value) in tools {
            map.insert(key, json!(value));
        }
        let text = serde_json::to_string(&Value::Object(map)).unwrap_or_else(|_| "{}".into());
        config.set("execute_cmd", &text, "plugins");
        config.save();
    }
    let list = plugins_list(&config);
    (ok, list)
}

fn plugin_run(state: &AppState, key: &str, target: &str) -> String {
    if key == "cyberchef" || key == "cyberchef-local" {
        services::open_url("https://gchq.github.io/CyberChef/");
        return "已在浏览器中打开 CyberChef".to_string();
    }
    let config = state.config.lock().clone();
    let tools = user_tools(&config);
    let Some(command) = tools.get(key) else {
        return format!("未注册的工具: {key}");
    };
    let mut argv = command.clone();
    if !target.is_empty() {
        argv.push(target.to_string());
    }
    let (code, out) = tshark::run(&argv, 0, None, None, false, None);
    if code == 0 {
        out
    } else {
        format!("[退出码 {code}]\n{out}")
    }
}

fn global_log(level: &str, text: &str) {
    let path = paths::log_dir().join("fnet.log");
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let stamp = Local::now().format("%H:%M:%S").to_string();
    let line = format!("{stamp} {} {text}\n", level_tag(level));
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = file.write_all(line.as_bytes());
    }
}

fn global_log_tail(limit: usize) -> Vec<Value> {
    if limit == 0 {
        return Vec::new();
    }
    let path = paths::log_dir().join("fnet.log");
    let Ok(file) = fs::File::open(&path) else {
        return Vec::new();
    };
    let mut tail: VecDeque<String> = VecDeque::with_capacity(limit.min(4096));
    let mut total = 0usize;
    for line in BufReader::new(file).lines() {
        let Ok(line) = line else {
            continue;
        };
        total += 1;
        if tail.len() == limit {
            tail.pop_front();
        }
        tail.push_back(line);
    }
    let start = total - tail.len();
    let mut records = Vec::with_capacity(tail.len());
    for (offset, line) in tail.iter().enumerate() {
        let mut parts = line.splitn(3, ' ');
        let time = parts.next().unwrap_or("").to_string();
        let tag = parts.next().unwrap_or("[*]").to_string();
        let message = parts.next().unwrap_or("").to_string();
        let level = match tag.as_str() {
            "[DEBUG]" => "debug",
            "[+]" => "good",
            "[!]" => "warn",
            "[-]" => "error",
            _ => "info",
        };
        records.push(json!({
            "seq": start + offset + 1,
            "time": time,
            "level": level,
            "tag": tag,
            "text": message,
        }));
    }
    records
}

// ---------------------------------------------------------------------------
// SMB3 hints (port of fnet/smb_hints.py)
// ---------------------------------------------------------------------------

const SMB_KEY_SOURCE_LABEL: &str = "上次 SMB3 解密（smb3_keys.txt）";
const SMB_MAX_NOTES: usize = 8;
const SMB_MAX_ACCOUNTS: usize = 64;
const SMB_MAX_IDENTITY: usize = 128;
const SMB_MAX_HASH: usize = 200;
const SMB_MAX_SOURCE: usize = 200;
const SMB_MAX_PASSWORD: usize = 200;
const SMB_MAX_NOTE: usize = 400;
const SMB_NOTHING_NOTE: &str = "没有发现任何可用的 SMB3 解密线索：请先运行 NTLM 验证 / SMB 密码候选 破解 NetNTLMv2，或手动填写账号、密码与会话密钥";

/// Best-effort clipped string; structured/odd values become ``""``.
fn hint_text(value: Option<&Value>, limit: usize) -> String {
    let text = match value {
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Number(number)) => number.to_string(),
        _ => return String::new(),
    };
    text.chars().take(limit).collect()
}

fn hint_text_str(value: &str, limit: usize) -> String {
    value.trim().chars().take(limit).collect()
}

fn hint_truthy(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().map(|v| v != 0.0).unwrap_or(false),
        _ => matches!(
            hint_text(value, 16).to_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
    }
}

fn hint_digits(value: Option<&Value>) -> String {
    hint_digits_str(&hint_text(value, 40))
}

fn hint_digits_str(value: &str) -> String {
    let text: String = value.trim().chars().take(40).collect();
    if !text.is_empty() && text.chars().all(|ch| ch.is_ascii_digit()) {
        text
    } else {
        String::new()
    }
}

fn hint_hex(value: Option<&Value>, allow_64: bool) -> String {
    hint_hex_str(&hint_text(value, SMB_MAX_HASH), allow_64)
}

fn hint_hex_str(text: &str, allow_64: bool) -> String {
    let cleaned: String = text
        .trim()
        .chars()
        .filter(|ch| *ch != ' ' && *ch != ':')
        .collect::<String>()
        .to_lowercase();
    let valid = cleaned.chars().all(|ch| ch.is_ascii_hexdigit())
        && (cleaned.len() == 32 || (allow_64 && cleaned.len() == 64));
    if valid {
        cleaned
    } else {
        String::new()
    }
}

fn hint_extra(record: &Value) -> Option<&Map<String, Value>> {
    record.get("extra").and_then(Value::as_object)
}

fn hint_frame_of(record: &Value, extra: Option<&Map<String, Value>>) -> String {
    let frame = hint_digits(record.get("frame"));
    if !frame.is_empty() {
        frame
    } else {
        hint_digits(extra.and_then(|map| map.get("first_frame")))
    }
}

fn hint_source(label: &str, frame: &str) -> String {
    let label = hint_text_str(label, 160);
    let full = if !frame.is_empty() {
        format!("{label}（帧 {frame}）")
    } else {
        label
    };
    full.chars().take(SMB_MAX_SOURCE).collect()
}

fn hint_account_label(user: &str, domain: &str) -> String {
    let user = hint_text_str(user, SMB_MAX_IDENTITY);
    let domain = hint_text_str(domain, SMB_MAX_IDENTITY);
    if !domain.is_empty() && !user.is_empty() {
        format!("{domain}\\{user}")
    } else if !user.is_empty() {
        user
    } else {
        domain
    }
}

fn hint_noisy(record: &Value, extra: Option<&Map<String, Value>>) -> bool {
    if let Some(extra) = extra {
        if extra.contains_key("candidates") {
            return true;
        }
        let smb = hint_text(extra.get("smb"), 32).to_lowercase();
        if matches!(
            smb.as_str(),
            "negotiate" | "candidate" | "candidates" | "compressed"
        ) {
            return true;
        }
    }
    let summary = hint_text(record.get("summary"), 200);
    if summary.contains("SMB 协商") {
        return true;
    }
    if summary.contains("候选") && (summary.contains("密码") || summary.contains("口令")) {
        return true;
    }
    false
}

#[derive(Debug, Clone, Default)]
struct HintAccount {
    user: String,
    domain: String,
    stream: String,
    password: String,
    nt_hash: String,
    hash: String,
    mode: String,
    source: String,
    password_source: String,
    nt_source: String,
    hash_rank: u8,
}

impl HintAccount {
    fn key(&self) -> (String, String, String) {
        (
            self.user.to_uppercase(),
            self.domain.to_uppercase(),
            self.stream.clone(),
        )
    }
}

#[derive(Debug, Clone, Default)]
struct HintHash {
    user: String,
    domain: String,
    stream: String,
    value: String,
    source: String,
}

#[derive(Debug, Clone, Default)]
struct HintPassword {
    user: String,
    domain: String,
    stream: String,
    password: String,
    source: String,
}

fn hint_fill_identity(item: &mut HintAccount, user: &str, domain: &str, stream: &str) {
    if item.user.is_empty() {
        item.user = hint_text_str(user, SMB_MAX_IDENTITY);
    }
    if item.domain.is_empty() {
        item.domain = hint_text_str(domain, SMB_MAX_IDENTITY);
    }
    if item.stream.is_empty() {
        item.stream = hint_digits_str(stream);
    }
}

fn hint_split_account(account: &str, user: &str, domain: &str) -> (String, String) {
    let account = hint_text_str(account, SMB_MAX_IDENTITY);
    let mut user = hint_text_str(user, SMB_MAX_IDENTITY);
    let mut domain = hint_text_str(domain, SMB_MAX_IDENTITY);
    if user.is_empty() && !account.is_empty() {
        if let Some((head, tail)) = account.rsplit_once('\\') {
            user = tail.to_string();
            if domain.is_empty() {
                domain = head.to_string();
            }
        } else if let Some((head, tail)) = account.split_once('@') {
            user = head.to_string();
            if domain.is_empty() {
                domain = tail.to_string();
            }
        } else {
            user = account;
        }
    }
    (user, domain)
}

fn hint_get_account(
    accounts: &mut Vec<HintAccount>,
    user: &str,
    domain: &str,
    stream: &str,
    account: &str,
    capped: &mut bool,
) -> Option<usize> {
    let (user, domain) = hint_split_account(account, user, domain);
    let stream = hint_digits_str(stream);
    let key = (user.to_uppercase(), domain.to_uppercase(), stream.clone());
    for index in 0..accounts.len() {
        if accounts[index].key() == key {
            hint_fill_identity(&mut accounts[index], &user, &domain, &stream);
            return Some(index);
        }
    }
    if !user.is_empty() || !domain.is_empty() {
        let upper_user = user.to_uppercase();
        let upper_domain = domain.to_uppercase();
        for index in 0..accounts.len() {
            let same_identity = accounts[index].user.to_uppercase() == upper_user
                && accounts[index].domain.to_uppercase() == upper_domain;
            if same_identity && (accounts[index].stream.is_empty() || stream.is_empty()) {
                hint_fill_identity(&mut accounts[index], &user, &domain, &stream);
                return Some(index);
            }
        }
    }
    if accounts.len() >= SMB_MAX_ACCOUNTS {
        *capped = true;
        return None;
    }
    let mut item = HintAccount::default();
    hint_fill_identity(&mut item, &user, &domain, &stream);
    accounts.push(item);
    Some(accounts.len() - 1)
}

fn hint_match_account(
    accounts: &[HintAccount],
    user: &str,
    domain: &str,
    stream: &str,
) -> Option<usize> {
    let user = hint_text_str(user, SMB_MAX_IDENTITY).to_uppercase();
    let domain = hint_text_str(domain, SMB_MAX_IDENTITY).to_uppercase();
    let stream = hint_digits_str(stream);
    if user.is_empty() && domain.is_empty() {
        return None;
    }
    let pool: Vec<usize> = if !stream.is_empty() {
        let selected: Vec<usize> = accounts
            .iter()
            .enumerate()
            .filter(|(_, item)| item.stream == stream)
            .map(|(index, _)| index)
            .collect();
        if selected.is_empty() {
            return None;
        }
        selected
    } else {
        (0..accounts.len()).collect()
    };
    for &index in &pool {
        let item = &accounts[index];
        if !user.is_empty()
            && !domain.is_empty()
            && item.user.to_uppercase() == user
            && item.domain.to_uppercase() == domain
        {
            return Some(index);
        }
    }
    for &index in &pool {
        let item = &accounts[index];
        if !user.is_empty() && domain.is_empty() && item.user.to_uppercase() == user {
            return Some(index);
        }
        if !domain.is_empty() && user.is_empty() && item.domain.to_uppercase() == domain {
            return Some(index);
        }
    }
    None
}

fn hint_attach_hash(
    item: &mut HintAccount,
    extra: Option<&Map<String, Value>>,
    record: &Value,
    bare: &mut Vec<HintHash>,
    rank: u8,
) {
    let frame = hint_frame_of(record, extra);
    let line = hint_text(extra.and_then(|map| map.get("hash")), SMB_MAX_HASH);
    if !line.is_empty() && line.contains(':') && (item.hash.is_empty() || rank > item.hash_rank)
    {
        item.hash = line.clone();
        let mode = hint_text(extra.and_then(|map| map.get("mode")), 32);
        item.mode = if mode.is_empty() {
            "5600".to_string()
        } else {
            mode
        };
        item.hash_rank = rank;
    }
    let bare_line = if line.contains(':') { "" } else { line.as_str() };
    let mut value = hint_hex(extra.and_then(|map| map.get("nt_hash")), false);
    if value.is_empty() {
        value = hint_hex_str(bare_line, false);
    }
    if value.is_empty() {
        return;
    }
    if item.nt_hash.is_empty() {
        item.nt_hash = value.clone();
        item.nt_source = hint_source("SMB 账号发现", &frame);
    }
    if bare.len() < SMB_MAX_ACCOUNTS {
        bare.push(HintHash {
            user: item.user.clone(),
            domain: item.domain.clone(),
            stream: String::new(),
            value,
            source: item.nt_source.clone(),
        });
    }
}

fn hint_same_identity(a_user: &str, a_domain: &str, b_user: &str, b_domain: &str) -> bool {
    if a_user.is_empty() && a_domain.is_empty() && b_user.is_empty() && b_domain.is_empty() {
        return false;
    }
    if !a_user.is_empty() || !b_user.is_empty() {
        if a_user.to_uppercase() != b_user.to_uppercase() {
            return false;
        }
    }
    if !a_domain.is_empty() || !b_domain.is_empty() {
        if a_domain.to_uppercase() != b_domain.to_uppercase() {
            return false;
        }
    }
    true
}

fn hint_stream_sort_key(value: &str) -> (i64, String) {
    if !value.is_empty() && value.chars().all(|ch| ch.is_ascii_digit()) {
        match value.parse::<i64>() {
            Ok(number) => (number, value.to_string()),
            Err(_) => (i64::MAX, value.to_string()),
        }
    } else {
        (1_000_000_000, value.to_string())
    }
}

fn hint_final_accounts(mut accounts: Vec<HintAccount>) -> Vec<HintAccount> {
    accounts.sort_by(|a, b| {
        (
            hint_stream_sort_key(&a.stream),
            a.user.as_str(),
            a.domain.as_str(),
        )
            .cmp(&(
                hint_stream_sort_key(&b.stream),
                b.user.as_str(),
                b.domain.as_str(),
            ))
    });
    let mut ordered: Vec<HintAccount> = Vec::new();
    let mut seen: Vec<(String, String, String)> = Vec::new();
    for item in accounts {
        let key = item.key();
        if let Some(position) = seen.iter().position(|existing| *existing == key) {
            let keep = &mut ordered[position];
            if keep.user.is_empty() {
                keep.user = item.user;
            }
            if keep.domain.is_empty() {
                keep.domain = item.domain;
            }
            if keep.stream.is_empty() {
                keep.stream = item.stream;
            }
            if keep.password.is_empty() {
                keep.password = item.password;
            }
            if keep.nt_hash.is_empty() {
                keep.nt_hash = item.nt_hash;
            }
            if keep.hash.is_empty() {
                keep.hash = item.hash;
            }
            if keep.mode.is_empty() {
                keep.mode = item.mode;
            }
            if keep.source.is_empty() {
                keep.source = item.source;
            }
        } else {
            seen.push(key);
            ordered.push(item);
        }
        if ordered.len() >= SMB_MAX_ACCOUNTS {
            break;
        }
    }
    ordered
}

fn hint_collect(
    findings: &[Value],
    stream: &str,
    cracked: &[Value],
    saved_keys: &[smb3::KeyRecord],
) -> Value {
    let mut accounts: Vec<HintAccount> = Vec::new();
    let mut encrypted: Vec<String> = Vec::new();
    let mut encrypted_frame: BTreeMap<String, String> = BTreeMap::new();
    let mut hashes: Vec<HintHash> = Vec::new();
    let mut passwords: Vec<HintPassword> = Vec::new();
    let mut extra_notes: Vec<String> = Vec::new();
    let mut capped = false;

    for record in findings {
        let extra = hint_extra(record);
        let protocol = hint_text(extra.and_then(|map| map.get("protocol")), 32).to_lowercase();
        if (protocol != "smb2" && protocol != "ntlm") || hint_noisy(record, extra) {
            continue;
        }
        let stream_id = hint_digits(extra.and_then(|map| map.get("stream")));
        let frame = hint_frame_of(record, extra);
        let user = hint_text(extra.and_then(|map| map.get("user")), SMB_MAX_IDENTITY);
        let domain = hint_text(extra.and_then(|map| map.get("domain")), SMB_MAX_IDENTITY);
        let account = hint_text(extra.and_then(|map| map.get("account")), SMB_MAX_IDENTITY);
        let smb = hint_text(extra.and_then(|map| map.get("smb")), 32).to_lowercase();
        if smb == "encrypted" {
            if !stream_id.is_empty() && !encrypted.contains(&stream_id) {
                encrypted.push(stream_id.clone());
                encrypted_frame.insert(stream_id.clone(), frame.clone());
            }
            if user.is_empty() && domain.is_empty() && account.is_empty() {
                continue;
            }
            if let Some(index) = hint_get_account(
                &mut accounts,
                &user,
                &domain,
                &stream_id,
                &account,
                &mut capped,
            ) {
                if accounts[index].source.is_empty() {
                    accounts[index].source = hint_source("SMB3 加密流量", &frame);
                }
                hint_attach_hash(&mut accounts[index], extra, record, &mut hashes, 1);
            }
            continue;
        }
        if user.is_empty() && domain.is_empty() && account.is_empty() {
            continue;
        }
        if let Some(index) = hint_get_account(
            &mut accounts,
            &user,
            &domain,
            &stream_id,
            &account,
            &mut capped,
        ) {
            if accounts[index].source.is_empty() {
                let kind = hint_text(record.get("kind"), 32).to_lowercase();
                let label = if protocol == "ntlm" {
                    "NTLM HASH提取"
                } else if kind == "hash" {
                    "SMB NetNTLMv2 哈希"
                } else {
                    "SMB NTLM 认证"
                };
                accounts[index].source = hint_source(label, &frame);
            }
            hint_attach_hash(
                &mut accounts[index],
                extra,
                record,
                &mut hashes,
                if protocol == "ntlm" { 3 } else { 2 },
            );
        }
    }

    for record in findings {
        let extra = hint_extra(record);
        if hint_noisy(record, extra) {
            continue;
        }
        let password = hint_text(
            extra.and_then(|map| map.get("password")),
            SMB_MAX_PASSWORD,
        );
        if password.is_empty() {
            continue;
        }
        let kind = hint_text(extra.and_then(|map| map.get("kind")), 32).to_lowercase();
        let protocol = hint_text(extra.and_then(|map| map.get("protocol")), 32).to_lowercase();
        if kind == "ntlm-password" || hint_truthy(extra.and_then(|map| map.get("verified"))) {
            let (user, domain) = hint_split_account(
                &hint_text(
                    extra.and_then(|map| map.get("account")),
                    SMB_MAX_IDENTITY,
                ),
                &hint_text(extra.and_then(|map| map.get("user")), SMB_MAX_IDENTITY),
                &hint_text(extra.and_then(|map| map.get("domain")), SMB_MAX_IDENTITY),
            );
            passwords.push(HintPassword {
                user,
                domain,
                stream: hint_digits(extra.and_then(|map| map.get("stream"))),
                password,
                source: "NTLM 破解命中".to_string(),
            });
        } else if protocol == "smb3" {
            passwords.push(HintPassword {
                user: String::new(),
                domain: String::new(),
                stream: String::new(),
                password,
                source: "SMB3 智能串联解密成功".to_string(),
            });
        }
    }

    for item in cracked {
        if !item.is_object() {
            continue;
        }
        let password = hint_text(item.get("password"), SMB_MAX_PASSWORD);
        if password.is_empty() {
            continue;
        }
        let source = {
            let text = hint_text(item.get("source"), SMB_MAX_SOURCE);
            if text.is_empty() {
                "破解任务结果".to_string()
            } else {
                text
            }
        };
        let (user, domain) = hint_split_account(
            &hint_text(item.get("account"), SMB_MAX_IDENTITY),
            &hint_text(item.get("user"), SMB_MAX_IDENTITY),
            &hint_text(item.get("domain"), SMB_MAX_IDENTITY),
        );
        let stream_id = hint_digits(item.get("stream"));
        passwords.push(HintPassword {
            user: user.clone(),
            domain: domain.clone(),
            stream: stream_id.clone(),
            password,
            source: source.clone(),
        });
        let mut value = hint_hex(item.get("nt_hash"), false);
        if value.is_empty() {
            value = hint_hex(item.get("hash"), false);
        }
        if !value.is_empty() {
            hashes.push(HintHash {
                user,
                domain,
                stream: stream_id,
                value,
                source,
            });
        }
    }

    for item in &passwords {
        let mut target = hint_match_account(&accounts, &item.user, &item.domain, &item.stream);
        if target.is_none()
            && accounts.len() == 1
            && (item.stream.is_empty() || item.stream == accounts[0].stream)
        {
            target = Some(0);
        }
        if target.is_none() && !item.stream.is_empty() {
            let scoped: Vec<usize> = accounts
                .iter()
                .enumerate()
                .filter(|(_, account)| account.stream == item.stream)
                .map(|(index, _)| index)
                .collect();
            if scoped.len() == 1 {
                target = Some(scoped[0]);
            } else if scoped.len() > 1 {
                extra_notes.push(format!(
                    "TCP 流 {} 上有多个账号，{} 无法确定归属，已忽略以免串号",
                    item.stream, item.source
                ));
                continue;
            }
        }
        if target.is_none() {
            if !item.user.is_empty() || !item.domain.is_empty() || !item.stream.is_empty() {
                target = hint_get_account(
                    &mut accounts,
                    &item.user,
                    &item.domain,
                    &item.stream,
                    "",
                    &mut capped,
                );
                if let Some(index) = target {
                    if accounts[index].source.is_empty() {
                        accounts[index].source = item.source.clone();
                    }
                }
            } else if accounts.is_empty() {
                target = hint_get_account(&mut accounts, "", "", "", "", &mut capped);
                if let Some(index) = target {
                    accounts[index].source = item.source.clone();
                }
            } else {
                extra_notes.push(format!(
                    "{} 没有账号/流信息，现有 {} 个候选账号，已忽略以免串号",
                    item.source,
                    accounts.len()
                ));
                continue;
            }
        }
        if let Some(index) = target {
            if accounts[index].password.is_empty() {
                accounts[index].password = item.password.clone();
                accounts[index].password_source = item.source.clone();
            }
        }
    }

    for item in &hashes {
        let mut target = hint_match_account(&accounts, &item.user, &item.domain, &item.stream);
        if target.is_none() && accounts.len() == 1 {
            target = Some(0);
        }
        if let Some(index) = target {
            if accounts[index].nt_hash.is_empty() {
                accounts[index].nt_hash = item.value.clone();
                accounts[index].nt_source = if item.source.is_empty() {
                    "SMB 账号发现".to_string()
                } else {
                    item.source.clone()
                };
            }
        }
    }

    if capped {
        extra_notes.push(format!(
            "候选账号超过 {SMB_MAX_ACCOUNTS} 条，仅保留前 {SMB_MAX_ACCOUNTS} 条"
        ));
    }
    let accounts = hint_final_accounts(accounts);
    hint_select(
        accounts,
        &encrypted,
        &encrypted_frame,
        &hashes,
        &passwords,
        stream,
        saved_keys,
        &extra_notes,
    )
}

#[allow(clippy::too_many_arguments)]
fn hint_select(
    accounts: Vec<HintAccount>,
    encrypted: &[String],
    encrypted_frame: &BTreeMap<String, String>,
    hashes: &[HintHash],
    passwords: &[HintPassword],
    stream: &str,
    saved_keys: &[smb3::KeyRecord],
    extra_notes: &[String],
) -> Value {
    let mut h = Map::new();
    let mut s = Map::new();
    for field in SMB_HINT_FIELDS {
        h.insert((*field).to_string(), Value::String(String::new()));
        s.insert((*field).to_string(), Value::String(String::new()));
    }
    let requested = hint_digits_str(stream);
    let mut ordered_streams: Vec<String> = encrypted.to_vec();
    ordered_streams.sort_by(|a, b| hint_stream_sort_key(a).cmp(&hint_stream_sort_key(b)));
    ordered_streams.dedup();
    let mut extra_notes: Vec<String> = extra_notes.to_vec();
    let mut chosen_stream = requested.clone();
    let mut stream_source = if requested.is_empty() {
        String::new()
    } else {
        "用户指定的 TCP 流".to_string()
    };
    if chosen_stream.is_empty() {
        for item in &ordered_streams {
            if accounts.iter().any(|account| account.stream == *item) {
                chosen_stream = item.clone();
                break;
            }
        }
        if chosen_stream.is_empty() && !ordered_streams.is_empty() {
            chosen_stream = ordered_streams[0].clone();
        }
        if !chosen_stream.is_empty() {
            stream_source = hint_source(
                "SMB3 加密流量",
                encrypted_frame
                    .get(&chosen_stream)
                    .map(String::as_str)
                    .unwrap_or(""),
            );
        }
        if ordered_streams.len() > 1 {
            let chosen = if !chosen_stream.is_empty() {
                chosen_stream.clone()
            } else {
                ordered_streams[0].clone()
            };
            extra_notes.push(format!(
                "发现 {} 条 SMB3 加密流（{}），默认选择流 {chosen}；可用 stream 参数指定其它流",
                ordered_streams.len(),
                ordered_streams.join(", ")
            ));
        }
    }

    let mut account_index: Option<usize> = None;
    if !chosen_stream.is_empty() {
        account_index = accounts
            .iter()
            .position(|item| item.stream == chosen_stream);
    }
    if account_index.is_none() && requested.is_empty() {
        for item in &ordered_streams {
            if let Some(index) = accounts.iter().position(|entry| entry.stream == *item) {
                account_index = Some(index);
                break;
            }
        }
    }
    if account_index.is_none() && !accounts.is_empty() {
        account_index = Some(0);
    }

    if let Some(index) = account_index {
        let account = &accounts[index];
        if !account.user.is_empty() || !account.domain.is_empty() {
            h.insert("user".into(), Value::String(account.user.clone()));
            h.insert("domain".into(), Value::String(account.domain.clone()));
            let source = if account.source.is_empty() {
                "SMB NTLM 认证".to_string()
            } else {
                account.source.clone()
            };
            s.insert("user".into(), Value::String(source.clone()));
            s.insert("domain".into(), Value::String(source));
        }
    }
    if !chosen_stream.is_empty() {
        h.insert("stream".into(), Value::String(chosen_stream.clone()));
        let source = if stream_source.is_empty() {
            "SMB3 加密流量".to_string()
        } else {
            stream_source.clone()
        };
        s.insert("stream".into(), Value::String(source));
    }

    let mut password = String::new();
    let mut password_source = String::new();
    if let Some(index) = account_index {
        if !accounts[index].password.is_empty() {
            password = accounts[index].password.clone();
            password_source = if accounts[index].password_source.is_empty() {
                "SMB 凭据结果".to_string()
            } else {
                accounts[index].password_source.clone()
            };
        }
    }
    if password.is_empty() {
        for item in passwords {
            if let Some(index) = account_index {
                let account = &accounts[index];
                if !hint_same_identity(
                    &item.user,
                    &item.domain,
                    &account.user,
                    &account.domain,
                ) {
                    continue;
                }
                if !item.stream.is_empty()
                    && !account.stream.is_empty()
                    && item.stream != account.stream
                {
                    continue;
                }
            }
            if !item.password.is_empty() {
                password = item.password.clone();
                password_source = item.source.clone();
                break;
            }
        }
    }
    if !password.is_empty() {
        h.insert("password".into(), Value::String(password));
        s.insert("password".into(), Value::String(password_source));
    }

    let mut nt_hash = String::new();
    let mut nt_source = String::new();
    if let Some(index) = account_index {
        if !accounts[index].nt_hash.is_empty() {
            nt_hash = accounts[index].nt_hash.clone();
            nt_source = if accounts[index].nt_source.is_empty() {
                "SMB 账号发现".to_string()
            } else {
                accounts[index].nt_source.clone()
            };
        }
    }
    if nt_hash.is_empty() {
        for item in hashes {
            if let Some(index) = account_index {
                let account = &accounts[index];
                if !hint_same_identity(
                    &item.user,
                    &item.domain,
                    &account.user,
                    &account.domain,
                ) {
                    continue;
                }
            }
            if !item.value.is_empty() {
                nt_hash = item.value.clone();
                nt_source = if item.source.is_empty() {
                    "SMB 账号发现".to_string()
                } else {
                    item.source.clone()
                };
                break;
            }
        }
    }
    if !nt_hash.is_empty() {
        h.insert("nt_hash".into(), Value::String(nt_hash));
        s.insert("nt_hash".into(), Value::String(nt_source));
    }

    let mut valid: Vec<(&smb3::KeyRecord, String)> = Vec::new();
    for item in saved_keys {
        let clipped = hint_text_str(&item.session_key, SMB_MAX_HASH);
        let value = hint_hex_str(&clipped, true);
        if !value.is_empty() {
            valid.push((item, value));
        }
    }
    let mut picked: Option<String> = None;
    if !valid.is_empty() {
        if !chosen_stream.is_empty() {
            let matching: Vec<usize> = valid
                .iter()
                .enumerate()
                .filter(|(_, (item, _))| hint_digits_str(&item.stream) == chosen_stream)
                .map(|(index, _)| index)
                .collect();
            if !matching.is_empty() {
                picked = Some(valid[matching[0]].1.clone());
            } else if valid.len() == 1 {
                picked = Some(valid[0].1.clone());
            } else {
                extra_notes.push(format!(
                    "有 {} 个会话密钥但都不属于 TCP 流 {chosen_stream}，已忽略以免用错密钥",
                    valid.len()
                ));
            }
        } else if valid.len() == 1 {
            picked = Some(valid[0].1.clone());
        } else {
            let streams: std::collections::HashSet<String> = valid
                .iter()
                .map(|(item, _)| hint_digits_str(&item.stream))
                .collect();
            if streams.len() == 1 {
                picked = Some(valid[0].1.clone());
            } else {
                extra_notes.push(format!(
                    "发现 {} 个会话密钥且无法确定对应 TCP 流，已忽略",
                    valid.len()
                ));
            }
        }
    }
    if let Some(value) = picked {
        h.insert("session_key".into(), Value::String(value));
        s.insert(
            "session_key".into(),
            Value::String(SMB_KEY_SOURCE_LABEL.to_string()),
        );
    }

    let get = |map: &Map<String, Value>, key: &str| -> String {
        map.get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let mut notes: Vec<String> = Vec::new();
    if !get(&h, "password").is_empty() {
        notes.push(format!(
            "明文密码 {} 来自 {}",
            get(&h, "password"),
            get(&s, "password")
        ));
    }
    if !get(&h, "nt_hash").is_empty() {
        notes.push(format!(
            "NT 哈希 {} 来自 {}",
            get(&h, "nt_hash"),
            get(&s, "nt_hash")
        ));
    }
    if !get(&h, "session_key").is_empty() {
        notes.push(format!("会话密钥来自 {}", get(&s, "session_key")));
    }
    if !get(&h, "user").is_empty() || !get(&h, "domain").is_empty() {
        let label = hint_account_label(&get(&h, "user"), &get(&h, "domain"));
        notes.push(format!("账号 {label} 来自 {}", get(&s, "user")));
    }
    if !get(&h, "domain").is_empty() {
        notes.push(format!("域 {} 来自 {}", get(&h, "domain"), get(&s, "domain")));
    }
    if !get(&h, "stream").is_empty() {
        notes.push(format!(
            "TCP 流 {} 来自 {}",
            get(&h, "stream"),
            get(&s, "stream")
        ));
    }
    let any_hint = SMB_HINT_FIELDS.iter().any(|field| !get(&h, field).is_empty());
    if !any_hint {
        notes.push(SMB_NOTHING_NOTE.to_string());
    } else if get(&h, "password").is_empty()
        && accounts.iter().any(|item| !item.hash.is_empty())
    {
        notes.push(
            "只找到 NetNTLMv2 抓哈希，先用 NTLM 验证 / hashcat -m 5600 破解成明文密码再来解密"
                .to_string(),
        );
    }
    for extra in &extra_notes {
        let text = hint_text_str(extra, SMB_MAX_NOTE);
        if !text.is_empty() && !notes.contains(&text) {
            notes.push(text);
        }
    }
    notes.truncate(SMB_MAX_NOTES);

    let accounts_json: Vec<Value> = accounts
        .iter()
        .map(|item| {
            json!({
                "user": item.user,
                "domain": item.domain,
                "stream": item.stream,
                "password": item.password,
                "nt_hash": item.nt_hash,
                "hash": item.hash,
                "mode": item.mode,
                "source": item.source,
            })
        })
        .collect();
    json!({
        "hints": Value::Object(h),
        "sources": Value::Object(s),
        "accounts": accounts_json,
        "notes": notes,
    })
}

fn smb_hints_for_job(
    jobs: &JobManager,
    job_id: &str,
    stream: &str,
    cracked: &[Value],
) -> Value {
    let findings: Vec<Value> = jobs
        .findings_snapshot(job_id)
        .map(|items| items.iter().map(findings::to_json).collect())
        .unwrap_or_default();
    let saved_keys = jobs
        .output_dir_for(job_id)
        .map(|dir| smb3::read_keys_file(&dir.join(smb3::KEYS_FILE_NAME)))
        .unwrap_or_default();
    hint_collect(&findings, stream, cracked, &saved_keys)
}

// ---------------------------------------------------------------------------
// Static / index
// ---------------------------------------------------------------------------

async fn health() -> Response {
    json_reply(json!({"ok": true, "version": VERSION}))
}

async fn maintenance_usage(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let state = state.clone();
    run_blocking(move || {
        let usage = state.jobs.maintenance_usage();
        let mut payload = usage.as_object().cloned().unwrap_or_default();
        payload.insert("ok".into(), Value::Bool(true));
        payload.insert("usage".into(), usage);
        json_reply(Value::Object(payload))
    })
    .await
}

async fn maintenance_clean(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let Some(targets_value) = data.get("targets") else {
        return error_response(StatusCode::BAD_REQUEST, "targets 必须是非空数组");
    };
    let Some(items) = targets_value.as_array() else {
        return error_response(StatusCode::BAD_REQUEST, "targets 必须是非空数组");
    };
    if items.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "targets 不能为空");
    }
    let mut targets = Vec::with_capacity(items.len());
    for item in items {
        let Some(target) = item.as_str() else {
            return error_response(StatusCode::BAD_REQUEST, "targets 必须是字符串数组");
        };
        targets.push(target.to_string());
    }
    let state = state.clone();
    run_blocking(move || match state.jobs.clean_maintenance(&targets) {
        Ok(result) => json_reply(json!({
            "ok": true,
            "cleaned": {
                "targets": result.targets,
                "bytes_freed": result.bytes_freed,
                "jobs_deleted": result.jobs_deleted,
                "files_deleted": result.files_deleted,
                "files_skipped_recent": result.files_skipped_recent,
            },
            "usage": result.usage,
        })),
        Err(MaintenanceError::Invalid(message)) => {
            error_response(StatusCode::BAD_REQUEST, &message)
        }
        Err(MaintenanceError::Conflict(message)) => {
            error_response(StatusCode::CONFLICT, &message)
        }
    })
    .await
}

async fn index(State(state): State<AppState>, headers: HeaderMap) -> Response {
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
    let csp = format!(
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'nonce-{nonce}'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
    );
    let html_bytes = html.into_bytes();
    let compressed = if accepts_gzip(&headers) {
        gzip_bytes(&html_bytes).filter(|body| body.len() < html_bytes.len())
    } else {
        None
    };
    let encoded = compressed.is_some();
    let body = compressed.unwrap_or(html_bytes);
    let body_len = body.len();
    let mut response = (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (CACHE_CONTROL, "no-store".to_string()),
            (HeaderName::from_static("content-security-policy"), csp),
        ],
        body,
    )
        .into_response();
    let response_headers = response.headers_mut();
    add_vary_accept_encoding(response_headers);
    if encoded {
        response_headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        response_headers.insert(CONTENT_LENGTH, content_length_value(body_len));
    }
    apply_security_headers(response_headers);
    response
}

async fn favicon(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(target) = resolve_static_target(&state.static_dir, "favicon.ico") else {
        return error_response(StatusCode::NOT_FOUND, "未找到");
    };
    match serve_static_asset(&state.static_cache, &headers, &target, "image/x-icon") {
        Some(response) => response,
        None => error_response(StatusCode::NOT_FOUND, "未找到"),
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
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("wasm") => "application/wasm",
        Some("map") => "application/json",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        _ => "application/octet-stream",
    }
}

fn etag_for(bytes: &[u8]) -> String {
    format!("\"{}\"", hex::encode(Md5::digest(bytes)))
}

fn etag_for_gzip(identity_etag: &str) -> String {
    match identity_etag.strip_suffix('"') {
        Some(prefix) => format!("{prefix}-gzip\""),
        None => format!("{identity_etag}-gzip"),
    }
}

fn etag_matches(header: Option<&HeaderValue>, etag: &str) -> bool {
    let Some(value) = header.and_then(|value| value.to_str().ok()) else {
        return false;
    };
    value.split(',').any(|candidate| {
        let candidate = candidate.trim();
        candidate == "*" || candidate == etag || candidate.strip_prefix("W/") == Some(etag)
    })
}

const STATIC_CACHE_MAX_ENTRIES: usize = 32;
const STATIC_CACHE_MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
struct AssetMeta {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl AssetMeta {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                len: metadata.len(),
                modified: metadata.modified().ok(),
                dev: metadata.dev(),
                ino: metadata.ino(),
                ctime: metadata.ctime(),
                ctime_nsec: metadata.ctime_nsec(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: metadata.len(),
                modified: metadata.modified().ok(),
            }
        }
    }
}

struct AssetEncoding {
    bytes: Bytes,
    etag: String,
}

#[derive(Clone)]
enum GzipState {
    NotComputed,
    NotBeneficial,
    Ready(Arc<AssetEncoding>),
}

impl GzipState {
    fn byte_len(&self) -> usize {
        match self {
            GzipState::Ready(encoding) => encoding.bytes.len(),
            GzipState::NotComputed | GzipState::NotBeneficial => 0,
        }
    }
}

#[derive(Clone)]
struct CachedAsset {
    meta: AssetMeta,
    compressible: bool,
    identity: Arc<AssetEncoding>,
    gzip: GzipState,
    last_used: u64,
}

impl CachedAsset {
    fn byte_size(&self) -> usize {
        self.identity.bytes.len().saturating_add(self.gzip.byte_len())
    }
}

struct StaticAssetCacheState {
    entries: HashMap<PathBuf, CachedAsset>,
    total_bytes: usize,
    clock: u64,
}

/// Bounded in-memory cache for static assets.
///
/// Entries are validated against file metadata on every request and only
/// re-read/re-compressed when the file changes. Lock critical sections only
/// touch metadata and `Bytes` handles; file reads and gzip compression run
/// outside the lock.
struct StaticAssetCache {
    state: Mutex<StaticAssetCacheState>,
    max_entries: usize,
    max_bytes: usize,
}

impl Default for StaticAssetCache {
    fn default() -> Self {
        Self::new(STATIC_CACHE_MAX_ENTRIES, STATIC_CACHE_MAX_BYTES)
    }
}

impl StaticAssetCache {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            state: Mutex::new(StaticAssetCacheState {
                entries: HashMap::new(),
                total_bytes: 0,
                clock: 0,
            }),
            max_entries,
            max_bytes,
        }
    }

    fn lookup(&self, path: &Path, meta: &AssetMeta) -> Option<CachedAsset> {
        let mut state = self.state.lock();
        state.clock = state.clock.wrapping_add(1);
        let now = state.clock;
        let entry = state.entries.get_mut(path)?;
        if entry.meta != *meta {
            return None;
        }
        entry.last_used = now;
        Some(entry.clone())
    }

    fn insert(&self, path: PathBuf, mut asset: CachedAsset) {
        let incoming = asset.byte_size();
        let mut state = self.state.lock();
        if let Some(removed) = state.entries.remove(&path) {
            state.total_bytes = state.total_bytes.saturating_sub(removed.byte_size());
        }
        if self.max_entries == 0 || self.max_bytes == 0 || incoming > self.max_bytes {
            return;
        }
        while !state.entries.is_empty()
            && (state.entries.len() + 1 > self.max_entries
                || state.total_bytes.saturating_add(incoming) > self.max_bytes)
        {
            let Some(oldest) = state
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(path, _)| path.clone())
            else {
                break;
            };
            if let Some(removed) = state.entries.remove(&oldest) {
                state.total_bytes = state.total_bytes.saturating_sub(removed.byte_size());
            }
        }
        state.clock = state.clock.wrapping_add(1);
        asset.last_used = state.clock;
        state.total_bytes = state.total_bytes.saturating_add(incoming);
        state.entries.insert(path, asset);
    }

    fn set_gzip(&self, path: &Path, meta: &AssetMeta, gzip: GzipState) {
        let mut state = self.state.lock();
        let Some(existing) = state.entries.get(path) else {
            return;
        };
        if existing.meta != *meta {
            return;
        }
        let old_gzip_bytes = existing.gzip.byte_len();
        let new_gzip_bytes = gzip.byte_len();
        if state
            .total_bytes
            .saturating_sub(old_gzip_bytes)
            .saturating_add(new_gzip_bytes)
            > self.max_bytes
        {
            loop {
                let needed = state
                    .total_bytes
                    .saturating_sub(old_gzip_bytes)
                    .saturating_add(new_gzip_bytes);
                if needed <= self.max_bytes {
                    break;
                }
                let Some(oldest) = state
                    .entries
                    .iter()
                    .filter(|(candidate, _)| candidate.as_path() != path)
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(candidate, _)| candidate.clone())
                else {
                    break;
                };
                if let Some(removed) = state.entries.remove(&oldest) {
                    state.total_bytes = state.total_bytes.saturating_sub(removed.byte_size());
                }
            }
        }
        let new_total = state
            .total_bytes
            .saturating_sub(old_gzip_bytes)
            .saturating_add(new_gzip_bytes);
        if new_total > self.max_bytes {
            return;
        }
        let Some(entry) = state.entries.get_mut(path) else {
            return;
        };
        if entry.meta != *meta {
            return;
        }
        entry.gzip = gzip;
        state.total_bytes = new_total;
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.state.lock().entries.len()
    }

    #[cfg(test)]
    fn total_bytes(&self) -> usize {
        self.state.lock().total_bytes
    }
}

fn gzip_state_for(bytes: &[u8], identity_etag: &str, compressible: bool) -> GzipState {
    if !compressible {
        return GzipState::NotBeneficial;
    }
    match gzip_bytes(bytes) {
        Some(compressed) if compressed.len() < bytes.len() => {
            GzipState::Ready(Arc::new(AssetEncoding {
                bytes: Bytes::from(compressed),
                etag: etag_for_gzip(identity_etag),
            }))
        }
        _ => GzipState::NotBeneficial,
    }
}

fn read_stable_file(path: &Path) -> Option<(Vec<u8>, AssetMeta, bool)> {
    for _ in 0..3 {
        let before = fs::metadata(path).ok()?;
        if !before.is_file() {
            return None;
        }
        let before_meta = AssetMeta::from_metadata(&before);
        let bytes = fs::read(path).ok()?;
        let after = fs::metadata(path).ok()?;
        if !after.is_file() {
            return None;
        }
        let meta = AssetMeta::from_metadata(&after);
        if meta == before_meta {
            return Some((bytes, meta, true));
        }
    }
    let before = fs::metadata(path).ok()?;
    if !before.is_file() {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let after = fs::metadata(path).ok()?;
    if !after.is_file() {
        return None;
    }
    Some((bytes, AssetMeta::from_metadata(&after), false))
}

fn resolve_static_target(static_dir: &Path, relative: &str) -> Option<PathBuf> {
    let base = static_dir.canonicalize().ok()?;
    let target = base.join(relative).canonicalize().ok()?;
    target.starts_with(&base).then_some(target)
}

fn serve_static_asset(
    cache: &StaticAssetCache,
    request_headers: &HeaderMap,
    target: &Path,
    content_type: &str,
) -> Option<Response> {
    let metadata = fs::metadata(target).ok()?;
    if !metadata.is_file() {
        return None;
    }
    let meta = AssetMeta::from_metadata(&metadata);
    let compressible = is_compressible_content_type(content_type);
    let wants_gzip = compressible && accepts_gzip(request_headers);
    let mut asset = match cache.lookup(target, &meta) {
        Some(asset) => asset,
        None => {
            let (bytes, meta, stable) = read_stable_file(target)?;
            let identity_etag = etag_for(&bytes);
            let identity = Arc::new(AssetEncoding {
                bytes: Bytes::from(bytes),
                etag: identity_etag.clone(),
            });
            let gzip = if wants_gzip {
                gzip_state_for(&identity.bytes, &identity_etag, compressible)
            } else if compressible {
                GzipState::NotComputed
            } else {
                GzipState::NotBeneficial
            };
            let asset = CachedAsset {
                meta,
                compressible,
                identity,
                gzip,
                last_used: 0,
            };
            if stable {
                cache.insert(target.to_path_buf(), asset.clone());
            }
            asset
        }
    };
    if wants_gzip && asset.compressible && matches!(asset.gzip, GzipState::NotComputed) {
        let gzip = gzip_state_for(
            &asset.identity.bytes,
            &asset.identity.etag,
            asset.compressible,
        );
        cache.set_gzip(target, &asset.meta, gzip.clone());
        asset.gzip = gzip;
    }
    let selected_gzip = if wants_gzip && asset.compressible {
        match &asset.gzip {
            GzipState::Ready(gzip) => Some(gzip.clone()),
            _ => None,
        }
    } else {
        None
    };
    match selected_gzip {
        Some(gzip) => Some(cached_asset_response(
            request_headers,
            content_type,
            compressible,
            true,
            &gzip,
        )),
        None => Some(cached_asset_response(
            request_headers,
            content_type,
            compressible,
            false,
            &asset.identity,
        )),
    }
}

/// Serve a static asset with `Cache-Control: no-cache` plus a strong ETag so
/// browsers always revalidate (hot updates apply immediately) while unchanged
/// files are answered with `304 Not Modified`.
///
/// Compressible assets are gzip-encoded when the client allows it and gzip
/// actually shrinks the payload. The gzip representation gets a distinct
/// `-gzip` ETag plus `Vary: Accept-Encoding` so caches never mix encodings.
fn cached_asset_response(
    request_headers: &HeaderMap,
    content_type: &str,
    compressible: bool,
    encoded: bool,
    body: &AssetEncoding,
) -> Response {
    let etag = body.etag.as_str();
    if etag_matches(request_headers.get(IF_NONE_MATCH), etag) {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        headers.insert(
            ETAG,
            HeaderValue::from_str(etag).unwrap_or_else(|_| HeaderValue::from_static("\"0\"")),
        );
        if compressible {
            add_vary_accept_encoding(headers);
        }
        apply_security_headers(headers);
        return response;
    }
    let body_len = body.bytes.len();
    let mut response = (
        StatusCode::OK,
        [
            (CONTENT_TYPE, content_type.to_string()),
            (CACHE_CONTROL, "no-cache".to_string()),
            (ETAG, etag.to_string()),
        ],
        body.bytes.clone(),
    )
        .into_response();
    let headers = response.headers_mut();
    if compressible {
        add_vary_accept_encoding(headers);
    }
    if encoded {
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        headers.insert(CONTENT_LENGTH, content_length_value(body_len));
    }
    apply_security_headers(headers);
    response
}

async fn static_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(relative): AxumPath<String>,
) -> Response {
    let decoded = percent_decode(&relative);
    let Some(target) = resolve_static_target(&state.static_dir, &decoded) else {
        return error_response(StatusCode::NOT_FOUND, "未找到");
    };
    match serve_static_asset(
        &state.static_cache,
        &headers,
        &target,
        content_type_for(&target),
    ) {
        Some(response) => response,
        None => error_response(StatusCode::NOT_FOUND, "未找到"),
    }
}

// ---------------------------------------------------------------------------
// Meta / config
// ---------------------------------------------------------------------------

fn sample_catalogue() -> Vec<Value> {
    let samples_dir = paths::assets_dir().join("samples");
    let entries: [(&str, &str, &str, &str, &str, &str, &str, &[&str]); 2] = [
        (
            "pcap",
            "pcap",
            "示例抓包：HTTP NTLM 认证",
            "Sample capture: HTTP NTLM authentication",
            "包含 HTTP Basic/NTLM 认证流量的抓包，可体验关键字检测、HTTP 数据提取与 NTLM 哈希提取。",
            "Capture with HTTP Basic/NTLM authentication traffic; try keyword scan, HTTP extraction and NTLM hash extraction.",
            "http_ntlm.pcap",
            &["checkBox_10", "checkBox_30", "checkBox_39"],
        ),
        (
            "log",
            "log",
            "示例日志：SSH 爆破与可疑命令",
            "Sample log: SSH brute force and suspicious commands",
            "包含多次 SSH 失败登录、一次成功登录、sudo 与可疑命令的认证日志，可体验日志概览、实体统计、异常检测、IOC 提取与高危命令识别。",
            "Auth log with repeated SSH failures, a successful login, sudo and suspicious commands; try log overview, entity stats, anomaly detection, IOC extraction and risky-command tracing.",
            "auth_sample.log",
            &["checkBox_61", "checkBox_62", "checkBox_63", "checkBox_64", "checkBox_65"],
        ),
    ];
    entries
        .into_iter()
        .map(|(id, kind, title, title_en, description, description_en, file, features)| {
            let path = samples_dir.join(file);
            json!({
                "id": id,
                "kind": kind,
                "title": title,
                "title_en": title_en,
                "description": description,
                "description_en": description_en,
                "path": path.to_string_lossy(),
                "available": path.is_file(),
                "features": features,
            })
        })
        .collect()
}

async fn meta(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let config = state.config.lock().clone();
    let features: Vec<Value> = FEATURES.iter().map(registry::feature_dict).collect();
    let categories: Vec<Value> = CATEGORIES.iter().map(registry::category_dict).collect();
    let presets: Vec<Value> = registry::PRESETS
        .iter()
        .map(registry::preset_dict)
        .collect();
    let mut tools = Map::new();
    for (key, _) in TOOL_NAMES {
        let path = state.toolbox.path(key);
        tools.insert(
            key.to_string(),
            json!({"available": path.is_some(), "path": path}),
        );
    }
    let tshark_available = state.toolbox.path("tshark").is_some();
    let hashcat_available = state.toolbox.path("hashcat").is_some();
    let default_sections: Vec<&str> = DEFAULT_SECTIONS.to_vec();
    let theme = config.get("theme", "config", "");
    let language = config.get("language", "config", "");
    json_reply(json!({
        "app": APP_DISPLAY_NAME,
        "version": VERSION,
        "token": state.token,
        "features": features,
        "categories": categories,
        "presets": presets,
        "themes": themes_payload(),
        "theme": if theme.is_empty() { "dark".to_string() } else { theme },
        "language": if language.is_empty() { "zh".to_string() } else { language },
        "tools": tools,
        "samples": sample_catalogue(),
        "plugins": plugins_list(&config),
        "rules": {
            "file": config.get("rules_file", "paths", ""),
            "count": rule_count(&config),
        },
        "live": {"available": tshark_available},
        "paths": {
            "user": paths::user_dir().to_string_lossy(),
            "logs": paths::log_dir().to_string_lossy(),
            "cache": paths::cache_dir().to_string_lossy(),
            "wordlist": paths::default_wordlist().to_string_lossy(),
        },
        "config": config_snapshot(&config),
        "recent": config.recent_files(),
        "report": {
            "sections": report::section_catalogue(),
            "default_sections": default_sections,
        },
        "findings": {"kinds": findings::kind_catalogue()},
        "crack": {
            "available": hashcat_available,
            "settings": crack_settings(&config),
        },
        "smb": {"available": tshark_available, "hints": true},
        "initial": {
            "pcap": state.initial_pcap,
            "features": state.initial_features,
        },
    }))
}

async fn config_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let config = state.config.lock().clone();
    let snapshot = config_snapshot(&config);
    let mut payload = Map::new();
    payload.insert("ok".into(), Value::Bool(true));
    if let Value::Object(map) = snapshot {
        for (key, value) in map {
            payload.insert(key, value);
        }
    }
    json_reply(Value::Object(payload))
}

// ---------------------------------------------------------------------------
// Jobs / history / log
// ---------------------------------------------------------------------------

async fn jobs_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    run_blocking(move || json_reply(json!({"ok": true, "jobs": state.jobs.list_dicts()}))).await
}

async fn history_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    run_blocking(move || json_reply(json!({"ok": true, "jobs": state.jobs.history(100)}))).await
}

async fn history_detail_route(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    AxumPath(job_id): AxumPath<String>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    if !is_hex_id(&job_id) {
        return error_response(StatusCode::NOT_FOUND, "未找到");
    }
    run_blocking(move || {
        let Some(detail) = state.jobs.history_detail(&job_id) else {
            return error_response(StatusCode::NOT_FOUND, "任务历史不存在");
        };
        let mut payload = Map::new();
        payload.insert("ok".into(), Value::Bool(true));
        if let Value::Object(map) = detail {
            for (key, value) in map {
                payload.insert(key, value);
            }
        }
        json_reply(Value::Object(payload))
    })
    .await
}

fn job_payload(state: &AppState, job_id: &str, cursor: u64) -> Response {
    let Some(job) = state.jobs.get(job_id) else {
        return error_response(StatusCode::NOT_FOUND, "任务不存在");
    };
    let (status, job_dict, last_seq, logs_bytes) = {
        let guard = job.lock();
        let page = services::job_log_page(
            &guard.log,
            &services::JobLogQuery {
                since: cursor,
                limit: None,
                level: None,
                query: None,
            },
        );
        let logs_bytes = serde_json::to_vec(&page.records).unwrap_or_else(|_| b"[]".to_vec());
        (
            guard.status.clone(),
            guard.as_dict(),
            page.log_seq,
            logs_bytes,
        )
    };
    let artifacts = if matches!(status.as_str(), "done" | "error" | "cancelled") {
        state.jobs.artifacts_json(&job)
    } else {
        Vec::new()
    };
    let job_text = serde_json::to_string(&job_dict).unwrap_or_else(|_| "{}".to_string());
    let artifacts_text = serde_json::to_string(&artifacts).unwrap_or_else(|_| "[]".to_string());
    let mut body = Vec::with_capacity(logs_bytes.len() + job_text.len() + artifacts_text.len() + 64);
    body.extend_from_slice(b"{\"ok\":true,\"job\":");
    body.extend_from_slice(job_text.as_bytes());
    body.extend_from_slice(b",\"logs\":");
    body.extend_from_slice(&logs_bytes);
    body.extend_from_slice(b",\"cursor\":");
    body.extend_from_slice(last_seq.to_string().as_bytes());
    body.extend_from_slice(b",\"artifacts\":");
    body.extend_from_slice(artifacts_text.as_bytes());
    body.push(b'}');
    json_bytes_reply(body)
}

async fn job_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    AxumPath(job_id): AxumPath<String>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    if !is_hex_id(&job_id) {
        return error_response(StatusCode::NOT_FOUND, "未找到");
    }
    let cursor = query
        .get("cursor")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0);
    run_blocking(move || job_payload(&state, &job_id, cursor)).await
}

async fn log_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    if let Some(job_id) = query.get("job").filter(|value| !value.is_empty()).cloned() {
        let cursor = query
            .get("cursor")
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(0);
        return run_blocking(move || job_payload(&state, &job_id, cursor)).await;
    }
    let limit = query
        .get("limit")
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(300);
    run_blocking(move || json_reply(json!({"ok": true, "logs": global_log_tail(limit)}))).await
}

// ---------------------------------------------------------------------------
// Downloads / findings / report / packet
// ---------------------------------------------------------------------------

fn header_value_or(value: &str, fallback: &'static str) -> HeaderValue {
    value
        .parse::<HeaderValue>()
        .unwrap_or_else(|_| HeaderValue::from_static(fallback))
}

fn file_download_response(bytes: Vec<u8>, filename: &str, content_type: &str, inline: bool) -> Response {
    let disposition = if inline { "inline" } else { "attachment" };
    let encoded = percent_encode(filename);
    let mut response = (
        StatusCode::OK,
        [
            (CONTENT_TYPE, content_type.to_string()),
            (
                CONTENT_DISPOSITION,
                format!("{disposition}; filename*=UTF-8''{encoded}"),
            ),
            (CACHE_CONTROL, "no-store".to_string()),
        ],
        bytes,
    )
        .into_response();
    apply_security_headers(response.headers_mut());
    response
}

/// Stream a file to the client in 64 KiB chunks so large downloads never
/// buffer the whole file in memory.
fn stream_file_response(path: PathBuf, filename: &str, content_type: &str, inline: bool) -> Response {
    let length = match fs::metadata(&path) {
        Ok(meta) if meta.is_file() => meta.len(),
        _ => return error_response(StatusCode::NOT_FOUND, "文件不存在"),
    };
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(8);
    tokio::task::spawn_blocking(move || {
        let mut file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(err) => {
                let _ = tx.blocking_send(Err(err));
                return;
            }
        };
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    let chunk = axum::body::Bytes::copy_from_slice(&buffer[..count]);
                    if tx.blocking_send(Ok(chunk)).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.blocking_send(Err(err));
                    break;
                }
            }
        }
    });
    let stream = futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx));
    let disposition = if inline { "inline" } else { "attachment" };
    let encoded = percent_encode(filename);
    let mut response = Response::new(Body::from_stream(stream));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        header_value_or(content_type, "application/octet-stream"),
    );
    headers.insert(
        CONTENT_DISPOSITION,
        header_value_or(
            &format!("{disposition}; filename*=UTF-8''{encoded}"),
            "attachment",
        ),
    );
    headers.insert(
        CONTENT_LENGTH,
        header_value_or(&length.to_string(), "0"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_security_headers(headers);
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
    let task = tokio::task::spawn_blocking(move || -> Result<(PathBuf, String), Response> {
        let job = match state.jobs.get(&job_id) {
            Some(job) => job,
            None => match state.jobs.load_from_history(&job_id) {
                Some(job) => job,
                None => return Err(error_response(StatusCode::NOT_FOUND, "任务不存在")),
            },
        };
        let target = if relative.is_empty() {
            match state.jobs.zip_artifacts(&job) {
                Ok(path) => path,
                Err(err) => {
                    return Err(error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &err,
                    ))
                }
            }
        } else {
            let output = job.lock().output_dir.clone();
            match services::resolve_artifact_path(&output, &relative) {
                Ok(path) => path,
                Err(services::ArtifactPathError::MissingDir) => {
                    return Err(error_response(StatusCode::NOT_FOUND, "任务不存在"));
                }
                Err(_) => {
                    return Err(error_response(StatusCode::NOT_FOUND, "文件不存在"));
                }
            }
        };
        let name = target
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "download".into());
        Ok((target, name))
    })
    .await;
    match task {
        Ok(Ok((path, name))) => {
            stream_file_response(path, &name, "application/octet-stream", false)
        }
        Ok(Err(response)) => response,
        Err(err) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("服务器内部错误，详情见日志: {err}"),
        ),
    }
}

fn safe_limit(value: Option<&String>, default: usize, maximum: usize) -> usize {
    let Some(text) = value else {
        return default;
    };
    match text.trim().parse::<i64>() {
        Ok(number) => number.clamp(1, maximum as i64) as usize,
        Err(_) => default,
    }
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
        .map(|value| value.trim().to_lowercase())
        .unwrap_or_else(|| "json".into());
    if format == "csv" {
        return run_blocking(move || {
            let Some((filename, content, _count)) = state.jobs.findings_csv(&job_id) else {
                return error_response(StatusCode::NOT_FOUND, "任务不存在");
            };
            file_download_response(
                content.into_bytes(),
                &filename,
                "text/csv; charset=utf-8",
                false,
            )
        })
        .await;
    }
    let limit = safe_limit(query.get("limit"), 5000, 50_000);
    let q = query.get("q").cloned().unwrap_or_default();
    let kind = query.get("kind").cloned().unwrap_or_default();
    let level = query.get("level").cloned().unwrap_or_default();
    run_blocking(move || {
        let notes = webapi::load_annotations_shared(&state.jobs, &job_id);
        let Some(bytes) = state.jobs.findings_json_bytes(
            &job_id,
            &q,
            &kind,
            &level,
            limit,
            notes.as_deref(),
        ) else {
            return error_response(StatusCode::NOT_FOUND, "任务不存在");
        };
        json_bytes_reply(bytes)
    })
    .await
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
        .cloned()
        .unwrap_or_else(|| "html".to_string());
    let sections = query
        .get("sections")
        .cloned()
        .filter(|text| !text.is_empty());
    let inline = query
        .get("inline")
        .map(|value| matches!(value.to_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    run_blocking(move || {
        let Some(rendered) =
            webapi::render_report(&state.jobs, &job_id, &format, sections.as_deref())
        else {
            return error_response(StatusCode::NOT_FOUND, "任务不存在");
        };
        let mut response = file_download_response(
            rendered.content.as_bytes().to_vec(),
            &rendered.filename,
            &rendered.content_type,
            inline,
        );
        if rendered.content_type.starts_with("text/html") {
            response.headers_mut().insert(
                "content-security-policy",
                HeaderValue::from_static(
                    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'",
                ),
            );
        }
        response
    })
    .await
}

async fn packet_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let job_id = query.get("job").cloned().unwrap_or_default();
    let Some(frame) = services::clamp_frame_str(query.get("frame").map(String::as_str).unwrap_or("")) else {
        return error_response(StatusCode::BAD_REQUEST, "帧号无效");
    };
    let context = services::clamp_context_str(
        query.get("context").map(String::as_str).unwrap_or(""),
        2,
        20,
    );
    let format = query
        .get("format")
        .map(|value| value.trim().to_lowercase())
        .unwrap_or_else(|| "json".into());
    run_blocking(move || {
        let Some(pcap) = state.jobs.pcap_for(&job_id).filter(|path| !path.is_empty()) else {
            return error_response(StatusCode::NOT_FOUND, "任务不存在或流量包已被删除");
        };
        if format == "pcap" {
            let Some(output) = state.jobs.output_dir_for(&job_id) else {
                return error_response(StatusCode::NOT_FOUND, "任务输出目录不存在");
            };
            let name = format!("frame-{frame}-ctx{context}.pcapng");
            let target = output.join("frames").join(&name);
            let result = services::extract_frames(
                &pcap,
                Some(&json!(frame)),
                &state.toolbox,
                &target,
                Some(&json!(context)),
            );
            if result.get("ok").and_then(Value::as_bool) != Some(true) {
                let message = result
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or("片段导出失败");
                return error_response(StatusCode::BAD_REQUEST, message);
            }
            let path = result
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            return match fs::read(&path) {
                Ok(bytes) => file_download_response(
                    bytes,
                    &name,
                    "application/vnd.tcpdump.pcap",
                    false,
                ),
                Err(_) => error_response(StatusCode::NOT_FOUND, "片段导出失败"),
            };
        }
        let detail = services::frame_detail(
            &pcap,
            Some(&json!(frame)),
            &state.toolbox,
            Some(&json!(context)),
        );
        if detail.get("ok").and_then(Value::as_bool) != Some(true) {
            let message = detail
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("无法读取数据包");
            return error_response(StatusCode::NOT_FOUND, message);
        }
        let mut payload = Map::new();
        payload.insert("ok".into(), Value::Bool(true));
        payload.insert("job".into(), Value::String(job_id));
        if let Value::Object(map) = detail {
            for (key, value) in map {
                payload.insert(key, value);
            }
        }
        json_reply(Value::Object(payload))
    })
    .await
}

async fn stream_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let job_id = query.get("job").cloned().unwrap_or_default();
    let Some(frame) = services::clamp_frame_str(query.get("frame").map(String::as_str).unwrap_or("")) else {
        return error_response(StatusCode::BAD_REQUEST, "帧号无效");
    };
    let format = query
        .get("format")
        .map(|value| value.trim().to_lowercase())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "ascii".into());
    if format != "ascii" && format != "raw" {
        return error_response(StatusCode::BAD_REQUEST, "format 仅支持 ascii 或 raw");
    }
    run_blocking(move || {
        let Some(pcap) = state.jobs.pcap_for(&job_id).filter(|path| !path.is_empty()) else {
            return error_response(StatusCode::NOT_FOUND, "任务不存在或流量包已被删除");
        };
        if !Path::new(&pcap).is_file() {
            return error_response(StatusCode::NOT_FOUND, "任务不存在或流量包已被删除");
        }
        let result = services::follow_stream(&pcap, frame, &state.toolbox, &format);
        if result.get("ok").and_then(Value::as_bool) != Some(true) {
            let message = result
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("读取流失败");
            let status = if result.get("reason").and_then(Value::as_str) == Some("frame_not_found") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            return error_response(status, message);
        }
        json_reply(json!({
            "ok": true,
            "job": job_id,
            "frame": frame,
            "protocol": result.get("protocol").cloned().unwrap_or(Value::Null),
            "stream": result.get("stream").cloned().unwrap_or(Value::Null),
            "format": result.get("format").cloned().unwrap_or(Value::Null),
            "encoding": result.get("encoding").cloned().unwrap_or(Value::Null),
            "text": result.get("text").and_then(Value::as_str).unwrap_or(""),
            "truncated": result.get("truncated").and_then(Value::as_bool).unwrap_or(false),
            "bytes": result.get("bytes").and_then(Value::as_u64).unwrap_or(0),
            "limit": result.get("limit").and_then(Value::as_u64).unwrap_or(services::MAX_FOLLOW_BYTES as u64),
        }))
    })
    .await
}

// ---------------------------------------------------------------------------
// Compare / batch / topology / annotations
// ---------------------------------------------------------------------------


async fn compare_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let format = query
        .get("format")
        .map(|value| value.trim().to_lowercase())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "json".into());
    if !matches!(format.as_str(), "json" | "csv" | "html" | "markdown") {
        return error_response(
            StatusCode::BAD_REQUEST,
            "format 仅支持 json、csv、html 或 markdown",
        );
    }
    let base = query.get("base").cloned().unwrap_or_default();
    let target = query.get("target").cloned().unwrap_or_default();
    if base.is_empty() || target.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "需要 base 和 target 任务 ID");
    }
    run_blocking(move || {
        let Some(result) = state.jobs.compare(&base, &target, MAX_FINDINGS) else {
            return error_response(StatusCode::NOT_FOUND, "任务不存在");
        };
        match format.as_str() {
            "csv" => {
                let content = compare_csv(&result);
                let filename = format!("fnet-compare-{base}-{target}.csv");
                file_download_response(
                    content.into_bytes(),
                    &filename,
                    "text/csv; charset=utf-8",
                    false,
                )
            }
            "html" => {
                let content = compare_html(&result);
                let filename = format!("fnet-compare-{base}-{target}.html");
                let mut response = file_download_response(
                    content.into_bytes(),
                    &filename,
                    "text/html; charset=utf-8",
                    false,
                );
                response.headers_mut().insert(
                    "content-security-policy",
                    HeaderValue::from_static(COMPARE_HTML_CSP),
                );
                response
            }
            "markdown" => {
                let content = compare_markdown(&result);
                let filename = format!("fnet-compare-{base}-{target}.md");
                file_download_response(
                    content.into_bytes(),
                    &filename,
                    "text/markdown; charset=utf-8",
                    false,
                )
            }
            _ => json_reply(compare_json(&result)),
        }
    })
    .await
}

async fn batch_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    json_reply(json!({"ok": true, "summary": state.batch.batch_summary()}))
}

async fn batch_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let raw = query.get("jobs").cloned().unwrap_or_default();
    let ids: Vec<String> = raw
        .split(',')
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect();
    let format = query.get("format").cloned().unwrap_or_else(|| "md".into());
    let sections = query
        .get("sections")
        .cloned()
        .filter(|text| !text.is_empty());
    run_blocking(move || {
        let Some(result) =
            webapi::merged_report(&state.jobs, &ids, &format, sections.as_deref())
        else {
            return error_response(StatusCode::NOT_FOUND, "没有可用于合并报告的任务");
        };
        let content = result["content"].as_str().unwrap_or("").to_string();
        let filename = result["filename"].as_str().unwrap_or("report.md").to_string();
        let content_type = result["content_type"]
            .as_str()
            .unwrap_or("text/markdown; charset=utf-8")
            .to_string();
        let mut response = file_download_response(
            content.into_bytes(),
            &filename,
            &content_type,
            false,
        );
        if content_type.starts_with("text/html") {
            response.headers_mut().insert(
                "content-security-policy",
                HeaderValue::from_static(
                    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'",
                ),
            );
        }
        response
    })
    .await
}

async fn topology_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let job_id = query.get("job").cloned().unwrap_or_default();
    run_blocking(move || {
        let Some(pcap) = state.jobs.pcap_for(&job_id).filter(|path| !path.is_empty()) else {
            return error_response(StatusCode::NOT_FOUND, "任务不存在或流量包已被删除");
        };
        let result = services::network_topology(&pcap, &state.toolbox);
        if result.get("ok").and_then(Value::as_bool) != Some(true) {
            let message = result
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("拓扑统计失败");
            return error_response(StatusCode::BAD_REQUEST, message);
        }
        json_reply(json!({
            "ok": true,
            "job": job_id,
            "nodes": result.get("nodes").cloned().unwrap_or_else(|| json!([])),
            "links": result.get("links").cloned().unwrap_or_else(|| json!([])),
            "text": result.get("text").and_then(Value::as_str).unwrap_or(""),
        }))
    })
    .await
}

async fn annotations_info(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let job_id = query.get("job").cloned().unwrap_or_default();
    run_blocking(move || {
        let Some(notes) = webapi::load_annotations(&state.jobs, &job_id) else {
            return error_response(StatusCode::NOT_FOUND, "任务不存在");
        };
        json_reply(json!({"ok": true, "job": job_id, "annotations": Value::Object(notes)}))
    })
    .await
}

// ---------------------------------------------------------------------------
// Rules / capture / crack / smb / log
// ---------------------------------------------------------------------------

async fn rules_info(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    run_blocking(move || {
        let config = state.config.lock().clone();
        let path = config.get("rules_file", "paths", "");
        let path = path.trim().to_string();
        let mut info = Map::new();
        info.insert("file".into(), Value::String(path.clone()));
        info.insert("count".into(), json!(0));
        info.insert("names".into(), json!([]));
        info.insert("error".into(), Value::String(String::new()));
        if !path.is_empty() {
            match webapi::load_rules(&path) {
                Ok(rules) => {
                    info.insert("count".into(), json!(rules.len()));
                    info.insert("names".into(), json!(webapi::rule_names(&rules, 100)));
                }
                Err(err) => {
                    info.insert("error".into(), Value::String(err));
                }
            }
        }
        let mut payload = Map::new();
        payload.insert("ok".into(), Value::Bool(true));
        for (key, value) in info {
            payload.insert(key, value);
        }
        json_reply(Value::Object(payload))
    })
    .await
}

async fn capture_interfaces(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    run_blocking(move || json_reply(json!({"ok": true, "interfaces": state.live.interfaces()}))).await
}

async fn capture_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    run_blocking(move || json_reply(json!({"ok": true, "capture": state.live.status()}))).await
}

async fn crack_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let task_id = query.get("id").cloned().unwrap_or_default();
    if task_id.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "缺少破解任务 id");
    }
    let Some(task) = state.crack.get(&task_id) else {
        return error_response(StatusCode::NOT_FOUND, "破解任务不存在");
    };
    json_reply(json!({"ok": true, "task": task}))
}

async fn ntlmcrack_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let task_id = query.get("id").cloned().unwrap_or_default();
    if task_id.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "缺少 NTLM 破解任务 id");
    }
    let Some(task) = state.ntlmcrack.get(&task_id) else {
        return error_response(StatusCode::NOT_FOUND, "NTLM 破解任务不存在");
    };
    json_reply(json!({"ok": true, "task": task}))
}

async fn smb_hints(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let job_id = query
        .get("job")
        .map(|value| value.trim().to_string())
        .unwrap_or_default();
    let stream = query
        .get("stream")
        .map(|value| value.trim().to_string())
        .unwrap_or_default();
    if job_id.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "缺少任务 ID");
    }
    run_blocking(move || {
        if state.jobs.findings_for(&job_id, "", "", "", 1).is_none() {
            return error_response(StatusCode::NOT_FOUND, "任务不存在");
        }
        let mut cracked = state.crack.passwords_for(&job_id);
        cracked.extend(state.ntlmcrack.passwords_for(&job_id));
        let hints = smb_hints_for_job(&state.jobs, &job_id, &stream, &cracked);
        json_reply(json!({
            "ok": true,
            "job": job_id,
            "stream": stream,
            "cracked": cracked,
            "hints": hints.get("hints").cloned().unwrap_or_else(|| json!({})),
            "sources": hints.get("sources").cloned().unwrap_or_else(|| json!({})),
            "accounts": hints.get("accounts").cloned().unwrap_or_else(|| json!([])),
            "notes": hints.get("notes").cloned().unwrap_or_else(|| json!([])),
        }))
    })
    .await
}

// ---------------------------------------------------------------------------
// JSON body helper
// ---------------------------------------------------------------------------

async fn read_json_body(headers: &HeaderMap, body: Body) -> Result<Map<String, Value>, Response> {
    if let Some(length) = headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
    {
        if length > MAX_JSON as u64 {
            return Err(error_response(StatusCode::PAYLOAD_TOO_LARGE, "请求体过大"));
        }
    }
    let bytes = match axum::body::to_bytes(body, MAX_JSON + 1).await {
        Ok(bytes) => bytes,
        Err(_) => return Err(error_response(StatusCode::PAYLOAD_TOO_LARGE, "请求体过大")),
    };
    if bytes.len() > MAX_JSON {
        return Err(error_response(StatusCode::PAYLOAD_TOO_LARGE, "请求体过大"));
    }
    if bytes.is_empty() {
        return Ok(Map::new());
    }
    let data: Value = match serde_json::from_slice(&bytes) {
        Ok(data) => data,
        Err(err) => {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                &format!("JSON 解析失败: {err}"),
            ))
        }
    };
    match data {
        Value::Object(map) => Ok(map),
        _ => Err(error_response(StatusCode::BAD_REQUEST, "JSON 必须是对象")),
    }
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

fn config_default_params(config: &Config, params: &mut Map<String, Value>) {
    let defaults: &[(&str, &str, &str)] = &[
        ("wordlist", "config", "passwddir"),
        ("tls_keylog", "paths", "tls_keylog"),
        ("tls_private_key", "paths", "tls_private_key"),
        ("tls_key_passphrase", "paths", "tls_key_passphrase"),
        ("cobaltstrike_keys", "paths", "cobaltstrike_keys"),
        ("rdp_private_key", "paths", "rdp_private_key"),
        ("rules", "paths", "rules_file"),
        ("sql_success", "config", "sql_success"),
    ];
    for (param, section, key) in defaults {
        let value = config.get(key, section, "");
        params
            .entry((*param).to_string())
            .or_insert_with(|| Value::String(value));
    }
}

// ---------------------------------------------------------------------------
// POST handlers
// ---------------------------------------------------------------------------

async fn analyze(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let state = state.clone();
    run_blocking(move || analyze_blocking(&state, &data)).await
}

fn analyze_blocking(state: &AppState, data: &Map<String, Value>) -> Response {
    let pcap = value_text(data.get("pcap")).trim().to_string();
    let features_raw = if py_truthy(data.get("features")) {
        data.get("features")
    } else {
        data.get("checkboxes")
    };
    let handlers_raw = data.get("handlers");
    let params_raw = data.get("params");
    if let Some(value) = features_raw {
        if py_truthy(Some(value)) && !value.is_array() {
            return error_response(StatusCode::BAD_REQUEST, "features 必须是数组，params 必须是对象");
        }
    }
    if let Some(value) = handlers_raw {
        if py_truthy(Some(value)) && !value.is_array() {
            return error_response(StatusCode::BAD_REQUEST, "features 必须是数组，params 必须是对象");
        }
    }
    let mut params = match params_raw {
        Some(Value::Object(map)) if py_truthy(params_raw) => map.clone(),
        Some(value) if py_truthy(Some(value)) => {
            return error_response(StatusCode::BAD_REQUEST, "features 必须是数组，params 必须是对象")
        }
        _ => Map::new(),
    };
    let mut selection = string_list(features_raw);
    selection.extend(string_list(handlers_raw));
    if selection.is_empty() {
        let kind = fnet_core::logfile::classify_input(&pcap).unwrap_or("pcap");
        selection = registry::default_features_for(kind)
            .into_iter()
            .map(str::to_string)
            .collect();
    }
    let shards = parse_shards(data.get("shards"));
    let config = state.config.lock().clone();
    config_default_params(&config, &mut params);
    match state.jobs.submit(&pcap, &selection, params, shards) {
        Ok(job) => {
            let (job_id, feature_count) = {
                let guard = job.lock();
                (guard.id.clone(), guard.features.len())
            };
            {
                let mut config = state.config.lock();
                config.add_recent(&pcap);
                config.save();
            }
            let name = Path::new(&pcap)
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_else(|| pcap.clone());
            global_log("info", &format!("新任务 {job_id}: {name} / {feature_count} 个功能"));
            json_reply(json!({"ok": true, "job": job.lock().as_dict()}))
        }
        Err(err) => {
            let message = match err {
                JobError::NotFound(text) | JobError::Invalid(text) | JobError::Io(text) => text,
            };
            error_response(StatusCode::BAD_REQUEST, &message)
        }
    }
}

async fn batch_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let state = state.clone();
    run_blocking(move || batch_submit_blocking(&state, &data)).await
}

fn batch_submit_blocking(state: &AppState, data: &Map<String, Value>) -> Response {
    let pcaps = match data.get("pcaps") {
        Some(Value::Array(items)) if !items.is_empty() => items.clone(),
        _ => return error_response(StatusCode::BAD_REQUEST, "pcaps 必须是非空数组"),
    };
    if pcaps.len() > 50 {
        return error_response(StatusCode::BAD_REQUEST, "一次最多提交 50 个文件");
    }
    let mut paths: Vec<String> = Vec::new();
    for item in &pcaps {
        let Some(text) = item.as_str() else {
            return error_response(StatusCode::BAD_REQUEST, "pcaps 中只能包含路径字符串");
        };
        if text.trim().is_empty() {
            return error_response(StatusCode::BAD_REQUEST, "pcaps 中只能包含路径字符串");
        }
        paths.push(text.trim().to_string());
    }
    let features_raw = if py_truthy(data.get("features")) {
        data.get("features")
    } else {
        data.get("checkboxes")
    };
    let handlers_raw = data.get("handlers");
    let params_raw = data.get("params");
    if let Some(value) = features_raw {
        if py_truthy(Some(value)) && !value.is_array() {
            return error_response(StatusCode::BAD_REQUEST, "features 必须是数组，params 必须是对象");
        }
    }
    if let Some(value) = handlers_raw {
        if py_truthy(Some(value)) && !value.is_array() {
            return error_response(StatusCode::BAD_REQUEST, "handlers 必须是数组");
        }
    }
    let mut params = match params_raw {
        Some(Value::Object(map)) if py_truthy(params_raw) => map.clone(),
        Some(value) if py_truthy(Some(value)) => {
            return error_response(StatusCode::BAD_REQUEST, "features 必须是数组，params 必须是对象")
        }
        _ => Map::new(),
    };
    let mut selection = string_list(features_raw);
    selection.extend(string_list(handlers_raw));
    if selection.is_empty() {
        let mut kinds: Vec<&'static str> = pcaps
            .iter()
            .filter_map(|item| {
                item.as_str()
                    .and_then(|text| fnet_core::logfile::classify_input(text))
                    .or(Some("pcap"))
            })
            .collect();
        kinds.sort_unstable();
        kinds.dedup();
        for kind in kinds {
            for checkbox in registry::default_features_for(kind) {
                if !selection.iter().any(|item| item == checkbox) {
                    selection.push(checkbox.to_string());
                }
            }
        }
    }
    let concurrency = data.get("concurrency").cloned().unwrap_or_else(|| json!(1));
    let shards = parse_shards(data.get("shards"));
    let config = state.config.lock().clone();
    config_default_params(&config, &mut params);
    match state
        .batch
        .submit_batch(&paths, &selection, params, Some(&concurrency), shards)
    {
        Ok(jobs) => {
            {
                let mut config = state.config.lock();
                for path in &paths {
                    config.add_recent(path);
                }
                config.save();
            }
            let dicts: Vec<Value> = jobs.iter().map(|job| job.lock().as_dict()).collect();
            let names: Vec<String> = paths
                .iter()
                .map(|path| {
                    Path::new(path)
                        .file_name()
                        .map(|name| name.to_string_lossy().to_string())
                        .unwrap_or_else(|| path.clone())
                })
                .collect();
            global_log(
                "info",
                &format!("新批量任务 {} 个: {}", dicts.len(), names.join("、")),
            );
            json_reply(json!({
                "ok": true,
                "count": dicts.len(),
                "jobs": dicts,
                "summary": state.batch.batch_summary(),
            }))
        }
        Err(message) => error_response(StatusCode::BAD_REQUEST, &message),
    }
}

async fn batch_pause(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    json_reply(json!({"ok": true, "summary": state.batch.pause_batch()}))
}

async fn batch_resume(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    json_reply(json!({"ok": true, "summary": state.batch.resume_batch()}))
}

async fn batch_reorder(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let raw = data
        .get("ids")
        .or_else(|| data.get("jobs"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    let Value::Array(items) = raw else {
        return error_response(StatusCode::BAD_REQUEST, "ids 必须是数组");
    };
    let ids: Vec<String> = items.iter().map(python_str).collect();
    json_reply(json!({"ok": true, "summary": state.batch.reorder_batch(&ids)}))
}

async fn batch_concurrency(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let concurrency = data.get("concurrency").cloned().unwrap_or_else(|| json!(1));
    json_reply(json!({
        "ok": true,
        "summary": state.batch.set_batch_concurrency(Some(&concurrency)),
    }))
}

async fn action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let state = state.clone();
    run_blocking(move || action_blocking(&state, &data)).await
}

fn action_blocking(state: &AppState, data: &Map<String, Value>) -> Response {
    let action_name = value_text(data.get("action"));
    let pcap = value_text(data.get("pcap"));
    match action_name.as_str() {
        "stats" => {
            let result = match services::stats_action(&pcap, data, &state.toolbox) {
                services::StatsOutcome::Payload(result) => result,
                services::StatsOutcome::LogUnsupported => {
                    json!({"ok": false, "text": "日志任务不支持该统计项", "kind": "log"})
                }
                services::StatsOutcome::UnknownSub => {
                    return error_response(StatusCode::BAD_REQUEST, "未知统计项");
                }
            };
            json_reply(result)
        }
        "export_objects" => json_reply(services::export_all_objects(&pcap, &state.toolbox)),
        "carve" => json_reply(services::carve_files(&pcap, &state.toolbox)),
        "repair" => json_reply(services::repair_pcap(&pcap, &state.toolbox)),
        "etl" => json_reply(services::etl_to_pcapng(&pcap, &state.toolbox)),
        "http_login" => match state.jobs.submit(&pcap, &["flows.http_login".to_string()], Map::new(), 1) {
            Ok(job) => json_reply(json!({"ok": true, "job": job.lock().as_dict()})),
            Err(err) => {
                let message = match err {
                    JobError::NotFound(text) | JobError::Invalid(text) | JobError::Io(text) => text,
                };
                error_response(StatusCode::BAD_REQUEST, &message)
            }
        },
        "open_path" => {
            let target = PathBuf::from(value_text(data.get("path")));
            if !target.exists() {
                return error_response(StatusCode::BAD_REQUEST, "路径不存在");
            }
            let ok = services::open_path(&target);
            json_reply(json!({"ok": ok, "text": format!("已交给系统打开: {}", target.display())}))
        }
        "open_wireshark" => {
            let job_id = value_text(data.get("job"));
            let Some(pcap) = state.jobs.pcap_for(&job_id).filter(|path| !path.is_empty()) else {
                return error_response(StatusCode::BAD_REQUEST, "任务不存在或流量包已被删除");
            };
            json_reply(services::open_wireshark(&pcap, data.get("frame"), &state.toolbox))
        }
        "open_log" => {
            let dir = paths::log_dir();
            services::open_path(&dir);
            json_reply(json!({"ok": true, "text": format!("日志目录: {}", dir.display())}))
        }
        "plugin_add" => {
            let name = value_text(data.get("name")).trim().to_string();
            let command = value_text(data.get("command")).trim().to_string();
            if name.is_empty() || command.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "需要工具名称和命令");
            }
            match plugin_add(&state, &name, &command) {
                Ok(plugins) => json_reply(json!({
                    "ok": true,
                    "text": format!("已添加 {name}"),
                    "plugins": plugins,
                })),
                Err(err) => error_response(StatusCode::BAD_REQUEST, &err),
            }
        }
        "plugin_remove" => {
            let name = value_text(data.get("name"));
            let (ok, plugins) = plugin_remove(&state, &name);
            json_reply(json!({"ok": ok, "plugins": plugins}))
        }
        "plugin_run" => {
            let key = value_text(data.get("key"));
            let target = value_text(data.get("target"));
            let text = plugin_run(&state, &key, &target);
            json_reply(json!({"ok": true, "text": text}))
        }
        "open_url" => {
            let url = value_text(data.get("url"));
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return error_response(StatusCode::BAD_REQUEST, "仅支持 http(s) URL");
            }
            services::open_url(&url);
            json_reply(json!({"ok": true, "text": url}))
        }
        "update_check" => json_reply(json!({
            "ok": true,
            "text": "Fnet 不主动联网检查更新。\n请通过项目仓库获取最新版本。",
        })),
        "save_config" => {
            state.config.lock().save();
            json_reply(json!({"ok": true, "text": "配置已保存"}))
        }
        "reload_config" => {
            let snapshot = {
                let mut config = state.config.lock();
                config.load();
                config_snapshot(&config)
            };
            json_reply(json!({
                "ok": true,
                "text": "配置已重新加载",
                "config": snapshot,
            }))
        }
        _ => error_response(StatusCode::BAD_REQUEST, &format!("未知操作: {action_name}")),
    }
}

async fn decode_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let text = value_text(data.get("text"));
    if services::decode_text_exceeds_limit(&text) {
        return error_response(StatusCode::BAD_REQUEST, "文本过长（上限 2 MiB）");
    }
    run_blocking(move || json_reply(services::decode_text(&text))).await
}

fn detect_payload_magic(data: &[u8]) -> (&'static str, &'static str) {
    if data.is_empty() {
        return ("", ".txt");
    }
    if data.starts_with(b"Salted__") {
        return ("OpenSSL-Salted", ".txt");
    }
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return ("PNG", ".png");
    }
    if data.starts_with(b"\xff\xd8\xff") {
        return ("JPEG", ".jpg");
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return ("GIF", ".gif");
    }
    if data.starts_with(b"%PDF-") {
        return ("PDF", ".pdf");
    }
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return ("ZIP", ".zip");
    }
    if data.starts_with(b"\x1f\x8b") {
        return ("GZIP", ".gz");
    }
    if data.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return ("7Z", ".7z");
    }
    if data.starts_with(b"Rar!\x1a\x07") {
        return ("RAR", ".rar");
    }
    if data.starts_with(b"\x7fELF") {
        return ("ELF", ".elf");
    }
    if data.starts_with(b"SQLite format 3\x00") {
        return ("SQLite", ".db");
    }
    if data.starts_with(b"-----BEGIN ") {
        return ("PEM", ".pem");
    }
    if data.starts_with(b"BM") && data.len() >= 14 {
        return ("BMP", ".bmp");
    }
    if data.starts_with(b"MZ") && data.len() >= 14 {
        return ("PE", ".exe");
    }
    ("", ".txt")
}

fn printable_ratio_bytes(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let good = data
        .iter()
        .filter(|byte| {
            let ch = **byte as char;
            ch.is_ascii_graphic() || ch == ' ' || ch == '\n' || ch == '\r' || ch == '\t'
        })
        .count();
    good as f64 / data.len() as f64
}

fn parse_salted(value: Option<&Value>) -> Option<bool> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::Bool(flag)) => Some(*flag),
        Some(Value::String(text)) => {
            let lower = text.trim().to_lowercase();
            if matches!(lower.as_str(), "" | "auto" | "none" | "null") {
                None
            } else {
                Some(matches!(lower.as_str(), "true" | "1" | "yes" | "on" | "salted"))
            }
        }
        Some(other) => Some(truthy(Some(other))),
    }
}

fn normalize_cipher(name: &str) -> Option<String> {
    let lowered = name.trim().to_lowercase();
    let lowered = lowered.trim_start_matches('-').replace('_', "-");
    let compact: String = lowered
        .chars()
        .filter(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
        .collect();
    if !compact.contains("aes") {
        return None;
    }
    for token in [
        "gcm", "ccm", "ocb", "eax", "chacha", "des", "camellia", "blowfish", "cast", "idea",
        "seed", "rc4",
    ] {
        if compact.contains(token) {
            return None;
        }
    }
    let mut bits = 256;
    for candidate in [128, 192, 256] {
        if compact.contains(&candidate.to_string()) {
            bits = candidate;
            break;
        }
    }
    let mut mode = "cbc";
    for candidate in ["ctr", "ecb", "cbc"] {
        if compact.contains(candidate) {
            mode = candidate;
            break;
        }
    }
    Some(format!("aes-{bits}-{mode}"))
}

fn normalize_digest(digest: &str) -> String {
    let cleaned: String = digest
        .trim()
        .to_lowercase()
        .chars()
        .filter(|ch| *ch != '-' && *ch != '_')
        .collect();
    if cleaned.is_empty() || cleaned == "sha" {
        if cleaned == "sha" {
            "sha1".to_string()
        } else {
            "md5".to_string()
        }
    } else {
        cleaned
    }
}

fn payload_recipe(
    cipher: &str,
    digest: &str,
    salted: bool,
    base64_input: bool,
    password: &str,
) -> String {
    let mut parts: Vec<String> = vec![
        "openssl enc -d".into(),
        format!("-{cipher}"),
        format!("-md {digest}"),
    ];
    if !salted {
        parts.push("-nosalt".into());
    }
    if base64_input {
        parts.push("-a -A".into());
    }
    parts.push("-in <载荷.bin>".into());
    parts.push(format!("-pass pass:{password}"));
    parts.join(" ")
}

fn decode_base64_loose(raw: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine;
    let text = String::from_utf8_lossy(raw);
    let mut cleaned: String = text
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .map(|ch| match ch {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '+' || *ch == '/' || *ch == '=')
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let core = cleaned.trim_end_matches('=').to_string();
    if core.len() % 4 == 1 {
        return None;
    }
    let pad = (4 - core.len() % 4) % 4;
    cleaned = core;
    cleaned.push_str(&"=".repeat(pad));
    base64::engine::general_purpose::STANDARD.decode(cleaned).ok()
}

/// Detect an OpenSSL `Salted__` envelope in raw or Base64 form.
/// Returns the bytes to feed openssl (decoded if the envelope was Base64).
fn prepare_envelope(raw: &[u8], base64_input: bool) -> Option<Vec<u8>> {
    if base64_input {
        let decoded = decode_base64_loose(raw)?;
        if decoded.starts_with(b"Salted__") {
            return Some(raw.to_vec());
        }
        return None;
    }
    if raw.starts_with(b"Salted__") {
        return Some(raw.to_vec());
    }
    let decoded = decode_base64_loose(raw)?;
    if decoded.starts_with(b"Salted__") {
        return Some(decoded);
    }
    None
}

fn payload_default_passwords(name: &str) -> Vec<String> {
    let mut out: Vec<String> = [
        "", "icmp", "icmp_tunnel", "password", "123456", "admin", "toor", "flag", "ctf", "root",
        "test",
    ]
    .iter()
    .map(|item| item.to_string())
    .collect();
    if let Ok(re) = Regex::new(r"\d{1,3}(?:\.\d{1,3}){3}") {
        for found in re.find_iter(name) {
            let ip = found.as_str().to_string();
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

async fn payload_crack(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let state = state.clone();
    run_blocking(move || payload_crack_blocking(&state, &data)).await
}

fn payload_crack_blocking(state: &AppState, data: &Map<String, Value>) -> Response {
    let job_id = value_text(data.get("job"));
    let Some(job) = state.jobs.get(&job_id) else {
        return error_response(StatusCode::NOT_FOUND, "任务不存在");
    };
    let relative = data
        .get("path")
        .or_else(|| data.get("artifact"))
        .map(|value| value_text(Some(value)))
        .unwrap_or_default()
        .trim()
        .to_string();
    if relative.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "缺少载荷文件名");
    }
    let base = match job.lock().output_dir.canonicalize() {
        Ok(base) => base,
        Err(_) => return error_response(StatusCode::NOT_FOUND, "任务不存在"),
    };
    let target = match base.join(&relative).canonicalize() {
        Ok(target) => target,
        Err(_) => return error_response(StatusCode::NOT_FOUND, "载荷文件不存在"),
    };
    if !target.starts_with(&base) || !target.is_file() {
        return error_response(StatusCode::NOT_FOUND, "载荷文件不存在");
    }
    let size = fs::metadata(&target).map(|meta| meta.len()).unwrap_or(0);
    if size > 64 * 1024 * 1024 {
        return error_response(StatusCode::BAD_REQUEST, "载荷文件过大（上限 64MB）");
    }
    let mut passwords: Vec<String> = Vec::new();
    match data.get("passwords") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for item in items {
                passwords.push(value_text(Some(item)));
            }
        }
        Some(_) => return error_response(StatusCode::BAD_REQUEST, "passwords 必须是数组"),
    }
    passwords.truncate(5000);
    let password = value_text(data.get("password"));
    if !password.is_empty() {
        let first = password.clone();
        let mut combined = vec![password];
        combined.extend(passwords.into_iter().filter(|item| item != &first));
        passwords = combined;
        passwords.truncate(5000);
    }
    let salted = parse_salted(data.get("salted"));
    let raw_cipher = value_text(data.get("cipher")).trim().to_string();
    let raw_digest = value_text(data.get("digest")).trim().to_string();
    let base64_input = truthy(data.get("base64"));
    let raw = match fs::read(&target) {
        Ok(raw) => raw,
        Err(_) => return error_response(StatusCode::NOT_FOUND, "载荷文件不存在"),
    };
    let empty_response = |attempts: i64,
                          exhausted: bool,
                          cipher: &str,
                          digest: &str,
                          salted_value: bool,
                          recipe: &str,
                          error: &str|
     -> Value {
        json!({
            "ok": true,
            "hit": false,
            "attempts": attempts,
            "exhausted": exhausted,
            "cipher": cipher,
            "digest": digest,
            "salted": salted_value,
            "recipe": recipe,
            "password": "",
            "error": error,
            "flags": [],
        })
    };
    if raw.is_empty() {
        return json_reply(empty_response(0, false, "", "", false, "", ""));
    }
    let Some(openssl) = state.toolbox.path("openssl") else {
        return json_reply(empty_response(
            0,
            false,
            &raw_cipher,
            &raw_digest,
            salted.unwrap_or(false),
            "",
            "未找到 openssl，无法破解载荷",
        ));
    };
    let target_name = target
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    let envelope = prepare_envelope(&raw, base64_input);
    let explicit = !raw_cipher.is_empty() && !raw_digest.is_empty();

    let mut attempts = 0i64;
    let mut exhausted = false;
    let mut hit: Option<(
        Vec<u8>,
        String,
        String,
        String,
        bool,
        String,
    )> = None;

    let try_one = |cipher: &str,
                   digest: &str,
                   candidate: &str,
                   use_salted: bool,
                   input: &[u8]|
     -> Option<Vec<u8>> {
        let mut argv: Vec<String> = vec![
            openssl.clone(),
            "enc".into(),
            "-d".into(),
            format!("-{cipher}"),
            "-md".into(),
            digest.to_string(),
            "-k".into(),
            candidate.to_string(),
        ];
        if !use_salted {
            argv.push("-nosalt".into());
        }
        if base64_input {
            argv.push("-base64".into());
            argv.push("-A".into());
        }
        let (code, stdout, _stderr) = services::run_raw(&argv, Some(input), 30);
        if code != 0 || stdout.is_empty() {
            return None;
        }
        let text = String::from_utf8_lossy(&stdout);
        let flags = fnet_core::flag::find_flags(&text);
        if !flags.is_empty() || printable_ratio_bytes(&stdout) >= 0.60 {
            Some(stdout)
        } else {
            None
        }
    };

    if explicit {
        let cipher_text = raw_cipher.trim().to_lowercase();
        let Some(cipher_norm) = normalize_cipher(&cipher_text) else {
            return json_reply(empty_response(
                0,
                false,
                &cipher_text,
                &normalize_digest(&raw_digest),
                false,
                "",
                &format!("不支持的 cipher: {cipher_text}"),
            ));
        };
        let digest_norm = normalize_digest(&raw_digest);
        let (input, use_salted) = match salted {
            Some(true) => match &envelope {
                Some(bytes) => (bytes.clone(), true),
                None => {
                    return json_reply(empty_response(
                        0,
                        false,
                        &cipher_norm,
                        &digest_norm,
                        false,
                        "",
                        "载荷没有 OpenSSL 盐头（Salted__），请改为自动或勾选无盐（-nosalt）",
                    ))
                }
            },
            Some(false) => (raw.clone(), false),
            None => match &envelope {
                Some(bytes) => (bytes.clone(), true),
                None => (raw.clone(), false),
            },
        };
        let candidates: Vec<String> = if passwords.is_empty() {
            payload_default_passwords(&target_name)
        } else {
            passwords.clone()
        };
        for candidate in &candidates {
            if attempts >= 5000 {
                exhausted = true;
                break;
            }
            attempts += 1;
            if let Some(plain) = try_one(&cipher_norm, &digest_norm, candidate, use_salted, &input) {
                let recipe = payload_recipe(
                    &cipher_norm,
                    &digest_norm,
                    use_salted,
                    base64_input,
                    candidate,
                );
                hit = Some((
                    plain,
                    candidate.clone(),
                    cipher_norm.clone(),
                    digest_norm.clone(),
                    use_salted,
                    recipe,
                ));
                break;
            }
        }
        if hit.is_none() {
            let example = payload_recipe(
                &cipher_norm,
                &digest_norm,
                use_salted,
                base64_input,
                "<口令>",
            );
            return json_reply(empty_response(
                attempts,
                exhausted,
                &cipher_norm,
                &digest_norm,
                use_salted,
                &example,
                "",
            ));
        }
    } else {
        let ciphers = [
            "aes-256-cbc",
            "aes-128-cbc",
            "aes-256-ctr",
            "aes-128-ctr",
            "aes-256-ecb",
            "aes-128-ecb",
        ];
        let digests = ["md5", "sha256"];
        let candidates: Vec<String> = if passwords.is_empty() {
            payload_default_passwords(&target_name)
        } else {
            passwords.clone()
        };
        let (input, use_salted) = match &envelope {
            Some(bytes) => (bytes.clone(), true),
            None => (raw.clone(), false),
        };
        'battery: for cipher_name in ciphers {
            for digest_name in digests {
                for candidate in &candidates {
                    if attempts >= 66 {
                        exhausted = true;
                        break 'battery;
                    }
                    attempts += 1;
                    if let Some(plain) = try_one(
                        cipher_name,
                        digest_name,
                        candidate,
                        use_salted,
                        &input,
                    ) {
                        let recipe = payload_recipe(
                            cipher_name,
                            digest_name,
                            use_salted,
                            base64_input,
                            candidate,
                        );
                        hit = Some((
                            plain,
                            candidate.clone(),
                            cipher_name.to_string(),
                            digest_name.to_string(),
                            use_salted,
                            recipe,
                        ));
                        break 'battery;
                    }
                }
            }
        }
        if hit.is_none() {
            let example = payload_recipe(
                ciphers[0],
                digests[0],
                use_salted,
                base64_input,
                "<口令>",
            );
            return json_reply(empty_response(
                attempts,
                exhausted,
                "",
                "",
                use_salted,
                &example,
                "",
            ));
        }
    }

    let (plain, candidate, cipher_used, digest_used, use_salted, recipe) =
        hit.expect("hit checked above");
    let (magic, ext) = detect_payload_magic(&plain);
    let stem = target
        .file_stem()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "payload".into());
    let out_name = format!("{stem}_decoded{ext}");
    let out_path = base.join(&out_name);
    let _ = fs::write(&out_path, &plain);
    let preview: String = String::from_utf8_lossy(&plain).chars().take(4000).collect();
    let flags = fnet_core::flag::find_flags(&preview);
    json_reply(json!({
        "ok": true,
        "hit": true,
        "attempts": attempts,
        "exhausted": false,
        "cipher": cipher_used,
        "digest": digest_used,
        "salted": use_salted,
        "recipe": recipe,
        "password": candidate,
        "error": "",
        "flags": flags,
        "preview": preview,
        "saved": out_name,
        "size": plain.len(),
        "magic": magic,
        "printable_ratio": printable_ratio_bytes(&plain),
    }))
}

async fn config_set(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let state = state.clone();
    run_blocking(move || config_set_blocking(&state, &data)).await
}

fn config_set_blocking(state: &AppState, data: &Map<String, Value>) -> Response {
    let section = {
        let raw = value_text(data.get("section"));
        if raw.trim().is_empty() {
            "config".to_string()
        } else {
            raw
        }
    };
    if !matches!(section.as_str(), "config" | "paths" | "plugins") {
        return error_response(StatusCode::BAD_REQUEST, "未知配置节");
    }
    let values = match data.get("values") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => return error_response(StatusCode::BAD_REQUEST, "values 必须是对象"),
    };
    let pairs: Vec<(String, String)> = values
        .iter()
        .map(|(key, value)| (key.clone(), python_str(value)))
        .collect();
    let snapshot = {
        let mut config = state.config.lock();
        let borrowed: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        config.set_many(&borrowed, &section);
        config.save();
        config_snapshot(&config)
    };
    json_reply(json!({"ok": true, "config": snapshot}))
}

async fn shutdown(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let response = json_reply(json!({"ok": true, "message": "服务正在关闭"}));
    state.shutdown.notify_waiters();
    response
}

async fn job_cancel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    AxumPath(job_id): AxumPath<String>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    if !is_hex_id(&job_id) {
        return error_response(StatusCode::NOT_FOUND, "未找到");
    }
    let ok = state.batch.cancel(&job_id);
    json_reply(json!({"ok": ok}))
}

async fn job_pause(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    AxumPath(job_id): AxumPath<String>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    if !is_hex_id(&job_id) {
        return error_response(StatusCode::NOT_FOUND, "未找到");
    }
    let ok = state.jobs.pause(&job_id);
    json_reply(json!({
        "ok": ok,
        "text": if ok { "将在当前功能结束后暂停" } else { "任务未在运行" },
    }))
}

async fn job_resume(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    AxumPath(job_id): AxumPath<String>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    if !is_hex_id(&job_id) {
        return error_response(StatusCode::NOT_FOUND, "未找到");
    }
    run_blocking(move || match state.jobs.resume(&job_id) {
        Some(job) => json_reply(json!({"ok": true, "job": job.lock().as_dict()})),
        None => error_response(StatusCode::BAD_REQUEST, "任务不可恢复"),
    })
    .await
}

async fn capture_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let state = state.clone();
    run_blocking(move || capture_start_blocking(&state, &data)).await
}

fn capture_start_blocking(state: &AppState, data: &Map<String, Value>) -> Response {
    let interface = value_text(data.get("interface"));
    let filter = value_text(data.get("filter"));
    let name = value_text(data.get("name"));
    match state.live.start(&interface, &filter, &name) {
        Ok(capture) => json_reply(json!({"ok": true, "capture": capture})),
        Err(message) => error_response(StatusCode::BAD_REQUEST, &message),
    }
}

async fn capture_stop(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let state = state.clone();
    run_blocking(move || capture_stop_blocking(&state, &data)).await
}

fn capture_stop_blocking(state: &AppState, data: &Map<String, Value>) -> Response {
    let capture = state.live.stop();
    let mut job_value = Value::Null;
    if truthy(data.get("analyze")) {
        let path = capture
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !path.is_empty() {
            let mut selection = string_list(data.get("features"));
            selection.extend(string_list(data.get("handlers")));
            if !selection.is_empty() {
                let mut params = match data.get("params") {
                    Some(Value::Object(map)) => map.clone(),
                    _ => Map::new(),
                };
                let config = state.config.lock().clone();
                config_default_params(&config, &mut params);
                let shards = parse_shards(data.get("shards"));
                match state.jobs.submit(&path, &selection, params, shards) {
                    Ok(job) => job_value = job.lock().as_dict(),
                    Err(err) => {
                        let message = match err {
                            JobError::NotFound(text)
                            | JobError::Invalid(text)
                            | JobError::Io(text) => text,
                        };
                        return error_response(StatusCode::BAD_REQUEST, &message);
                    }
                }
            }
        }
    }
    json_reply(json!({"ok": true, "capture": capture, "job": job_value}))
}

async fn rules_set(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let state = state.clone();
    run_blocking(move || rules_set_blocking(&state, &data)).await
}

fn rules_set_blocking(state: &AppState, data: &Map<String, Value>) -> Response {
    let path = data
        .get("file")
        .or_else(|| data.get("path"))
        .map(|value| value_text(Some(value)))
        .unwrap_or_default()
        .trim()
        .to_string();
    if path.is_empty() {
        let mut config = state.config.lock();
        config.set("rules_file", "", "paths");
        config.save();
        return json_reply(json!({"ok": true, "file": "", "count": 0}));
    }
    let target = paths::expanduser(&path);
    if !target.is_file() {
        return error_response(StatusCode::BAD_REQUEST, "规则文件不存在");
    }
    match webapi::load_rules(&path) {
        Ok(rules) => {
            let target_text = target.to_string_lossy().to_string();
            {
                let mut config = state.config.lock();
                config.set("rules_file", &target_text, "paths");
                config.save();
            }
            json_reply(json!({
                "ok": true,
                "file": target_text,
                "count": rules.len(),
                "names": webapi::rule_names(&rules, 100),
            }))
        }
        Err(message) => error_response(StatusCode::BAD_REQUEST, &message),
    }
}

async fn replay_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let state = state.clone();
    run_blocking(move || replay_blocking(&state, &data)).await
}

fn replay_blocking(state: &AppState, data: &Map<String, Value>) -> Response {
    let job_id = value_text(data.get("job"));
    if job_id.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "需要任务 ID");
    }
    let stream = data.get("stream");
    let frame = data.get("frame");
    if is_empty_value(stream) && is_empty_value(frame) {
        return error_response(StatusCode::BAD_REQUEST, "需要 stream 或 frame 参数");
    }
    let Some(pcap) = state.jobs.pcap_for(&job_id).filter(|path| !path.is_empty()) else {
        return error_response(StatusCode::NOT_FOUND, "任务不存在或流量包已被删除");
    };
    let result = services::replay_script(&pcap, &state.toolbox, stream, frame);
    if result.get("ok").and_then(Value::as_bool) != Some(true) {
        let message = result
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("生成重放脚本失败");
        return error_response(StatusCode::BAD_REQUEST, message);
    }
    json_reply(json!({
        "ok": true,
        "job": job_id,
        "kind": result.get("kind").cloned().unwrap_or(Value::Null),
        "script": result.get("script").cloned().unwrap_or(Value::Null),
        "text": result.get("text").and_then(Value::as_str).unwrap_or(""),
        "stream": result.get("stream").cloned().unwrap_or(Value::Null),
        "client": result.get("client").cloned().unwrap_or(Value::Null),
        "server": result.get("server").cloned().unwrap_or(Value::Null),
    }))
}

async fn annotations_set(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let job_id = value_text(data.get("job"));
    let seq = match data.get("seq") {
        Some(Value::Null) | None => data.get("id").cloned(),
        Some(value) => Some(value.clone()),
    };
    let status = value_text(data.get("status"));
    let note = data
        .get("note")
        .or_else(|| data.get("annotation"))
        .map(|value| value_text(Some(value)))
        .unwrap_or_default();
    run_blocking(move || match webapi::set_annotation(&state.jobs, &job_id, seq.as_ref(), &status, &note) {
        Ok(Some(result)) => json_reply(result),
        Ok(None) => error_response(StatusCode::NOT_FOUND, "任务不存在"),
        Err(message) => error_response(StatusCode::BAD_REQUEST, &message),
    })
    .await
}

async fn annotations_batch_set(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let job_id = value_text(data.get("job"));
    let status = value_text(data.get("status"));
    let note = data
        .get("note")
        .or_else(|| data.get("annotation"))
        .map(|value| value_text(Some(value)))
        .unwrap_or_default();
    let seqs = data.get("seqs").cloned();
    run_blocking(move || {
        match webapi::set_annotations_batch(&state.jobs, &job_id, seqs.as_ref(), &status, &note) {
            Ok(Some(result)) => json_reply(result),
            Ok(None) => error_response(StatusCode::NOT_FOUND, "任务不存在"),
            Err(message) => error_response(StatusCode::BAD_REQUEST, &message),
        }
    })
    .await
}

async fn crack_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let state = state.clone();
    run_blocking(move || crack_start_blocking(&state, &data)).await
}

fn crack_start_blocking(state: &AppState, data: &Map<String, Value>) -> Response {
    let job_id = value_text(data.get("job"));
    if job_id.trim().is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "缺少任务 ID");
    }
    let seq = match data.get("seq") {
        Some(Value::Null) | None => data.get("id"),
        Some(value) => Some(value),
    };
    match state.crack.start(
        &job_id,
        seq,
        data.get("wordlist"),
        data.get("workload"),
        data.get("optimized"),
        data.get("force"),
        data.get("timeout"),
        data.get("extra"),
    ) {
        Ok(task) => {
            let config = state.config.lock().clone();
            json_reply(json!({
                "ok": true,
                "task": task,
                "settings": crack_settings(&config),
            }))
        }
        Err(message) => error_response(StatusCode::BAD_REQUEST, &message),
    }
}

async fn crack_cancel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let ok = state.crack.cancel(&value_text(data.get("id")));
    json_reply(json!({
        "ok": ok,
        "text": if ok { "已停止破解" } else { "破解任务未在运行" },
    }))
}

async fn ntlmcrack_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let state = state.clone();
    run_blocking(move || ntlmcrack_start_blocking(&state, &data)).await
}

fn ntlmcrack_start_blocking(state: &AppState, data: &Map<String, Value>) -> Response {
    let job_id = value_text(data.get("job"));
    if job_id.trim().is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "缺少任务 ID");
    }
    let seq = match data.get("seq") {
        Some(Value::Null) | None => data.get("id"),
        Some(value) => Some(value),
    };
    match state.ntlmcrack.start(
        &job_id,
        seq,
        data.get("candidates"),
        data.get("min_len"),
        data.get("max_len"),
        data.get("alphabet"),
        data.get("max_attempts"),
        data.get("timeout"),
    ) {
        Ok(task) => json_reply(json!({"ok": true, "task": task})),
        Err(message) => error_response(StatusCode::BAD_REQUEST, &message),
    }
}

async fn ntlmcrack_cancel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let ok = state.ntlmcrack.cancel(&value_text(data.get("id")));
    json_reply(json!({
        "ok": ok,
        "text": if ok { "已停止 NTLM 破解" } else { "NTLM 破解任务未在运行" },
    }))
}

async fn smb_decrypt(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    let data = match read_json_body(&headers, body).await {
        Ok(data) => data,
        Err(resp) => return resp,
    };
    let blocking_state = state.clone();
    match tokio::task::spawn_blocking(move || smb_decrypt_blocking(&blocking_state, &data)).await {
        Ok(response) => response,
        Err(err) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("SMB3 解密任务执行失败: {err}"),
        ),
    }
}

fn smb_decrypt_blocking(state: &AppState, data: &Map<String, Value>) -> Response {
    let job_id = value_text(data.get("job"));
    if job_id.trim().is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "缺少任务 ID");
    }
    let Some(pcap) = state.jobs.pcap_for(&job_id).filter(|path| !path.is_empty()) else {
        return error_response(StatusCode::NOT_FOUND, "任务不存在或流量包已被删除");
    };
    let Some(tshark) = state.toolbox.tshark() else {
        return error_response(StatusCode::BAD_REQUEST, "未找到 tshark，无法读取流量包");
    };
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    values.insert("password".into(), value_text(data.get("password")));
    let nt_hash = {
        let hash = value_text(data.get("nt_hash"));
        if hash.is_empty() {
            value_text(data.get("hash"))
        } else {
            hash
        }
    };
    values.insert("nt_hash".into(), nt_hash);
    values.insert("session_key".into(), value_text(data.get("session_key")));
    values.insert("user".into(), value_text(data.get("user")));
    values.insert("domain".into(), value_text(data.get("domain")));
    values.insert("stream".into(), value_text(data.get("stream")));
    let secret_keys = ["password", "nt_hash", "session_key"];
    let mut autofill: Vec<String> = Vec::new();
    if !secret_keys.iter().any(|key| {
        values
            .get(*key)
            .map(|value| !value.trim().is_empty())
            .unwrap_or(false)
    }) {
        let mut cracked = state.crack.passwords_for(&job_id);
        cracked.extend(state.ntlmcrack.passwords_for(&job_id));
        let hints = smb_hints_for_job(
            &state.jobs,
            &job_id,
            values.get("stream").map(String::as_str).unwrap_or(""),
            &cracked,
        );
        let hint_map = hints.get("hints").and_then(Value::as_object);
        let source_map = hints.get("sources").and_then(Value::as_object);
        for field in SMB_HINT_FIELDS {
            let value = hint_map
                .and_then(|map| map.get(*field))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if values
                .get(*field)
                .map(|current| !current.trim().is_empty())
                .unwrap_or(false)
                || value.trim().is_empty()
            {
                continue;
            }
            values.insert((*field).to_string(), value);
            let source = source_map
                .and_then(|map| map.get(*field))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let label = SMB_HINT_LABELS
                .iter()
                .find(|(key, _)| *key == *field)
                .map(|(_, label)| *label)
                .unwrap_or(field);
            autofill.push(format!(
                "已自动填入：{label} 来自 {}",
                if source.is_empty() { "分析结果" } else { source.as_str() }
            ));
        }
        if !secret_keys.iter().any(|key| {
            values
                .get(*key)
                .map(|value| !value.trim().is_empty())
                .unwrap_or(false)
        }) {
            return error_response(
                StatusCode::BAD_REQUEST,
                "缺少 NT 哈希、密码或会话密钥，也没有可用的自动填入线索",
            );
        }
    }
    let output_dir = state.jobs.output_dir_for(&job_id);
    let result = smb3::decrypt_capture_with(
        Some(&tshark as &dyn FieldsSource),
        &pcap,
        None,
        values.get("password").map(String::as_str).unwrap_or(""),
        values.get("nt_hash").map(String::as_str).unwrap_or(""),
        values.get("session_key").map(String::as_str).unwrap_or(""),
        values.get("user").map(String::as_str).unwrap_or(""),
        values.get("domain").map(String::as_str).unwrap_or(""),
        values.get("stream").map(String::as_str).unwrap_or(""),
        output_dir.as_deref(),
    );
    let ok = result.ok;
    let mut payload = result.to_json();
    let mut log = autofill;
    log.extend(result.log.iter().cloned());
    if let Some(map) = payload.as_object_mut() {
        map.insert("job".into(), Value::String(job_id));
        map.insert("log".into(), json!(log));
        if !ok && result.error.is_empty() {
            map.insert("error".into(), Value::String("SMB3 解密失败".into()));
        }
    }
    json_reply(payload)
}

async fn history_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    AxumPath(job_id): AxumPath<String>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    if !is_hex_id(&job_id) {
        return error_response(StatusCode::NOT_FOUND, "未找到");
    }
    run_blocking(move || match state.jobs.delete_history(&job_id) {
        Ok(true) => json_reply(json!({"ok": true, "text": "历史任务已删除"})),
        Ok(false) => json_reply(json!({"ok": false, "text": "任务不存在"})),
        Err(message) => error_response(StatusCode::BAD_REQUEST, &message),
    })
    .await
}

// ---------------------------------------------------------------------------
// Upload (streaming multipart + raw body)
// ---------------------------------------------------------------------------

enum MpState {
    Preamble,
    Headers,
    Body,
    Drain,
    AfterBoundary,
    Done,
}

struct MultipartParser {
    marker: Vec<u8>,
    delimiter: Vec<u8>,
    buf: Vec<u8>,
    state: MpState,
    filename: Option<String>,
    temp: Option<PathBuf>,
    upload_dir: PathBuf,
    limit: u64,
    total: u64,
    file: Option<BufWriter<fs::File>>,
}

impl MultipartParser {
    fn new(boundary: Vec<u8>, upload_dir: PathBuf, limit: u64) -> Self {
        let mut marker = b"\r\n--".to_vec();
        marker.extend_from_slice(&boundary);
        let mut delimiter = b"--".to_vec();
        delimiter.extend_from_slice(&boundary);
        MultipartParser {
            marker,
            delimiter,
            buf: Vec::new(),
            state: MpState::Preamble,
            filename: None,
            temp: None,
            upload_dir,
            limit,
            total: 0,
            file: None,
        }
    }

    fn feed(&mut self, chunk: &[u8]) -> Result<(), String> {
        if matches!(self.state, MpState::Done) {
            return Ok(());
        }
        self.total += chunk.len() as u64;
        if self.limit > 0 && self.total > self.limit {
            return Err("文件超过大小限制".into());
        }
        self.buf.extend_from_slice(chunk);
        loop {
            match self.state {
                MpState::Preamble => {
                    if let Some(pos) = find_bytes(&self.buf, &self.delimiter) {
                        self.buf.drain(..pos + self.delimiter.len());
                        self.state = MpState::AfterBoundary;
                    } else {
                        let keep = self.delimiter.len().saturating_sub(1);
                        if self.buf.len() > keep {
                            let cut = self.buf.len() - keep;
                            self.buf.drain(..cut);
                        }
                        return Ok(());
                    }
                }
                MpState::AfterBoundary => {
                    if self.buf.starts_with(b"--") {
                        self.state = MpState::Done;
                        self.buf.clear();
                        return Ok(());
                    }
                    if self.buf.starts_with(b"\r\n") {
                        self.buf.drain(..2);
                        self.state = MpState::Headers;
                    } else if self.buf.len() < 2 {
                        return Ok(());
                    } else {
                        self.state = MpState::Headers;
                    }
                }
                MpState::Headers => {
                    if self.buf.starts_with(b"\r\n") {
                        self.buf.drain(..2);
                        continue;
                    }
                    let Some(pos) = find_bytes(&self.buf, b"\r\n\r\n") else {
                        if self.buf.len() > 65536 {
                            return Err("multipart 头部过大".into());
                        }
                        return Ok(());
                    };
                    let head = String::from_utf8_lossy(&self.buf[..pos]).to_string();
                    self.buf.drain(..pos + 4);
                    let filename = Regex::new(r#"filename="([^"]*)""#)
                        .ok()
                        .and_then(|re| re.captures(&head))
                        .and_then(|captures| captures.get(1).map(|m| m.as_str().to_string()));
                    if let Some(name) = filename {
                        if self.temp.is_none() {
                            self.filename = Some(if name.is_empty() {
                                "capture.pcap".to_string()
                            } else {
                                name
                            });
                            let temp = self
                                .upload_dir
                                .join(format!("upload-{}.part", random_hex(8)));
                            match fs::File::create(&temp) {
                                Ok(file) => {
                                    self.file = Some(BufWriter::with_capacity(64 * 1024, file));
                                    self.temp = Some(temp);
                                    self.state = MpState::Body;
                                }
                                Err(err) => return Err(err.to_string()),
                            }
                        } else {
                            self.state = MpState::Drain;
                        }
                    } else {
                        self.state = MpState::Drain;
                    }
                }
                MpState::Body | MpState::Drain => {
                    if let Some(pos) = find_bytes(&self.buf, &self.marker) {
                        if matches!(self.state, MpState::Body) {
                            if let Some(file) = self.file.as_mut() {
                                file.write_all(&self.buf[..pos])
                                    .map_err(|err| err.to_string())?;
                            }
                        }
                        let marker_len = self.marker.len();
                        self.buf.drain(..pos + marker_len);
                        self.state = MpState::AfterBoundary;
                    } else {
                        let keep = self.marker.len().saturating_sub(1);
                        if self.buf.len() > keep {
                            let cut = self.buf.len() - keep;
                            if matches!(self.state, MpState::Body) {
                                if let Some(file) = self.file.as_mut() {
                                    file.write_all(&self.buf[..cut])
                                        .map_err(|err| err.to_string())?;
                                }
                            }
                            self.buf.drain(..cut);
                        }
                        return Ok(());
                    }
                }
                MpState::Done => return Ok(()),
            }
        }
    }

    fn finish(&mut self) -> Result<(String, PathBuf), String> {
        if let Some(mut file) = self.file.take() {
            file.flush().map_err(|err| err.to_string())?;
        }
        match &self.temp {
            Some(temp) if temp.is_file() => Ok((
                self.filename
                    .clone()
                    .unwrap_or_else(|| "capture.pcap".to_string()),
                temp.clone(),
            )),
            _ => Err("multipart 中没有文件字段".into()),
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|window| window == needle)
}

fn cleanup_temp(path: &Path) {
    let _ = fs::remove_file(path);
}

fn upload_key(
    state: &AppState,
    name: &str,
    payload: &[u8],
    kind: &str,
) -> Result<Value, Response> {
    if payload.len() > 8 * 1024 * 1024 {
        return Err(error_response(StatusCode::BAD_REQUEST, "密钥文件过大（上限 8 MiB）"));
    }
    let text = String::from_utf8_lossy(payload);
    let is_keylog = matches!(kind, "keylog" | "tls_keylog" | "tls-keylog" | "tls_key");
    let (config_key, suffix) = if is_keylog {
        let markers = [
            "CLIENT_RANDOM",
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            "EXPORTER_SECRET",
            "EARLY_EXPORTER_SECRET",
            "RESUMPTION_MASTER_SECRET",
        ];
        if !markers.iter().any(|marker| text.contains(marker)) {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "不是有效的 NSS keylog（缺少 CLIENT_RANDOM 等标签）",
            ));
        }
        ("tls_keylog", ".log")
    } else {
        if !text.contains("PRIVATE KEY") {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "不是有效的 PEM 私钥（缺少 PRIVATE KEY）",
            ));
        }
        ("tls_private_key", ".pem")
    };
    let target_dir = paths::cache_dir().join("keys");
    if let Err(err) = fs::create_dir_all(&target_dir) {
        return Err(error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("服务器内部错误，详情见日志: {err}"),
        ));
    }
    let stem = Path::new(name)
        .file_stem()
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_default();
    let safe_raw = Regex::new(r"[^A-Za-z0-9._\-\u{4e00}-\u{9fff}]+")
        .map(|re| re.replace_all(&stem, "_").to_string())
        .unwrap_or_else(|_| stem.clone());
    let safe: String = safe_raw.chars().take(80).collect();
    let safe = if safe.is_empty() {
        config_key.to_string()
    } else {
        safe
    };
    let ext = Path::new(name)
        .extension()
        .map(|ext| format!(".{}", ext.to_string_lossy()))
        .unwrap_or_else(|| suffix.to_string());
    let target = target_dir.join(format!("{}_{safe}{ext}", random_hex(4)));
    if let Err(err) = fs::write(&target, payload) {
        return Err(error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("服务器内部错误，详情见日志: {err}"),
        ));
    }
    {
        let mut config = state.config.lock();
        config.set(config_key, &target.to_string_lossy(), "paths");
        config.save();
    }
    global_log(
        "good",
        &format!(
            "已保存 TLS {}: {}",
            if is_keylog { "keylog" } else { "私钥" },
            target.display()
        ),
    );
    Ok(json!({
        "ok": true,
        "path": target.to_string_lossy(),
        "kind": if is_keylog { "keylog" } else { "key" },
        "config": config_key,
        "size": payload.len(),
        "text": format!("已保存 {name}，并写入设置 {config_key}"),
    }))
}

fn upload_rules(state: &AppState, name: &str, temp: &Path) -> Result<Value, Response> {
    let text = fs::read_to_string(temp).unwrap_or_default();
    let suffix = Path::new(name)
        .extension()
        .map(|ext| format!(".{}", ext.to_string_lossy()))
        .unwrap_or_default();
    let parsed = webapi::parse_rules(&text, &suffix);
    if parsed.is_empty() {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "规则文件中没有可用的规则",
        ));
    }
    let target_dir = paths::cache_dir().join("rules");
    if let Err(err) = fs::create_dir_all(&target_dir) {
        return Err(error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("服务器内部错误，详情见日志: {err}"),
        ));
    }
    let stem = Path::new(name)
        .file_stem()
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_default();
    let safe_raw = Regex::new(r"[^A-Za-z0-9._\-\u{4e00}-\u{9fff}]+")
        .map(|re| re.replace_all(&stem, "_").to_string())
        .unwrap_or_else(|_| stem.clone());
    let safe: String = safe_raw.chars().take(80).collect();
    let safe = if safe.is_empty() {
        "rules".to_string()
    } else {
        safe
    };
    let ext = Path::new(name)
        .extension()
        .map(|ext| format!(".{}", ext.to_string_lossy()))
        .unwrap_or_else(|| ".txt".to_string());
    let target = target_dir.join(format!("{}_{safe}{ext}", random_hex(4)));
    if let Err(err) = fs::rename(temp, &target) {
        return Err(error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("服务器内部错误，详情见日志: {err}"),
        ));
    }
    {
        let mut config = state.config.lock();
        config.set("rules_file", &target.to_string_lossy(), "paths");
        config.save();
    }
    global_log(
        "good",
        &format!("已导入自定义规则 {} 条: {}", parsed.len(), target.display()),
    );
    Ok(json!({
        "ok": true,
        "path": target.to_string_lossy(),
        "count": parsed.len(),
        "names": webapi::rule_names(&parsed, 50),
        "text": format!("已导入 {} 条规则", parsed.len()),
    }))
}

async fn upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Body,
) -> Response {
    if !token_ok(&state, &headers, &query) {
        return error_response(StatusCode::FORBIDDEN, "无效的访问令牌");
    }
    let limit_mb = state
        .config
        .lock()
        .get_int("max_upload_mb", "config", 1024)
        .max(0) as u64;
    let limit = limit_mb.saturating_mul(1024 * 1024);
    let upload_dir = paths::cache_dir().join("uploads");
    if let Err(err) = fs::create_dir_all(&upload_dir) {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("服务器内部错误，详情见日志: {err}"),
        );
    }
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let kind = headers
        .get("x-kind")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        .or_else(|| query.get("kind").cloned())
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let declared = headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0);
    if content_type.starts_with("multipart/form-data") {
        let boundary = Regex::new(r#"boundary=(?:"([^"]+)"|([^;]+))"#)
            .ok()
            .and_then(|re| re.captures(&content_type))
            .and_then(|captures| {
                captures
                    .get(1)
                    .or_else(|| captures.get(2))
                    .map(|m| m.as_str().trim().to_string())
            });
        let Some(boundary) = boundary.filter(|value| !value.is_empty()) else {
            return error_response(StatusCode::BAD_REQUEST, "缺少 multipart boundary");
        };
        if limit > 0 && declared > limit {
            return error_response(StatusCode::BAD_REQUEST, "文件超过大小限制");
        }
        let mut parser = MultipartParser::new(boundary.into_bytes(), upload_dir.clone(), limit);
        let mut stream = body.into_data_stream();
        let mut failure: Option<Response> = None;
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(bytes) => {
                    if let Err(message) = parser.feed(&bytes) {
                        if let Some(temp) = parser.temp.clone() {
                            cleanup_temp(&temp);
                        }
                        failure = Some(error_response(StatusCode::BAD_REQUEST, &message));
                        break;
                    }
                }
                Err(_) => {
                    if let Some(temp) = parser.temp.clone() {
                        cleanup_temp(&temp);
                    }
                    failure = Some(error_response(StatusCode::BAD_REQUEST, "上传中断"));
                    break;
                }
            }
        }
        if let Some(resp) = failure {
            return resp;
        }
        let (filename, temp) = match parser.finish() {
            Ok(result) => result,
            Err(message) => {
                if let Some(temp) = parser.temp.clone() {
                    cleanup_temp(&temp);
                }
                return error_response(StatusCode::BAD_REQUEST, &message);
            }
        };
        return finish_upload(&state, filename, temp, &kind).await;
    }
    if limit > 0 && declared > limit {
        return error_response(StatusCode::BAD_REQUEST, "文件超过大小限制");
    }
    let filename = headers
        .get("x-filename")
        .and_then(|value| value.to_str().ok())
        .map(percent_decode)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "capture.pcap".to_string());
    let temp = upload_dir.join(format!("upload-{}.part", random_hex(8)));
    let mut file = match fs::File::create(&temp) {
        Ok(file) => file,
        Err(err) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("服务器内部错误，详情见日志: {err}"),
            )
        }
    };
    let mut total: u64 = 0;
    let mut stream = body.into_data_stream();
    let mut failure: Option<Response> = None;
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(bytes) => {
                total += bytes.len() as u64;
                if limit > 0 && total > limit {
                    failure = Some(error_response(StatusCode::BAD_REQUEST, "文件超过大小限制"));
                    break;
                }
                if let Err(err) = file.write_all(&bytes) {
                    failure = Some(error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("服务器内部错误，详情见日志: {err}"),
                    ));
                    break;
                }
            }
            Err(_) => {
                failure = Some(error_response(StatusCode::BAD_REQUEST, "上传中断"));
                break;
            }
        }
    }
    drop(file);
    if let Some(resp) = failure {
        cleanup_temp(&temp);
        return resp;
    }
    if total == 0 {
        cleanup_temp(&temp);
        return error_response(StatusCode::BAD_REQUEST, "上传内容为空");
    }
    finish_upload(&state, filename, temp, &kind).await
}

async fn finish_upload(
    state: &AppState,
    filename: String,
    temp: PathBuf,
    kind: &str,
) -> Response {
    let state = state.clone();
    let kind = kind.to_string();
    run_blocking(move || finish_upload_blocking(&state, &filename, &temp, &kind)).await
}

fn finish_upload_blocking(
    state: &AppState,
    filename: &str,
    temp: &PathBuf,
    kind: &str,
) -> Response {let size = fs::metadata(temp).map(|meta| meta.len()).unwrap_or(0);
    if size == 0 || !temp.is_file() {
        cleanup_temp(temp);
        return error_response(StatusCode::BAD_REQUEST, "上传内容为空");
    }
    let name = safe_name(filename);
    if matches!(
        kind,
        "keylog" | "tls_keylog" | "tls-keylog" | "tls_key" | "key" | "private_key"
            | "tls_private_key" | "tls-key"
    ) {
        let payload = fs::read(temp).unwrap_or_default();
        cleanup_temp(temp);
        return match upload_key(state, &name, &payload, kind) {
            Ok(value) => json_reply(value),
            Err(resp) => resp,
        };
    }
    if matches!(kind, "rules" | "rule" | "yara") {
        let result = upload_rules(state, &name, temp);
        if result.is_err() {
            cleanup_temp(temp);
        }
        return match result {
            Ok(value) => json_reply(value),
            Err(resp) => resp,
        };
    }
    let mut name = name;
    if Path::new(&name).extension().is_none() {
        name.push_str(".pcap");
    }
    let suffix = Path::new(&name)
        .extension()
        .map(|ext| format!(".{}", ext.to_string_lossy().to_lowercase()))
        .unwrap_or_default();
    let allowed = fnet_core::logfile::PCAP_SUFFIXES.contains(&suffix.as_str())
        || fnet_core::logfile::LOG_SUFFIXES.contains(&suffix.as_str());
    if !allowed {
        cleanup_temp(temp);
        return error_response(
            StatusCode::BAD_REQUEST,
            "仅支持 pcap/pcapng/cap/dmp/etl 流量包，或 log/txt/out/jsonl/ndjson/json/csv/tsv 日志文件",
        );
    }
    let upload_dir = temp.parent().map(Path::to_path_buf).unwrap_or_else(|| paths::cache_dir().join("uploads"));
    let target = upload_dir.join(format!("{}_{name}", random_hex(4)));
    if let Err(err) = fs::rename(temp, &target) {
        cleanup_temp(temp);
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("服务器内部错误，详情见日志: {err}"),
        );
    }
    global_log("good", &format!("已上传文件 {name} ({size} 字节)"));
    json_reply(json!({
        "ok": true,
        "path": target.to_string_lossy(),
        "name": name,
        "size": size,
    }))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

async fn fallback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    if uri.path().starts_with("/api/") && !token_ok(&state, &headers, &query) {
        return error_response(
            StatusCode::FORBIDDEN,
            "无效的访问令牌，请刷新页面",
        );
    }
    error_response(StatusCode::NOT_FOUND, "未找到")
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/index.html", get(index))
        .route("/favicon.ico", get(favicon))
        .route("/static/{*path}", get(static_file))
        .route("/api/health", get(health))
        .route("/api/maintenance", get(maintenance_usage))
        .route("/api/maintenance/clean", post(maintenance_clean))
        .route("/api/meta", get(meta))
        .route("/api/config", get(config_get).post(config_set))
        .route("/api/jobs", get(jobs_list))
        .route("/api/history", get(history_list))
        .route("/api/history/{id}", get(history_detail_route))
        .route("/api/history/{id}/delete", post(history_delete))
        .route("/api/jobs/{id}", get(job_detail))
        .route("/api/jobs/{id}/cancel", post(job_cancel))
        .route("/api/jobs/{id}/pause", post(job_pause))
        .route("/api/jobs/{id}/resume", post(job_resume))
        .route("/api/download", get(download))
        .route("/api/findings", get(findings_endpoint))
        .route("/api/report", get(report_endpoint))
        .route("/api/packet", get(packet_endpoint))
        .route("/api/stream", get(stream_endpoint))
        .route("/api/log", get(log_endpoint))
        .route("/api/compare", get(compare_endpoint))
        .route("/api/topology", get(topology_endpoint))
        .route("/api/annotations", get(annotations_info).post(annotations_set))
        .route("/api/annotations/batch", post(annotations_batch_set))
        .route("/api/smb/hints", get(smb_hints))
        .route("/api/smb/decrypt", post(smb_decrypt))
        .route("/api/crack", get(crack_status).post(crack_start))
        .route("/api/crack/cancel", post(crack_cancel))
        .route("/api/ntlmcrack", get(ntlmcrack_status).post(ntlmcrack_start))
        .route("/api/ntlmcrack/cancel", post(ntlmcrack_cancel))
        .route("/api/batch", get(batch_get).post(batch_submit))
        .route("/api/batch/pause", post(batch_pause))
        .route("/api/batch/resume", post(batch_resume))
        .route("/api/batch/reorder", post(batch_reorder))
        .route("/api/batch/concurrency", post(batch_concurrency))
        .route("/api/batch/report", get(batch_report))
        .route("/api/upload", post(upload))
        .route("/api/analyze", post(analyze))
        .route("/api/action", post(action))
        .route("/api/decode", post(decode_endpoint))
        .route("/api/payload/crack", post(payload_crack))
        .route("/api/shutdown", post(shutdown))
        .route("/api/capture/interfaces", get(capture_interfaces))
        .route("/api/capture/status", get(capture_status))
        .route("/api/capture/start", post(capture_start))
        .route("/api/capture/stop", post(capture_stop))
        .route("/api/rules", get(rules_info).post(rules_set))
        .route("/api/replay", post(replay_endpoint))
        .fallback(fallback)
        .method_not_allowed_fallback(fallback)
        .layer(DefaultBodyLimit::max(MAX_JSON))
        .layer(middleware::from_fn(compress_api_json))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .with_state(state)
}

fn announce_startup(local: &str, token: &str, mut writer: impl Write) -> output::WriteOutcome {
    let outcome = output::write_line(
        &mut writer,
        &format!("Fnet WebUI 已启动: http://{local}"),
    );
    if !outcome.is_ok() {
        return outcome;
    }
    output::write_line(&mut writer, &format!("访问令牌: {token}"))
}

pub async fn serve(state: AppState, host: &str, port: u16) -> Result<(), String> {
    let bind_host = if host.is_empty() { "127.0.0.1" } else { host };
    let addr: SocketAddr = if bind_host.eq_ignore_ascii_case("localhost") {
        SocketAddr::from(([127, 0, 0, 1], port))
    } else {
        let addr_text = if bind_host.contains(':') && !bind_host.starts_with('[') {
            format!("[{bind_host}]:{port}")
        } else {
            format!("{bind_host}:{port}")
        };
        addr_text
            .parse()
            .map_err(|err| format!("无效的监听地址 {bind_host}:{port}: {err}"))?
    };
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|err| format!("无法在 {bind_host}:{port} 启动服务: {err}"))?;
    let local = listener
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| format!("{bind_host}:{port}"));
    let allowed_hosts = state.config.lock().get("allowed_hosts", "config", "");
    let state = state.with_host_policy(HostPolicy::from_bind(
        addr.ip().is_loopback(),
        &allowed_hosts,
    ));
    let _ = announce_startup(&local, &state.token, std::io::stdout().lock());
    let shutdown = state.shutdown.clone();
    let router = build_router(state);
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            shutdown.notified().await;
        })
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
    serve_blocking_with(config, toolbox, jobs, host, port, String::new(), Vec::new(), false)
}

#[allow(clippy::too_many_arguments)]
pub fn serve_blocking_with(
    config: Arc<Config>,
    toolbox: ToolBox,
    jobs: Option<JobManager>,
    host: &str,
    port: u16,
    initial_pcap: String,
    initial_features: Vec<String>,
    open_browser: bool,
) -> Result<(), String> {
    let jobs = jobs.unwrap_or_else(|| {
        JobManager::with_handlers(
            config.clone(),
            toolbox.clone(),
            Arc::new(handler_registry()),
        )
    });
    let state = AppState::new(config, toolbox, jobs)
        .with_initial(initial_pcap, initial_features);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("无法启动异步运行时: {err}"))?;
    if open_browser {
        let host = if host.is_empty() { "127.0.0.1" } else { host };
        let url = format!("http://{host}:{port}/");
        let _ = std::thread::Builder::new()
            .name("fnet-open-browser".into())
            .spawn(move || {
                std::thread::sleep(Duration::from_millis(400));
                services::open_url(&url);
            });
    }
    let live = state.live.clone();
    let result = runtime.block_on(serve(state, host, port));
    live.shutdown();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use fnet_features::crypto_w1e::{aes_gcm_encrypt, hmac_md5, rc4, utf16le};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    static UPLOAD_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn isolate_home() {
        static HOME: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        let home = HOME.get_or_init(|| {
            let home = std::env::temp_dir().join(format!("fnet-web-tests-{}", std::process::id()));
            let _ = fs::create_dir_all(&home);
            std::env::set_var("FNET_HOME", &home);
            home.clone()
        });
        let _ = fs::create_dir_all(home);
    }

    fn test_state() -> (tempfile::TempDir, AppState) {
        isolate_home();
        let dir = tempfile::tempdir().unwrap();
        let config = Arc::new(Config::new(Some(dir.path().join("config.ini"))));
        let toolbox = ToolBox::new(config.clone());
        let jobs = JobManager::with_handlers(
            config.clone(),
            toolbox.clone(),
            Arc::new(handler_registry()),
        );
        let state = AppState::new(config, toolbox, jobs).with_token("test-token");
        (dir, state)
    }

    async fn body_json(response: Response) -> Value {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn body_bytes(response: Response) -> Vec<u8> {
        response.into_body().collect().await.unwrap().to_bytes().to_vec()
    }

    async fn request_with(
        router: &Router,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Response {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        router
            .clone()
            .oneshot(builder.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap()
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
        assert!(body["error"].as_str().unwrap().contains("无效的访问令牌"));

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
        assert_eq!(body["themes"].as_array().unwrap().len(), 5);
        assert_eq!(body["initial"], json!({"pcap": "", "features": []}));
        assert!(body["tools"]["tshark"].is_object());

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

        let response = router
            .clone()
            .oneshot(Request::builder().uri("/api/nope").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/nope?token=test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = body_json(response).await;
        assert_eq!(body["error"], "未找到");
    }

    #[tokio::test]
    async fn meta_exposes_scene_presets() {
        let (_dir, state) = test_state();
        let router = build_router(state);
        let response = router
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
        let presets = body["presets"].as_array().expect("presets array");
        assert_eq!(presets.len(), 6);
        let expected_ids = ["web", "creds", "c2", "ics", "logs", "full"];
        for (item, expected_id) in presets.iter().zip(expected_ids) {
            assert_eq!(item["id"], json!(expected_id));
            for field in ["title", "title_en", "description", "description_en"] {
                assert!(
                    item[field].as_str().is_some_and(|value| !value.is_empty()),
                    "{expected_id} missing {field}"
                );
            }
            let features = item["features"].as_array().expect("features");
            assert!(!features.is_empty(), "{expected_id} features empty");
            assert_eq!(
                item["count"].as_u64().expect("count") as usize,
                features.len(),
                "{expected_id} count"
            );
            for feature in features {
                let id = feature.as_str().expect("feature id");
                assert!(
                    registry::by_checkbox(id).is_some(),
                    "{expected_id} references unknown checkbox {id}"
                );
            }
        }
        let full = presets
            .iter()
            .find(|item| item["id"] == json!("full"))
            .expect("full preset");
        assert_eq!(full["count"], json!(57));
        let full_features: Vec<&str> = full["features"]
            .as_array()
            .expect("full features")
            .iter()
            .map(|value| value.as_str().expect("feature id"))
            .collect();
        assert_eq!(full_features.len(), 57);
        for feature in FEATURES {
            assert!(
                full_features.contains(&feature.checkbox),
                "full preset missing {}",
                feature.checkbox
            );
        }
        assert_eq!(body["features"].as_array().unwrap().len(), 57);
        assert_eq!(body["categories"].as_array().unwrap().len(), 14);
        assert_eq!(body["initial"], json!({"pcap": "", "features": []}));
    }

    #[tokio::test]
    async fn meta_exposes_builtin_samples_with_valid_features() {
        let (_dir, state) = test_state();
        let router = build_router(state);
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
        let samples = body["samples"].as_array().expect("meta.samples array");
        assert_eq!(samples.len(), 2);
        let ids: Vec<&str> = samples
            .iter()
            .map(|sample| sample["id"].as_str().expect("sample id"))
            .collect();
        assert_eq!(ids, vec!["pcap", "log"]);
        let known: std::collections::HashSet<&str> =
            FEATURES.iter().map(|feature| feature.checkbox).collect();
        let samples_dir = paths::assets_dir().join("samples");
        for sample in samples {
            for field in [
                "kind",
                "title",
                "title_en",
                "description",
                "description_en",
                "path",
            ] {
                assert!(
                    sample[field]
                        .as_str()
                        .map(|value| !value.trim().is_empty())
                        .unwrap_or(false),
                    "sample field {field} missing or empty: {sample}"
                );
            }
            let path = Path::new(sample["path"].as_str().unwrap());
            assert!(path.is_file(), "sample file missing: {}", path.display());
            assert!(
                path.starts_with(&samples_dir),
                "sample path should live under {}: {}",
                samples_dir.display(),
                path.display()
            );
            assert_eq!(sample["available"], true);
            let features = sample["features"].as_array().expect("sample features");
            assert!(!features.is_empty(), "sample features should not be empty");
            for feature in features {
                let name = feature.as_str().expect("sample feature string");
                assert!(
                    known.contains(name),
                    "sample feature {name} is not a valid checkBox"
                );
            }
        }
        let pcap = &samples[0];
        let pcap_features: Vec<&str> = pcap["features"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        for required in ["checkBox_10", "checkBox_30", "checkBox_39"] {
            assert!(
                pcap_features.contains(&required),
                "pcap sample missing {required}"
            );
        }
        let log = &samples[1];
        let log_features: Vec<&str> = log["features"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        for required in ["checkBox_61", "checkBox_62", "checkBox_63", "checkBox_64"] {
            assert!(
                log_features.contains(&required),
                "log sample missing {required}"
            );
        }
        assert_eq!(pcap["kind"], "pcap");
        assert_eq!(log["kind"], "log");
        assert_eq!(pcap["title_en"], "Sample capture: HTTP NTLM authentication");
        assert!(log["title"].as_str().unwrap().contains("示例日志"));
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
        let csp = response
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(csp.contains("script-src 'self' 'nonce-"));
        assert!(!csp.contains("script-src 'self' 'unsafe-inline'"));
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&bytes);
        assert!(!html.contains("__TOKEN__"));
        assert!(!html.contains("__NONCE__"));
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

    fn assert_security_headers(headers: &HeaderMap) {
        assert_eq!(
            headers.get("x-content-type-options").unwrap().to_str().unwrap(),
            "nosniff"
        );
        assert_eq!(
            headers.get("referrer-policy").unwrap().to_str().unwrap(),
            "no-referrer"
        );
        assert_eq!(
            headers.get("x-frame-options").unwrap().to_str().unwrap(),
            "DENY"
        );
        assert_eq!(
            headers.get("permissions-policy").unwrap().to_str().unwrap(),
            "camera=(), microphone=(), geolocation=()"
        );
        assert_eq!(
            headers
                .get("cross-origin-resource-policy")
                .unwrap()
                .to_str()
                .unwrap(),
            "same-origin"
        );
        assert_eq!(
            headers
                .get("cross-origin-opener-policy")
                .unwrap()
                .to_str()
                .unwrap(),
            "same-origin"
        );
        assert_eq!(
            headers
                .get("x-permitted-cross-domain-policies")
                .unwrap()
                .to_str()
                .unwrap(),
            "none"
        );
    }

    #[tokio::test]
    async fn security_headers_and_cache_policy_cover_index_api_and_static() {
        let (_dir, state) = test_state();
        let router = build_router(state);

        let response = router
            .clone()
            .oneshot(Request::builder().uri("/api/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_security_headers(response.headers());
        assert_eq!(
            response.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );

        let response = router
            .clone()
            .oneshot(Request::builder().uri("/api/meta").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_security_headers(response.headers());
        assert_eq!(
            response.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );
        assert!(response
            .headers()
            .get(CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("application/json"));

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
        assert_security_headers(response.headers());
        assert_eq!(
            response.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/nope?token=test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_security_headers(response.headers());
        assert_eq!(
            response.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );

        let response = router
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_security_headers(response.headers());
        assert_eq!(
            response.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );
        let csp = response
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
        assert!(csp.contains("script-src 'self' 'nonce-"), "{csp}");

        let response = router
            .clone()
            .oneshot(Request::builder().uri("/static/app.js").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_security_headers(response.headers());
        assert_eq!(
            response.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-cache"
        );
        let etag = response
            .headers()
            .get(ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(etag.starts_with('"') && etag.ends_with('"'), "{etag}");

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/static/app.js")
                    .header("If-None-Match", &etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
        assert_security_headers(response.headers());
        assert_eq!(
            response.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-cache"
        );
        assert_eq!(
            response.headers().get(ETAG).unwrap().to_str().unwrap(),
            etag
        );
        assert!(body_bytes(response).await.is_empty());

        let response = router
            .clone()
            .oneshot(Request::builder().uri("/static/style.css").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let style_etag = response
            .headers()
            .get(ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let weak = format!("W/{style_etag}");
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/static/style.css")
                    .header("If-None-Match", &weak)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED);

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/static/style.css")
                    .header("If-None-Match", "\"stale\"")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = router
            .clone()
            .oneshot(Request::builder().uri("/favicon.ico").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_security_headers(response.headers());
        assert_eq!(
            response.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-cache"
        );
        assert!(response.headers().get(ETAG).is_some());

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
        assert_security_headers(response.headers());
        assert_eq!(
            response.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/health")
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_security_headers(response.headers());
        assert_eq!(
            response.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );
    }

    #[test]
    fn host_policy_loopback_defaults_allow_loopback_hosts_only() {
        let policy = HostPolicy::loopback();
        for host in [
            "localhost",
            "LOCALHOST:8765",
            "127.0.0.1",
            "127.0.0.1:8765",
            "[::1]",
            "[::1]:8765",
            "localhost.",
        ] {
            assert!(policy.allows_host(host), "{host}");
        }
        for host in [
            "evil.com",
            "evil.com:8765",
            "localhost.evil.com",
            "127.0.0.1.evil.com",
            "127.0.0.1:notaport",
            "evil.com@localhost",
            "192.168.1.10:8765",
            "",
        ] {
            assert!(!policy.allows_host(host), "{host}");
        }
        assert!(policy.allows_request(None));
        assert!(policy.allows_request(Some("localhost:8765")));
        assert!(!policy.allows_request(Some("evil.com:8765")));
    }

    #[test]
    fn host_policy_non_loopback_defaults_to_any_and_honours_allow_list() {
        let open = HostPolicy::from_bind(false, "");
        assert!(open.allows_host("evil.com:8765"));
        assert!(open.allows_host("192.168.1.10"));
        assert!(open.allows_host("[fd00::1]:8765"));
        let open_blank = HostPolicy::from_bind(false, " , ");
        assert!(open_blank.allows_host("anything.test"));

        let restricted = HostPolicy::from_bind(false, " FNet.Example , 10.1.2.3:8765, [fd00::1] ");
        for host in [
            "fnet.example",
            "FNET.EXAMPLE:8765",
            "10.1.2.3",
            "10.1.2.3:8765",
            "[fd00::1]",
            "[fd00::1]:9000",
        ] {
            assert!(restricted.allows_host(host), "{host}");
        }
        for host in ["evil.com", "fnet.example.evil.com", "10.1.2.4", "[fd00::2]"] {
            assert!(!restricted.allows_host(host), "{host}");
        }

        let wildcard = HostPolicy::from_bind(false, "example.com, *");
        assert!(wildcard.allows_host("anything.test:1234"));

        let loopback_with_extra = HostPolicy::from_bind(true, "fnet.lan, 10.0.0.5:8765");
        for host in [
            "localhost:8765",
            "127.0.0.1",
            "[::1]:8765",
            "fnet.lan",
            "FNET.LAN:8765",
            "10.0.0.5",
        ] {
            assert!(loopback_with_extra.allows_host(host), "{host}");
        }
        assert!(!loopback_with_extra.allows_host("evil.com"));

        let loopback_wildcard = HostPolicy::from_bind(true, "*");
        assert!(loopback_wildcard.allows_host("anything.test"));

        let canonical_v6 = HostPolicy::from_bind(true, "[0:0:0:0:0:0:0:1]");
        assert!(canonical_v6.allows_host("[::1]:8765"));
    }

    #[test]
    fn origin_host_parsing_extracts_hostname_and_rejects_invalid() {
        assert_eq!(
            origin_host("http://localhost:8765").as_deref(),
            Some("localhost")
        );
        assert_eq!(
            origin_host("https://LOCALHOST").as_deref(),
            Some("localhost")
        );
        assert_eq!(
            origin_host("http://127.0.0.1:8765/").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(origin_host("http://[::1]:8765").as_deref(), Some("::1"));
        assert_eq!(origin_host("http://[::1]").as_deref(), Some("::1"));
        assert_eq!(
            origin_host("https://Example.COM:443").as_deref(),
            Some("example.com")
        );
        assert_eq!(origin_host("null"), None);
        assert_eq!(origin_host("NULL"), None);
        assert_eq!(origin_host("http://"), None);
        assert_eq!(origin_host("http://user@localhost"), None);
        assert_eq!(origin_host("file://localhost"), None);
        assert_eq!(origin_host("localhost:8765"), None);
        assert_eq!(origin_host(""), None);
    }

    #[tokio::test]
    async fn host_guard_blocks_dns_rebinding_and_preserves_security_headers() {
        let (_dir, state) = test_state();
        let router = build_router(state);

        for host in [
            "localhost",
            "localhost:8765",
            "127.0.0.1",
            "127.0.0.1:8765",
            "[::1]",
            "[::1]:8765",
        ] {
            let response = request_with(&router, "GET", "/", &[("Host", host)], "").await;
            assert_eq!(response.status(), StatusCode::OK, "{host}");
            let bytes = body_bytes(response).await;
            assert!(
                String::from_utf8_lossy(&bytes).contains("test-token"),
                "{host}"
            );
        }

        let response =
            request_with(&router, "GET", "/", &[("Host", "evil.com:8765")], "").await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_security_headers(response.headers());
        assert_eq!(
            response.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );
        let body = body_json(response).await;
        assert_eq!(body["ok"], false);
        assert!(!body.to_string().contains("test-token"));

        let response =
            request_with(&router, "GET", "/api/health", &[("Host", "evil.com")], "").await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_security_headers(response.headers());
        assert_eq!(
            response.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );

        let response = request_with(&router, "GET", "/api/health", &[], "").await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["ok"], true);
    }

    #[tokio::test]
    async fn host_guard_honours_allowed_hosts_and_non_loopback_bind() {
        let (_dir, state) = test_state();
        let router = build_router(state.with_allowed_hosts("fnet.lan, 10.0.0.5:8765"));
        let response =
            request_with(&router, "GET", "/api/health", &[("Host", "fnet.lan:8765")], "").await;
        assert_eq!(response.status(), StatusCode::OK);
        let response = request_with(
            &router,
            "GET",
            "/api/health",
            &[("Host", "10.0.0.5")],
            "",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let response =
            request_with(&router, "GET", "/api/health", &[("Host", "evil.com")], "").await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let (_dir2, state2) = test_state();
        let router2 = build_router(state2.with_host_policy(HostPolicy::from_bind(false, "")));
        let response = request_with(
            &router2,
            "GET",
            "/api/health",
            &[("Host", "evil.com:8765")],
            "",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        let (_dir3, state3) = test_state();
        let router3 = build_router(
            state3.with_host_policy(HostPolicy::from_bind(false, "fnet.example, 10.0.0.5")),
        );
        let response = request_with(
            &router3,
            "GET",
            "/api/health",
            &[("Host", "fnet.example:443")],
            "",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let response =
            request_with(&router3, "GET", "/api/health", &[("Host", "evil.com")], "").await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let (_dir4, state4) = test_state();
        let router4 = build_router(state4.with_host_policy(HostPolicy::from_bind(true, "*")));
        let response =
            request_with(&router4, "GET", "/api/health", &[("Host", "anything.test")], "").await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn origin_guard_blocks_cross_site_and_null_origin_writes() {
        let (_dir, state) = test_state();
        let router = build_router(state);
        let token = ("X-Fnet-Token", "test-token");
        let json = ("Content-Type", "application/json");
        let host = ("Host", "127.0.0.1:8765");
        let body = "{\"values\":{}}";

        let response = request_with(
            &router,
            "POST",
            "/api/config",
            &[host, token, json, ("Origin", "http://127.0.0.1:8765")],
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["ok"], true);

        let response = request_with(
            &router,
            "POST",
            "/api/config",
            &[host, token, json],
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        for origin in [
            "http://evil.com",
            "http://evil.com:8765",
            "http://localhost:8765",
            "null",
            "not-an-origin",
        ] {
            let response = request_with(
                &router,
                "POST",
                "/api/config",
                &[host, token, json, ("Origin", origin)],
                body,
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{origin}");
            assert_security_headers(response.headers());
            assert_eq!(
                response.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
                "no-store"
            );
            let parsed = body_json(response).await;
            assert_eq!(parsed["ok"], false, "{origin}");
        }

        let response = request_with(
            &router,
            "POST",
            "/api/config",
            &[host, token, json, ("Sec-Fetch-Site", "cross-site")],
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = request_with(
            &router,
            "POST",
            "/api/config",
            &[
                host,
                token,
                json,
                ("Sec-Fetch-Site", "same-origin"),
                ("Origin", "http://127.0.0.1:8765"),
            ],
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        let response = request_with(
            &router,
            "GET",
            "/api/health",
            &[host, ("Sec-Fetch-Site", "cross-site")],
            "",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        let host6 = ("Host", "[::1]:8765");
        let response = request_with(
            &router,
            "POST",
            "/api/config",
            &[host6, token, json, ("Origin", "http://[::1]:8765")],
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let response = request_with(
            &router,
            "POST",
            "/api/config",
            &[host6, token, json, ("Origin", "http://127.0.0.1:8765")],
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = request_with(
            &router,
            "POST",
            "/api/config",
            &[token, json, ("Origin", "http://127.0.0.1:8765")],
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn analyze_runs_job_and_endpoints_serve_results() {
        let (dir, state) = test_state();
        let capture = dir.path().join("cap.log");
        fs::write(&capture, "hello\n").unwrap();
        let router = build_router(state.clone());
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

        let mut finished = false;
        for _ in 0..300 {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/jobs/{job_id}?cursor=0"))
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
        assert!(body.get("truncated").is_some());
        assert!(body.get("kinds").is_some());

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/findings?job={job_id}&q=hello&limit=1"))
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let filtered = body_json(response).await;
        assert!(filtered["count"].as_u64().unwrap() >= 1);
        assert!(filtered["findings"].as_array().unwrap().len() <= 1);

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/findings?job={job_id}&q=no-such-finding"))
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let empty = body_json(response).await;
        assert_eq!(empty["count"], 0);
        assert_eq!(empty["findings"], json!([]));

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
        let bytes = body_bytes(response).await;
        assert!(String::from_utf8_lossy(&bytes).contains("# Fnet 分析报告"));

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/annotations")
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"job": job_id, "seq": 1, "status": "confirmed", "note": "report-cache-refresh"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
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
        let bytes = body_bytes(response).await;
        assert!(String::from_utf8_lossy(&bytes).contains("report-cache-refresh"));

        let output = state.jobs.get(&job_id).unwrap().lock().output_dir.clone();
        fs::write(output.join("artifact.txt"), b"zip-first").unwrap();
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/download?job={job_id}"))
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let first_zip = body_bytes(response).await;
        assert!(first_zip.starts_with(b"PK\x03\x04"));
        assert!(first_zip.windows(b"zip-first".len()).any(|w| w == b"zip-first"));
        fs::write(output.join("artifact.txt"), b"zip-second").unwrap();
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/download?job={job_id}"))
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let second_zip = body_bytes(response).await;
        assert!(second_zip.windows(b"zip-second".len()).any(|w| w == b"zip-second"));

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
                    .method("POST")
                    .uri("/api/analyze")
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

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/analyze")
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from("{not json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert!(body["error"].as_str().unwrap().contains("JSON 解析失败"));
    }

    #[tokio::test]
    async fn upload_raw_and_multipart_and_suffix_validation() {
        let _upload_guard = UPLOAD_TEST_LOCK.lock().await;
        let (dir, state) = test_state();
        let router = build_router(state.clone());
        let raw = b"hello\n";
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/upload")
                    .header("X-Fnet-Token", "test-token")
                    .header("X-Filename", "sample.log")
                    .body(Body::from(raw.to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["name"], "sample.log");
        assert_eq!(body["size"], raw.len());
        let path = body["path"].as_str().unwrap().to_string();
        assert!(Path::new(&path).is_file());
        assert_eq!(fs::read(&path).unwrap(), raw);

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/upload")
                    .header("X-Fnet-Token", "test-token")
                    .header("X-Filename", "evil.exe")
                    .body(Body::from(b"not a capture".to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert!(body["error"].as_str().unwrap().contains("仅支持"));

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/upload")
                    .body(Body::from(raw.to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = body_json(response).await;
        assert_eq!(body["error"], "无效的访问令牌");

        let boundary = "----fnetboundary1337";
        let mut multipart = Vec::new();
        multipart.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"multi.log\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        multipart.extend_from_slice(raw);
        multipart.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/upload")
                    .header("X-Fnet-Token", "test-token")
                    .header(
                        "Content-Type",
                        format!("multipart/form-data; boundary={boundary}"),
                    )
                    .body(Body::from(multipart))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["name"], "multi.log");
        assert_eq!(fs::read(body["path"].as_str().unwrap()).unwrap(), raw);
        let leftovers: Vec<_> = fs::read_dir(paths::cache_dir().join("uploads"))
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".part"))
            .collect();
        assert!(leftovers.is_empty());

        // Keylog upload writes [paths] tls_keylog and validates the content.
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/upload")
                    .header("X-Fnet-Token", "test-token")
                    .header("X-Filename", "browser.log")
                    .header("X-Kind", "keylog")
                    .body(Body::from(b"CLIENT_RANDOM aa bb\n".to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["kind"], "keylog");
        assert_eq!(body["config"], "tls_keylog");
        let keylog_path = body["path"].as_str().unwrap().to_string();
        assert!(Path::new(&keylog_path).is_file());
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/config")
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = body_json(response).await;
        assert_eq!(body["paths"]["tls_keylog"], keylog_path);

        {
            let mut config = state.config.lock();
            config.set("max_upload_mb", "1", "config");
        }
        let oversized = vec![b'a'; 1024 * 1024 + 1];
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/upload")
                    .header("X-Fnet-Token", "test-token")
                    .header("X-Filename", "too-big.log")
                    .body(Body::from(oversized))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert!(body["error"].as_str().unwrap().contains("大小限制"), "{body}");
        let leftovers: Vec<_> = fs::read_dir(paths::cache_dir().join("uploads"))
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".part"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = dir;
    }

    #[tokio::test]
    async fn config_roundtrip_and_annotations_and_action_errors() {
        let (_dir, state) = test_state();
        let router = build_router(state);
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/config")
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"section": "config", "values": {"winrm_port": "5986"}})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["config"]["config"]["winrm_port"], "5986");

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/action")
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(json!({"action": "rm_rf"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert!(body["error"].as_str().unwrap().contains("未知操作"));

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/decode")
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"text": "ZmxhZ3tkZWNvZGVfdGVzdH0="}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert!(body["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag == "flag{decode_test}"));
        assert!(body["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["label"] == "Base64"));
    }

    #[tokio::test]
    async fn annotations_and_batch_summary_shapes() {
        let (_dir, state) = test_state();
        let router = build_router(state);
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/batch")
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = body_json(response).await;
        assert_eq!(body["summary"]["total"], 0);
        assert_eq!(body["summary"]["paused"], false);
        assert_eq!(body["summary"]["pending"], json!([]));

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/annotations")
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(json!({"job": "0123456789abcdef", "seq": 1}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = body_json(response).await;
        assert_eq!(body["error"], "任务不存在");
    }

    #[tokio::test]
    async fn config_hot_reload_and_uploaded_fancy_rules_apply_to_new_jobs() {
        let _upload_guard = UPLOAD_TEST_LOCK.lock().await;
        let (dir, state) = test_state();
        let router = build_router(state.clone());
        let rules_text = "look = password=(?=secret)secret\nback = (\\w+)=\\1\n";
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/upload")
                    .header("X-Fnet-Token", "test-token")
                    .header("X-Kind", "rules")
                    .header("X-Filename", "fancy.txt")
                    .body(Body::from(rules_text.as_bytes().to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["count"], 2);
        let names: Vec<&str> = body["names"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(names.contains(&"look"), "{names:?}");
        assert!(names.contains(&"back"), "{names:?}");
        let uploaded = body["path"].as_str().unwrap().to_string();

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/rules")
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(json!({"file": uploaded}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["count"], 2);
        assert_eq!(body["file"], uploaded);

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/config")
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"section": "paths", "values": {"rules_file": uploaded}}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["config"]["paths"]["rules_file"], uploaded);

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/config")
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"section": "config", "values": {"winrm_port": "5986"}}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // The ToolBox / JobManager created before the POST share the live config.
        assert_eq!(state.toolbox.config.get("rules_file", "paths", ""), uploaded);
        assert_eq!(state.toolbox.config.get("winrm_port", "config", ""), "5986");
        let persisted = Config::new(Some(dir.path().join("config.ini")));
        assert_eq!(persisted.get("rules_file", "paths", ""), uploaded);
        assert_eq!(persisted.get("winrm_port", "config", ""), "5986");

        let capture = dir.path().join("hot.log");
        fs::write(&capture, "password=secret token=token\n").unwrap();
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/analyze")
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"pcap": capture.to_string_lossy(), "features": ["checkBox_10"]})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let job_id = body_json(response).await["job"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let mut finished = false;
        for _ in 0..300 {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/jobs/{job_id}?cursor=0"))
                        .header("X-Fnet-Token", "test-token")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let body = body_json(response).await;
            if body["job"]["status"] == "done" {
                finished = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(finished, "hot-config job did not finish");
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/findings?job={job_id}&kind=rule"))
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = body_json(response).await;
        assert_eq!(body["kinds"]["rule"], 2, "{body}");
        let summaries: Vec<String> = body["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["summary"].as_str().unwrap_or("").to_string())
            .collect();
        assert!(summaries.iter().any(|text| text.contains("look")), "{summaries:?}");
        assert!(summaries.iter().any(|text| text.contains("back")), "{summaries:?}");

        // Changing config afterwards does not disturb an existing finished job.
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/config")
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"section": "config", "values": {"winrm_port": "5985"}}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(state.toolbox.config.get("winrm_port", "config", ""), "5985");
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/jobs/{job_id}?cursor=0"))
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = body_json(response).await;
        assert_eq!(body["job"]["status"], "done");
    }

    #[tokio::test]
    async fn mcp_lists_tools_and_runs_analyze_on_log() {
        let (dir, state) = test_state();
        let capture = dir.path().join("sample.log");
        fs::write(&capture, "2026-01-01 00:00:00 INFO flag{mcp_test}\n").unwrap();
        let mut server = mcp::McpServer::new(
            state.config.lock().clone().into(),
            state.toolbox.clone(),
            state.jobs.clone(),
            String::new(),
            None,
        );
        let init = server
            .handle_message(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], mcp::PROTOCOL_VERSION);
        assert_eq!(init["result"]["serverInfo"]["name"], "fnet");
        assert!(server
            .handle_message(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .is_none());
        let tools = server
            .handle_message(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
            .unwrap();
        let names: Vec<&str> = tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec![
                "list_features",
                "analyze",
                "get_findings",
                "get_packet",
                "follow_stream",
                "compare_jobs",
                "get_report",
                "resume_job",
                "list_jobs",
                "decode",
                "get_topology",
                "get_annotations",
                "set_annotation",
                "get_stats",
                "get_log",
                "list_artifacts",
                "get_artifact"
            ]
        );
        let response = server
            .handle_message(json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "list_features", "arguments": {}}
            }))
            .unwrap();
        let payload: Value = serde_json::from_str(
            response["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(payload["count"], 57);
        assert_eq!(response["result"]["isError"], false);

        let response = server
            .handle_message(json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "analyze", "arguments": {
                    "pcap_path": capture.to_string_lossy(),
                    "features": ["checkBox_64"]
                }}
            }))
            .unwrap();
        assert!(response.get("error").is_none(), "{response}");
        let payload: Value = serde_json::from_str(
            response["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(payload["ok"], true, "{payload}");
        assert_eq!(payload["status"], "done");
        assert_eq!(payload["pcap_name"], "sample.log");
        assert_eq!(server.last_job_id, payload["job_id"].as_str().unwrap());
        assert!(Path::new(payload["report"].as_str().unwrap()).is_file());

        let response = server
            .handle_message(json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "get_report", "arguments": {}}
            }))
            .unwrap();
        let payload: Value = serde_json::from_str(
            response["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(payload["ok"], true);
        assert_eq!(payload["format"], "markdown");
        assert!(payload["content"].as_str().unwrap().contains("Fnet 分析报告"));

        let response = server
            .handle_message(json!({
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": {"name": "get_report", "arguments": {"format": "pdf"}}
            }))
            .unwrap();
        let payload: Value = serde_json::from_str(
            response["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(payload["ok"], false);
        assert!(payload["error"].as_str().unwrap().contains("不支持的报告格式"));

        let response = server
            .handle_message(json!({
                "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": {"name": "get_stats", "arguments": {"sub": "hierarchy"}}
            }))
            .unwrap();
        assert!(response.get("error").is_none(), "{response}");
        assert_eq!(response["result"]["isError"], false, "{response}");
        let payload: Value = serde_json::from_str(
            response["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(payload["ok"], true, "{payload}");
        assert_eq!(payload["kind"], "log");
        assert!(payload["items"].as_array().unwrap().iter().any(|item| item["label"] == "info"));

        let response = server
            .handle_message(json!({
                "jsonrpc": "2.0", "id": 8, "method": "tools/call",
                "params": {"name": "get_log", "arguments": {}}
            }))
            .unwrap();
        assert!(response.get("error").is_none(), "{response}");
        assert_eq!(response["result"]["isError"], false, "{response}");
        let payload: Value = serde_json::from_str(
            response["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(payload, response["result"]["structuredContent"]);
        assert_eq!(payload["ok"], true, "{payload}");
        assert_eq!(payload["job_id"], server.last_job_id);
        assert!(!payload["lines"].as_array().unwrap().is_empty(), "{payload}");

        let response = server
            .handle_message(json!({"jsonrpc": "2.0", "id": 9, "method": "nope"}))
            .unwrap();
        assert_eq!(response["error"]["code"], -32601);

        let response: Value = serde_json::from_str(&server.handle_line("{oops").unwrap()).unwrap();
        assert_eq!(response["error"]["code"], -32700);
        assert!(server.handle_line("   ").is_none());
    }

    #[test]
    fn parse_interfaces_matches_python() {
        let items = crate::live::parse_interfaces(
            "1. eth0\n2. wlan0 (Wi-Fi)\n4. en0 (Apple Wi-Fi - primary)\nCapturing on 'eth0'\n",
        );
        assert_eq!(items.len(), 3);
        assert_eq!(items[0]["name"], "eth0");
        assert_eq!(items[0]["description"], "");
        assert_eq!(items[1]["name"], "wlan0");
        assert_eq!(items[1]["description"], "Wi-Fi");
        assert_eq!(items[2]["index"], 4);
        assert_eq!(items[2]["description"], "Apple Wi-Fi - primary");
    }

    #[tokio::test]
    async fn live_capture_lifecycle_with_stub_tshark() {
        isolate_home();
        let dir = tempfile::tempdir().unwrap();
        let stub = dir.path().join("stub-tshark");
        let header = "d4c3b2a1020004000000000000000000ffff000001000000";
        let script = format!(
            "#!/usr/bin/env python3\nimport signal, sys, time\nfrom pathlib import Path\nargs = sys.argv[1:]\ntarget = args[args.index('-w') + 1]\nPath(target).write_bytes(bytes.fromhex('{header}'))\ndef _stop(*_):\n    sys.exit(0)\nsignal.signal(signal.SIGINT, _stop)\nprint('stub tshark started', flush=True)\nwhile True:\n    time.sleep(0.05)\n"
        );
        fs::write(&stub, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&stub).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&stub, perms).unwrap();
        }
        let mut config = Config::new(Some(dir.path().join("config.ini")));
        config.set("tshark", &stub.to_string_lossy(), "paths");
        let config = Arc::new(config);
        let toolbox = ToolBox::new(config.clone());
        let live = crate::live::LiveCapture::new(toolbox);

        let status = live.status();
        assert_eq!(status["running"], false);
        assert_eq!(status["path"], "");
        assert_eq!(status["size"], 0);
        assert_eq!(status["pid"], 0);
        assert_eq!(status["elapsed"], 0.0);

        assert_eq!(live.start("", "", "").unwrap_err(), "请选择抓包网卡");
        assert_eq!(live.start("eth0\n--help", "", "").unwrap_err(), "网卡名称非法");
        assert_eq!(
            live.start("eth0", "tcp\nhost 1.2.3.4", "").unwrap_err(),
            "抓包过滤器非法"
        );

        let started = live.start("eth0", "tcp port 80", "demo").unwrap();
        assert_eq!(started["running"], true);
        assert_eq!(started["interface"], "eth0");
        assert_eq!(started["filter"], "tcp port 80");
        assert!(started["pid"].as_i64().unwrap() > 0);
        let path = PathBuf::from(started["path"].as_str().unwrap());
        assert!(path.is_file());
        assert!(path.file_name().unwrap().to_string_lossy().starts_with("live-"));
        assert!(path.file_name().unwrap().to_string_lossy().contains("demo"));
        assert_eq!(path.parent().unwrap(), paths::cache_dir().join("live"));
        for _ in 0..100 {
            if live.status()["size"].as_u64().unwrap() == 24 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        }
        assert_eq!(live.status()["size"], 24);
        assert!(live.start("eth0", "", "").is_err());

        let stopped = live.stop();
        assert_eq!(stopped["running"], false);
        assert_eq!(stopped["interface"], "eth0");
        assert_eq!(stopped["filter"], "tcp port 80");
        assert_eq!(stopped["pid"], 0);
        assert_eq!(stopped["path"], started["path"]);
        assert_eq!(stopped["size"], 24);
        assert!(stopped["output"].as_str().unwrap().contains("stub tshark started"));
        let again = live.stop();
        assert_eq!(again["running"], false);
        assert_eq!(again["path"], stopped["path"]);

        live.start("mon0", "", "").unwrap();
        assert_eq!(live.status()["running"], true);
        live.shutdown();
        assert_eq!(live.status()["running"], false);
    }

    #[tokio::test]
    async fn capture_routes_report_errors_and_status() {
        let (_dir, state) = test_state();
        let router = build_router(state);
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/capture/status")
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = body_json(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["capture"]["running"], false);
        assert_eq!(body["capture"]["pid"], 0);

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/capture/start")
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(json!({"interface": ""}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert_eq!(body["error"], "请选择抓包网卡");

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/capture/interfaces")
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = body_json(response).await;
        assert_eq!(body["ok"], true);
        assert!(body["interfaces"].is_array());
    }

    #[test]
    fn tool_version_is_available_for_doctor() {
        if let Some(path) = fnet_core::tshark::find_tool("tshark", "") {
            let version = fnet_core::tshark::tool_version(&path, 10);
            assert!(!version.is_empty());
        }
    }

    // -- SMB3 hints / decrypt ------------------------------------------------

    const NETNTLMV2: &str = "alice::CORP:1122334455667788:aabbccddeeff00112233445566778899:0101000000000000";
    const NT_HASH_TEST: &str = "8846f7eaee8fb117ad06bdd830b7586c";
    const BASE_KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const CIPHER_KEY: &str = "a2f5e80e5d59103034f32e52f698e5ec";
    const SYNTH_USER: &str = "alice";
    const SYNTH_DOMAIN: &str = "LAB";
    const SYNTH_PASSWORD: &str = "Password123";
    const SYNTH_SESSION_KEY: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
        0xee, 0xff,
    ];

    fn prepared_findings(records: &[Value]) -> Vec<Value> {
        records
            .iter()
            .filter_map(|record| findings::normalise(record, "", ""))
            .map(|item| findings::to_json(&item))
            .collect()
    }

    fn hint_credential(
        frame: &str,
        user: &str,
        domain: &str,
        stream: &str,
        with_hash: bool,
    ) -> Value {
        let mut extra = json!({
            "protocol": "smb2",
            "account": format!("{domain}\\{user}"),
            "user": user,
            "domain": domain,
            "workstation": "WS01",
            "auth": "NTLM",
            "stream": stream,
            "server": "10.0.0.2:445",
        });
        if with_hash {
            extra["hash"] = json!(NETNTLMV2);
            extra["mode"] = json!("5600");
        }
        json!({
            "kind": "credential",
            "summary": format!("SMB 账号 {domain}\\{user}"),
            "frame": frame,
            "level": "good",
            "detail": "x",
            "extra": extra,
        })
    }

    fn hint_hash_finding(frame: &str, user: &str, domain: &str, stream: &str) -> Value {
        json!({
            "kind": "hash",
            "summary": format!("SMB NetNTLMv2 {domain}\\{user}"),
            "frame": frame,
            "level": "good",
            "detail": NETNTLMV2,
            "extra": {
                "protocol": "smb2",
                "account": format!("{domain}\\{user}"),
                "user": user,
                "domain": domain,
                "stream": stream,
                "hash": NETNTLMV2,
                "mode": "5600",
            },
        })
    }

    fn hint_encrypted_traffic(stream: &str, frame: &str) -> Value {
        json!({
            "kind": "protocol",
            "summary": "SMB3 加密流量",
            "frame": frame,
            "level": "warn",
            "detail": format!("stream={stream} 加密消息=40"),
            "extra": {
                "protocol": "smb2",
                "smb": "encrypted",
                "stream": stream,
                "session_id": "0x4000",
                "transforms": 40,
                "nonce": "01000000000000000000000000000000",
                "first_frame": frame,
            },
        })
    }

    fn hint_ntlm_password(password: &str, user: &str, domain: &str, frame: &str) -> Value {
        json!({
            "kind": "credential",
            "summary": format!("NTLM 密码 {password}"),
            "frame": frame,
            "level": "good",
            "detail": "NetNTLMv2 密码验证命中",
            "extra": {
                "kind": "ntlm-password",
                "account": format!("{domain}\\{user}"),
                "user": user,
                "domain": domain,
                "password": password,
            },
        })
    }

    fn hint_smb3_success(password: &str) -> Value {
        json!({
            "kind": "grade",
            "summary": format!("SMB3 解密成功（密码 {password:?}）"),
            "level": "good",
            "detail": format!("password={password} 解密 4 条"),
            "extra": {
                "protocol": "smb3",
                "password": password,
                "decrypted": 4,
                "sessions": 1,
                "session": {"0": {"stream": "3", "user": "alice", "session_key": CIPHER_KEY}},
            },
        })
    }

    fn saved_key(stream: &str, session_key: &str) -> smb3::KeyRecord {
        smb3::KeyRecord {
            stream: stream.into(),
            session_id: "0x4000".into(),
            cipher: "AES-GCM".into(),
            key_source: "ntlmv2+key-exchange:SMBC2SCipherKey:16".into(),
            session_key: session_key.into(),
            cipher_key: CIPHER_KEY.into(),
            user: "alice".into(),
            domain: "CORP".into(),
            decrypted: 4,
        }
    }

    fn ntlm_line(user: &str, domain: &str, seed: &str) -> String {
        format!(
            "{user}::{domain}:1122334455667788:{seed}00112233445566778899:{seed}aabbccddeeff"
        )
    }

    fn ntlm_hash_extract(user: &str, domain: &str, frame: &str) -> Value {
        let line = ntlm_line(user, domain, "aa");
        json!({
            "kind": "hash",
            "summary": format!("{domain}\\{user} NTLM HASH提取"),
            "frame": frame,
            "level": "good",
            "detail": line,
            "extra": {
                "protocol": "ntlm",
                "account": format!("{domain}\\{user}"),
                "domain": domain,
                "hash": line,
                "mode": "5600",
            },
        })
    }

    fn verified_hit(label: &str, password: &str, frame: &str) -> Value {
        json!({
            "kind": "credential",
            "summary": format!("NTLM 密码验证命中 {label}"),
            "frame": frame,
            "level": "good",
            "detail": format!("password={password}"),
            "extra": {
                "protocol": "smb2",
                "account": label,
                "password": password,
                "verified": true,
                "mode": "5600",
            },
        })
    }

    fn intel_account(user: &str, domain: &str, stream: &str, frame: &str) -> Value {
        let label = format!("{domain}\\{user}");
        json!({
            "kind": "credential",
            "summary": format!("SMB NTLM 账号 {label} (stream={stream})"),
            "frame": frame,
            "level": "good",
            "detail": format!("user={user} domain={domain} stream={stream}"),
            "extra": {
                "protocol": "smb2",
                "account": label,
                "user": user,
                "domain": domain,
                "stream": stream,
                "challenge": "1122334455667788",
                "nt_response": "aa".repeat(32),
                "session": {stream: {"stream": stream, "user": user}},
            },
        })
    }

    fn encrypted_with_identity(
        stream: &str,
        user: &str,
        domain: &str,
        frame: &str,
    ) -> Value {
        let label = format!("{domain}\\{user}");
        json!({
            "kind": "protocol",
            "summary": "SMB3 加密流量",
            "frame": frame,
            "level": "warn",
            "detail": format!("stream={stream} 加密消息=40"),
            "extra": {
                "protocol": "smb2",
                "smb": "encrypted",
                "stream": stream,
                "account": label,
                "user": user,
                "domain": domain,
                "hash": ntlm_line(user, domain, "bb"),
                "mode": "5600",
                "session_id": format!("0x8{stream}"),
                "first_frame": frame,
            },
        })
    }

    fn legacy_candidates(stream: &str, user: &str, domain: &str) -> Value {
        let label = format!("{domain}\\{user}");
        json!({
            "kind": "protocol",
            "summary": format!("SMB 候选密码 流 {stream}"),
            "level": "info",
            "detail": format!("账号={label} 样例=LEGACY_SENTINEL_{stream}"),
            "extra": {
                "protocol": "smb2",
                "stream": stream,
                "account": label,
                "candidates": (0..50)
                    .map(|index| format!("LEGACY_SENTINEL_{stream}_{index}"))
                    .collect::<Vec<_>>(),
            },
        })
    }

    fn legacy_negotiate(stream: &str) -> Value {
        json!({
            "kind": "protocol",
            "summary": "SMB 协商 SMB 3.1.1",
            "level": "info",
            "detail": format!("stream={stream}"),
            "extra": {
                "protocol": "smb2",
                "smb": "negotiate",
                "stream": stream,
                "dialect": "SMB 3.1.1",
            },
        })
    }

    fn screenshot_findings() -> Vec<Value> {
        vec![
            ntlm_hash_extract("Administrator", "LAB", "8"),
            ntlm_hash_extract("winuser", "LAB", "9"),
            legacy_candidates("0", "winuser", "LAB"),
            legacy_candidates("1", "Administrator", "LAB"),
            legacy_negotiate("0"),
            legacy_negotiate("1"),
            encrypted_with_identity("0", "winuser", "LAB", "21"),
            encrypted_with_identity("1", "Administrator", "LAB", "22"),
            intel_account("winuser", "LAB", "0", "12"),
            intel_account("Administrator", "LAB", "1", "14"),
            verified_hit("LAB\\winuser", "WinPass123", "33"),
            verified_hit("LAB\\Administrator", "AdminPass456", "34"),
        ]
    }

    fn hint_job(records: &[Value]) -> (tempfile::TempDir, JobManager, String) {
        isolate_home();
        let dir = tempfile::tempdir().unwrap();
        let config = Arc::new(Config::new(Some(dir.path().join("config.ini"))));
        let toolbox = ToolBox::new(config.clone());
        let jobs = JobManager::with_handlers(config, toolbox, Arc::new(handler_registry()))
            .with_cache_dir(dir.path().join("cache"));
        let capture = dir.path().join("sample.log");
        fs::write(&capture, "hello\n").unwrap();
        let job = jobs
            .create(
                &capture.to_string_lossy(),
                &["checkBox_10".to_string()],
                Map::new(),
                1,
            )
            .unwrap();
        let job_id = job.lock().id.clone();
        job.lock().findings = prepared_findings(records)
            .iter()
            .filter_map(|record| findings::normalise(record, "", ""))
            .collect();
        (dir, jobs, job_id)
    }

    #[test]
    fn smb_hints_shape_and_nothing_note() {
        let result = hint_collect(&[], "", &[], &[]);
        assert_eq!(result.as_object().unwrap().len(), 4);
        for field in SMB_HINT_FIELDS {
            assert_eq!(result["hints"][*field], "");
            assert_eq!(result["sources"][*field], "");
        }
        assert_eq!(result["accounts"], json!([]));
        assert_eq!(result["notes"], json!([SMB_NOTHING_NOTE]));
    }

    #[test]
    fn smb_hints_joins_account_password_and_stream() {
        let records = prepared_findings(&[
            hint_credential("12", "alice", "CORP", "3", true),
            hint_hash_finding("12", "alice", "CORP", "3"),
            hint_encrypted_traffic("3", "21"),
            hint_ntlm_password("Passw0rd!", "alice", "CORP", "33"),
        ]);
        let result = hint_collect(&records, "", &[], &[]);
        let hints = &result["hints"];
        assert_eq!(hints["user"], "alice");
        assert_eq!(hints["domain"], "CORP");
        assert_eq!(hints["stream"], "3");
        assert_eq!(hints["password"], "Passw0rd!");
        assert_eq!(result["sources"]["user"], "SMB NTLM 认证（帧 12）");
        assert_eq!(result["sources"]["password"], "NTLM 破解命中");
        assert!(result["sources"]["stream"]
            .as_str()
            .unwrap()
            .starts_with("SMB3 加密流量（帧 21）"));
        let accounts = result["accounts"].as_array().unwrap();
        assert_eq!(accounts.len(), 1, "{accounts:?}");
        let account = &accounts[0];
        assert_eq!(account.as_object().unwrap().len(), 8);
        assert_eq!(account["hash"], NETNTLMV2);
        assert_eq!(account["mode"], "5600");
        assert_eq!(account["password"], "Passw0rd!");
        let notes = result["notes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(notes.contains("账号 CORP\\alice 来自"), "{notes}");
        assert!(notes.contains("TCP 流 3 来自"), "{notes}");
    }

    #[test]
    fn smb_hints_netntlmv2_never_lands_in_nt_hash() {
        let records = prepared_findings(&[
            hint_credential("12", "alice", "CORP", "3", true),
            hint_hash_finding("12", "alice", "CORP", "3"),
        ]);
        let result = hint_collect(&records, "", &[], &[]);
        assert_eq!(result["hints"]["nt_hash"], "");
        assert_eq!(result["accounts"][0]["nt_hash"], "");
        assert_eq!(result["accounts"][0]["hash"], NETNTLMV2);

        let record = json!({
            "kind": "credential",
            "summary": "SMB 账号 CORP\\alice",
            "frame": "12",
            "extra": {
                "protocol": "smb2",
                "account": "CORP\\alice",
                "user": "alice",
                "domain": "CORP",
                "stream": "3",
                "nt_hash": NT_HASH_TEST.to_uppercase(),
            },
        });
        let records = prepared_findings(&[record, hint_encrypted_traffic("3", "21")]);
        let result = hint_collect(&records, "", &[], &[]);
        assert_eq!(result["hints"]["nt_hash"], NT_HASH_TEST);
        assert_eq!(result["accounts"][0]["nt_hash"], NT_HASH_TEST);
        assert!(result["sources"]["nt_hash"]
            .as_str()
            .unwrap()
            .starts_with("SMB 账号发现"));
    }

    #[test]
    fn smb_hints_smb3_success_password_and_stringified_session() {
        let records = prepared_findings(&[
            hint_credential("12", "alice", "CORP", "3", false),
            hint_encrypted_traffic("3", "21"),
            hint_smb3_success("Passw0rd!"),
        ]);
        let result = hint_collect(&records, "", &[], &[]);
        assert_eq!(result["hints"]["password"], "Passw0rd!");
        assert_eq!(result["sources"]["password"], "SMB3 智能串联解密成功");
        assert_eq!(result["hints"]["session_key"], "");
        assert_eq!(result["hints"]["nt_hash"], "");

        let records = prepared_findings(&[hint_smb3_success("Passw0rd!")]);
        let result = hint_collect(&records, "", &[], &[]);
        assert_eq!(result["hints"]["password"], "Passw0rd!");
        assert_eq!(result["sources"]["password"], "SMB3 智能串联解密成功");
        assert_eq!(result["hints"]["user"], "");
        assert_eq!(result["accounts"].as_array().unwrap().len(), 1);
        assert_eq!(
            result["accounts"][0]["source"],
            "SMB3 智能串联解密成功"
        );
    }

    #[test]
    fn smb_hints_ambiguous_password_ignored() {
        let records = prepared_findings(&[
            hint_credential("12", "alice", "CORP", "3", false),
            hint_credential("14", "bob", "CORP", "4", false),
            hint_smb3_success("Passw0rd!"),
        ]);
        let result = hint_collect(&records, "", &[], &[]);
        assert_eq!(result["hints"]["password"], "");
        let notes = result["notes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(notes.contains("忽略"), "{notes}");
    }

    #[test]
    fn smb_hints_hash_without_password_tells_user_to_crack() {
        let records = prepared_findings(&[
            hint_credential("12", "alice", "CORP", "3", true),
            hint_encrypted_traffic("3", "21"),
        ]);
        let result = hint_collect(&records, "", &[], &[]);
        assert_eq!(result["hints"]["password"], "");
        assert_eq!(result["hints"]["user"], "alice");
        let notes = result["notes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(notes.contains("5600"), "{notes}");
    }

    #[test]
    fn smb_hints_cracked_entry_attaches_case_insensitively() {
        let records = prepared_findings(&[
            hint_credential("12", "alice", "CORP", "3", false),
            hint_encrypted_traffic("3", "21"),
        ]);
        let cracked = vec![json!({
            "user": "ALICE",
            "domain": "corp",
            "password": "hunter2",
            "stream": "3",
            "source": "hashcat 任务 7",
        })];
        let result = hint_collect(&records, "", &cracked, &[]);
        assert_eq!(result["hints"]["password"], "hunter2");
        assert_eq!(result["sources"]["password"], "hashcat 任务 7");
        assert_eq!(result["accounts"][0]["password"], "hunter2");

        let cracked = vec![json!({
            "user": "bob",
            "domain": "LAB",
            "password": "x",
            "stream": "5",
            "source": "本地 NTLM 破解",
        })];
        let result = hint_collect(&[], "", &cracked, &[]);
        assert_eq!(result["hints"]["user"], "bob");
        assert_eq!(result["hints"]["domain"], "LAB");
        assert_eq!(result["hints"]["password"], "x");
    }

    #[test]
    fn smb_hints_saved_keys_selection() {
        let records = prepared_findings(&[
            hint_credential("12", "alice", "CORP", "3", false),
            hint_encrypted_traffic("3", "21"),
        ]);
        let keys = vec![
            saved_key("7", NT_HASH_TEST),
            saved_key("3", BASE_KEY),
        ];
        let result = hint_collect(&records, "", &[], &keys);
        assert_eq!(result["hints"]["session_key"], BASE_KEY);
        assert_eq!(
            result["sources"]["session_key"],
            "上次 SMB3 解密（smb3_keys.txt）"
        );
        let notes = result["notes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(notes.contains("会话密钥来自"), "{notes}");

        let records = prepared_findings(&[hint_credential("12", "alice", "CORP", "3", false)]);
        let keys = vec![saved_key("3", BASE_KEY), saved_key("7", NT_HASH_TEST)];
        let result = hint_collect(&records, "7", &[], &keys);
        assert_eq!(result["hints"]["session_key"], NT_HASH_TEST);
        assert_eq!(result["hints"]["stream"], "7");

        let keys = vec![saved_key("3", BASE_KEY)];
        let result = hint_collect(&[], "", &[], &keys);
        assert_eq!(result["hints"]["session_key"], BASE_KEY);

        let keys = vec![saved_key("3", "zzzz"), saved_key("9", BASE_KEY)];
        let result = hint_collect(&[], "", &[], &keys);
        assert_eq!(result["hints"]["session_key"], BASE_KEY);
        let keys = vec![saved_key("3", ""), saved_key("9", "不是十六进制")];
        let result = hint_collect(&[], "", &[], &keys);
        assert_eq!(result["hints"]["session_key"], "");
        assert_eq!(result["sources"]["session_key"], "");

        let records = prepared_findings(&[
            hint_credential("12", "alice", "CORP", "3", false),
            hint_encrypted_traffic("3", "21"),
        ]);
        let keys = vec![saved_key("0", NT_HASH_TEST), saved_key("1", BASE_KEY)];
        let result = hint_collect(&records, "9", &[], &keys);
        assert_eq!(result["hints"]["session_key"], "");
        let notes = result["notes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(notes.contains("会话密钥"), "{notes}");
        assert!(notes.contains("忽略"), "{notes}");
    }

    #[test]
    fn smb_hints_screenshot_multiple_streams_no_cross_account() {
        let records = prepared_findings(&screenshot_findings());
        let result = hint_collect(&records, "0", &[], &[]);
        assert_eq!(result["hints"]["user"], "winuser");
        assert_eq!(result["hints"]["domain"], "LAB");
        assert_eq!(result["hints"]["stream"], "0");
        assert_eq!(result["hints"]["password"], "WinPass123");
        assert_ne!(result["hints"]["password"], "AdminPass456");
        assert_eq!(result["hints"]["nt_hash"], "");
        let account = result["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["user"] == "winuser")
            .unwrap();
        assert_eq!(account["stream"], "0");
        assert_eq!(account["password"], "WinPass123");
        assert_eq!(account["hash"], ntlm_line("winuser", "LAB", "aa"));
        assert_eq!(account["mode"], "5600");

        let result = hint_collect(&records, "1", &[], &[]);
        assert_eq!(result["hints"]["user"], "Administrator");
        assert_eq!(result["hints"]["password"], "AdminPass456");
        assert_eq!(result["hints"]["stream"], "1");

        let first = hint_collect(&records, "", &[], &[]);
        let reversed_records = prepared_findings(
            &screenshot_findings().into_iter().rev().collect::<Vec<_>>(),
        );
        let second = hint_collect(&reversed_records, "", &[], &[]);
        assert_eq!(first["hints"], second["hints"]);
        assert_eq!(first["hints"]["stream"], "0");
        assert_eq!(first["hints"]["user"], "winuser");
        let notes = first["notes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(notes.contains("2 条 SMB3 加密流"), "{notes}");
        assert_eq!(first["accounts"].as_array().unwrap().len(), 2);
        let blob = serde_json::to_string(&first).unwrap();
        assert!(!blob.contains("LEGACY_SENTINEL"), "{blob}");
        for account in first["accounts"].as_array().unwrap() {
            let expected = if account["user"] == "winuser" {
                "WinPass123"
            } else {
                "AdminPass456"
            };
            assert_eq!(account["password"], expected);
            assert_eq!(account["nt_hash"], "");
        }
    }

    #[test]
    fn smb_hints_guards_and_caps() {
        let colon_line = vec!["ab"; 16].join(":");
        let record = json!({
            "kind": "credential",
            "summary": "SMB 账号 CORP\\alice",
            "extra": {
                "protocol": "smb2",
                "user": "alice",
                "domain": "CORP",
                "stream": "3",
                "hash": colon_line,
            },
        });
        let records = prepared_findings(&[record]);
        let result = hint_collect(&records, "", &[], &[]);
        assert_eq!(result["hints"]["nt_hash"], "");
        assert_eq!(result["accounts"][0]["hash"], colon_line);

        let records: Vec<Value> = (0..100)
            .map(|index| {
                json!({
                    "kind": "credential",
                    "summary": format!("SMB 账号 LAB\\u{index}"),
                    "extra": {
                        "protocol": "smb2",
                        "user": format!("u{index}"),
                        "domain": "LAB",
                        "stream": (index % 3).to_string(),
                        "hash": ntlm_line(&format!("u{index}"), "LAB", "aa"),
                    },
                })
            })
            .collect();
        let records = prepared_findings(&records);
        let result = hint_collect(&records, "", &[], &[]);
        let accounts = result["accounts"].as_array().unwrap();
        assert!(accounts.len() <= 64);
        assert!(result["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|note| note.as_str().unwrap_or("").contains("64")));
        let keys: Vec<(String, String, String)> = accounts
            .iter()
            .map(|item| {
                (
                    item["stream"].as_str().unwrap().to_string(),
                    item["user"].as_str().unwrap().to_string(),
                    item["domain"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        let mut sorted = keys.clone();
        sorted.sort_by_key(|(stream, user, domain)| {
            (
                stream.parse::<i64>().unwrap_or(1_000_000_000),
                user.clone(),
                domain.clone(),
            )
        });
        assert_eq!(keys, sorted);
        assert!(result["notes"].as_array().unwrap().len() <= SMB_MAX_NOTES);
    }

    #[test]
    fn smb_hints_for_job_reads_findings_and_key_file() {
        let (_dir, jobs, job_id) = hint_job(&[
            hint_credential("12", "alice", "CORP", "3", false),
            hint_encrypted_traffic("3", "21"),
        ]);
        let output = jobs.output_dir_for(&job_id).unwrap();
        fs::write(
            output.join(smb3::KEYS_FILE_NAME),
            smb3::keys_file_text(&[saved_key("3", BASE_KEY)]),
        )
        .unwrap();
        let result = smb_hints_for_job(&jobs, &job_id, "", &[]);
        assert_eq!(result["hints"]["user"], "alice");
        assert_eq!(result["hints"]["domain"], "CORP");
        assert_eq!(result["hints"]["stream"], "3");
        assert_eq!(result["hints"]["session_key"], BASE_KEY);
        assert_eq!(
            result["sources"]["session_key"],
            "上次 SMB3 解密（smb3_keys.txt）"
        );

        let result = smb_hints_for_job(&jobs, &job_id, "9", &[]);
        assert_eq!(result["hints"]["stream"], "9");

        let missing = smb_hints_for_job(&jobs, "0123456789abcdef", "", &[]);
        assert_eq!(missing["accounts"], json!([]));
        assert_eq!(missing["notes"], json!([SMB_NOTHING_NOTE]));
    }

    // -- synthetic SMB3 capture for endpoint tests --------------------------

    fn push_u16_le(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32_le(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u64_le(out: &mut Vec<u8>, value: u64) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn synth_header(command: u16, flags: u32, message_id: u64, session_id: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(b"\xfeSMB");
        push_u16_le(&mut out, 64);
        push_u16_le(&mut out, 1);
        push_u32_le(&mut out, 0);
        push_u16_le(&mut out, command);
        push_u16_le(&mut out, 1);
        push_u32_le(&mut out, flags);
        push_u32_le(&mut out, 0);
        push_u64_le(&mut out, message_id);
        push_u32_le(&mut out, 0);
        push_u32_le(&mut out, 0);
        push_u64_le(&mut out, session_id);
        out.extend_from_slice(&[0u8; 16]);
        out
    }

    fn synth_nbss(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![
            0u8,
            (payload.len() >> 16) as u8,
            (payload.len() >> 8) as u8,
            payload.len() as u8,
        ];
        out.extend_from_slice(payload);
        out
    }

    fn synth_negotiate_request() -> Vec<u8> {
        let mut body = Vec::new();
        push_u16_le(&mut body, 36);
        push_u16_le(&mut body, 1);
        push_u16_le(&mut body, 0x03);
        push_u16_le(&mut body, 0);
        push_u32_le(&mut body, 0x40);
        body.extend_from_slice(&[0u8; 16]);
        push_u32_le(&mut body, 0);
        push_u32_le(&mut body, 0);
        push_u16_le(&mut body, 0x0311);
        let mut message = synth_header(0, 0, 1, 1);
        message.extend_from_slice(&body);
        message
    }

    fn synth_negotiate_response() -> Vec<u8> {
        let mut body = Vec::new();
        push_u16_le(&mut body, 65);
        push_u16_le(&mut body, 0x03);
        push_u16_le(&mut body, 0x0311);
        push_u16_le(&mut body, 0);
        body.extend_from_slice(&[0u8; 16]);
        push_u32_le(&mut body, 0x40);
        push_u32_le(&mut body, 0);
        let mut message = synth_header(0, 0x1, 1, 1);
        message.extend_from_slice(&body);
        message
    }

    fn synth_put_ntlm(
        blob: &mut [u8],
        payload: &mut Vec<u8>,
        offset: &mut usize,
        length_at: usize,
        offset_at: usize,
        value: &[u8],
    ) {
        let length = value.len() as u16;
        blob[length_at..length_at + 2].copy_from_slice(&length.to_le_bytes());
        blob[length_at + 2..length_at + 4].copy_from_slice(&length.to_le_bytes());
        blob[offset_at..offset_at + 4].copy_from_slice(&(*offset as u32).to_le_bytes());
        payload.extend_from_slice(value);
        *offset += value.len();
    }

    fn synth_type3(nt_response: &[u8], encrypted_key: &[u8]) -> Vec<u8> {
        let domain = utf16le(SYNTH_DOMAIN);
        let user = utf16le(SYNTH_USER);
        let workstation: Vec<u8> = Vec::new();
        let mut blob = vec![0u8; 64];
        blob[0..8].copy_from_slice(b"NTLMSSP\0");
        blob[8..12].copy_from_slice(&3u32.to_le_bytes());
        let mut offset = 64usize;
        let mut payload: Vec<u8> = Vec::new();
        synth_put_ntlm(&mut blob, &mut payload, &mut offset, 28, 32, &domain);
        synth_put_ntlm(&mut blob, &mut payload, &mut offset, 36, 40, &user);
        synth_put_ntlm(&mut blob, &mut payload, &mut offset, 44, 48, &workstation);
        synth_put_ntlm(&mut blob, &mut payload, &mut offset, 20, 24, nt_response);
        synth_put_ntlm(&mut blob, &mut payload, &mut offset, 52, 56, encrypted_key);
        blob[60..64].copy_from_slice(&(0x00088235u32 | 0x40000000).to_le_bytes());
        let mut out = blob;
        out.extend_from_slice(&payload);
        out
    }

    fn synth_session_setup_request(blob: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        push_u16_le(&mut body, 25);
        body.push(0);
        body.push(1);
        push_u32_le(&mut body, 0);
        push_u32_le(&mut body, 0);
        push_u16_le(&mut body, 64 + 24);
        push_u16_le(&mut body, blob.len() as u16);
        push_u64_le(&mut body, 0);
        body.extend_from_slice(blob);
        let mut message = synth_header(1, 0, 2, 1);
        message.extend_from_slice(&body);
        message
    }

    fn synth_session_setup_response() -> Vec<u8> {
        let mut body = Vec::new();
        push_u16_le(&mut body, 9);
        body.push(0);
        body.push(0);
        push_u32_le(&mut body, 0);
        push_u32_le(&mut body, 0);
        push_u16_le(&mut body, 64);
        push_u16_le(&mut body, 0);
        push_u64_le(&mut body, 0);
        let mut message = synth_header(1, 0x1, 2, 0x41);
        message.extend_from_slice(&body);
        message
    }

    fn synth_preauth_hash(messages: &[&[u8]]) -> Vec<u8> {
        let mut digest = vec![0u8; 64];
        for raw in messages {
            let mut raw = raw.to_vec();
            if raw.len() >= 64 {
                for byte in &mut raw[48..64] {
                    *byte = 0;
                }
            }
            let mut input = digest.clone();
            input.extend_from_slice(&raw);
            digest = fnet_features::crypto_w1e::sha512(&input).to_vec();
        }
        digest
    }

    fn synth_transform(key: &[u8], plaintext: &[u8], session_id: u64) -> Vec<u8> {
        let nonce: [u8; 16] = [
            1, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11, 0x11, 0x11, 0, 0, 0, 0,
        ];
        let mut header = Vec::with_capacity(52);
        header.extend_from_slice(b"\xfdSMB");
        header.extend_from_slice(&[0u8; 16]);
        header.extend_from_slice(&nonce);
        header.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        header.extend_from_slice(&[0u8, 0u8]);
        header.extend_from_slice(&1u16.to_le_bytes());
        header.extend_from_slice(&session_id.to_le_bytes());
        let aad = header[20..52].to_vec();
        let sealed = aes_gcm_encrypt(plaintext, key, &nonce[..12], &aad, 16);
        let split = sealed.len() - 16;
        header[4..20].copy_from_slice(&sealed[split..]);
        let mut out = header;
        out.extend_from_slice(&sealed[..split]);
        out
    }

    fn synth_create_request(name: &str, message_id: u64) -> Vec<u8> {
        let raw = utf16le(name);
        let mut body = Vec::new();
        push_u16_le(&mut body, 57);
        body.push(0);
        body.push(0);
        push_u32_le(&mut body, 2);
        push_u64_le(&mut body, 0);
        push_u64_le(&mut body, 0);
        for _ in 0..5 {
            push_u32_le(&mut body, 0);
        }
        push_u16_le(&mut body, 64 + 56);
        push_u16_le(&mut body, raw.len() as u16);
        push_u32_le(&mut body, 0);
        push_u32_le(&mut body, 0);
        body.extend_from_slice(&raw);
        let mut message = synth_header(5, 0, message_id, 1);
        message.extend_from_slice(&body);
        message
    }

    fn synth_create_response(file_id: &[u8], message_id: u64) -> Vec<u8> {
        let mut body = Vec::new();
        push_u16_le(&mut body, 89);
        body.push(0);
        body.push(0);
        push_u32_le(&mut body, 1);
        for _ in 0..6 {
            push_u64_le(&mut body, 0);
        }
        push_u32_le(&mut body, 0x20);
        push_u32_le(&mut body, 0);
        body.extend_from_slice(file_id);
        push_u32_le(&mut body, 0);
        push_u32_le(&mut body, 0);
        let mut message = synth_header(5, 0x1, message_id, 1);
        message.extend_from_slice(&body);
        message
    }

    fn synth_read_request(file_id: &[u8], length: u32, message_id: u64) -> Vec<u8> {
        let mut body = Vec::new();
        push_u16_le(&mut body, 49);
        body.push(0);
        body.push(0);
        push_u32_le(&mut body, length);
        push_u64_le(&mut body, 0);
        body.extend_from_slice(file_id);
        push_u32_le(&mut body, 0);
        push_u32_le(&mut body, 0);
        push_u16_le(&mut body, 0);
        push_u16_le(&mut body, 0);
        push_u32_le(&mut body, 0);
        let mut message = synth_header(8, 0, message_id, 1);
        message.extend_from_slice(&body);
        message
    }

    fn synth_read_response(data: &[u8], message_id: u64) -> Vec<u8> {
        let mut body = Vec::new();
        push_u16_le(&mut body, 17);
        body.push(64 + 16);
        body.push(0);
        push_u32_le(&mut body, data.len() as u32);
        push_u32_le(&mut body, 0);
        push_u32_le(&mut body, 0);
        body.extend_from_slice(data);
        let mut message = synth_header(8, 0x1, message_id, 1);
        message.extend_from_slice(&body);
        message
    }

    fn ip_checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut chunks = data.chunks_exact(2);
        for chunk in &mut chunks {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        let remainder = chunks.remainder();
        if !remainder.is_empty() {
            sum += (remainder[0] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn tcp_ip_packet(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = Vec::with_capacity(20 + payload.len());
        tcp.extend_from_slice(&sport.to_be_bytes());
        tcp.extend_from_slice(&dport.to_be_bytes());
        tcp.extend_from_slice(&seq.to_be_bytes());
        tcp.extend_from_slice(&ack.to_be_bytes());
        tcp.push(0x50);
        tcp.push(0x18);
        tcp.extend_from_slice(&0xffffu16.to_be_bytes());
        tcp.extend_from_slice(&0u16.to_be_bytes());
        tcp.extend_from_slice(&0u16.to_be_bytes());
        tcp.extend_from_slice(payload);
        let tcp_len = tcp.len() as u16;
        let mut pseudo = Vec::with_capacity(12 + tcp.len());
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&tcp_len.to_be_bytes());
        pseudo.extend_from_slice(&tcp);
        let checksum = ip_checksum(&pseudo);
        tcp[16..18].copy_from_slice(&checksum.to_be_bytes());
        let total_len = (20 + tcp.len()) as u16;
        let mut ip = Vec::with_capacity(20);
        ip.push(0x45);
        ip.push(0);
        ip.extend_from_slice(&total_len.to_be_bytes());
        ip.extend_from_slice(&1u16.to_be_bytes());
        ip.extend_from_slice(&0x4000u16.to_be_bytes());
        ip.push(64);
        ip.push(6);
        ip.extend_from_slice(&0u16.to_be_bytes());
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&dst);
        let header_checksum = ip_checksum(&ip);
        ip[10..12].copy_from_slice(&header_checksum.to_be_bytes());
        let mut packet = ip;
        packet.extend_from_slice(&tcp);
        packet
    }

    fn write_pcap(path: &Path, frames: &[(u32, Vec<u8>)]) {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&4u16.to_le_bytes());
        bytes.extend_from_slice(&0i32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&65535u32.to_le_bytes());
        bytes.extend_from_slice(&101u32.to_le_bytes());
        for (frame, packet) in frames {
            bytes.extend_from_slice(&(1_700_000_000u32 + frame).to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            bytes.extend_from_slice(packet);
        }
        fs::write(path, bytes).unwrap();
    }

    fn write_smb3_pcap(path: &Path, password: &str) {
        let nt_hash = smb3::nt_hash_from_password(password);
        let response_key = hmac_md5(
            &nt_hash,
            &utf16le(&(SYNTH_USER.to_uppercase() + SYNTH_DOMAIN)),
        );
        let challenge = hex::decode("1122334455667788").unwrap();
        let mut nt_blob = hex::decode("0101000000000000").unwrap();
        nt_blob.extend_from_slice(&[0x22u8; 8]);
        let mut challenge_blob = challenge;
        challenge_blob.extend_from_slice(&nt_blob);
        let proof = hmac_md5(&response_key, &challenge_blob);
        let mut nt_response = proof.clone();
        nt_response.extend_from_slice(&nt_blob);
        let session_base = hmac_md5(&response_key, &proof);
        let exchange = hmac_md5(&session_base, b"session key exchange");
        let encrypted_key = rc4(&exchange, &SYNTH_SESSION_KEY);
        let blob = synth_type3(&nt_response, &encrypted_key);

        let neg_req = synth_negotiate_request();
        let neg_resp = synth_negotiate_response();
        let ses_req = synth_session_setup_request(&blob);
        let ses_resp = synth_session_setup_response();
        let preauth = synth_preauth_hash(&[&neg_req, &neg_resp, &ses_req, &ses_resp]);
        let c2s_key = smb3::kdf(&SYNTH_SESSION_KEY, "SMBC2SCipherKey", &preauth, 16);
        let s2c_key = smb3::kdf(&SYNTH_SESSION_KEY, "SMBS2CCipherKey", &preauth, 16);
        let file_id: Vec<u8> = (0u8..16).collect();
        let payload = b"flag{smb3_decrypted}";
        let client = vec![
            neg_req,
            ses_req,
            synth_transform(&c2s_key, &synth_create_request("docs\\secret.txt", 3), 0x41),
            synth_transform(&c2s_key, &synth_read_request(&file_id, payload.len() as u32, 4), 0x41),
        ];
        let server = vec![
            neg_resp,
            ses_resp,
            synth_transform(&s2c_key, &synth_create_response(&file_id, 3), 0x41),
            synth_transform(&s2c_key, &synth_read_response(payload, 4), 0x41),
        ];

        let mut frames: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut cseq = 1000u32;
        let mut sseq = 5000u32;
        for index in 0..client.len() {
            let cdata = synth_nbss(&client[index]);
            frames.push((
                1 + (index as u32) * 2,
                tcp_ip_packet(
                    [10, 0, 0, 1],
                    [10, 0, 0, 2],
                    50000,
                    445,
                    cseq,
                    sseq,
                    &cdata,
                ),
            ));
            cseq = cseq.wrapping_add(cdata.len() as u32);
            if index < server.len() {
                let sdata = synth_nbss(&server[index]);
                frames.push((
                    2 + (index as u32) * 2,
                    tcp_ip_packet(
                        [10, 0, 0, 2],
                        [10, 0, 0, 1],
                        445,
                        50000,
                        sseq,
                        cseq,
                        &sdata,
                    ),
                ));
                sseq = sseq.wrapping_add(sdata.len() as u32);
            }
        }
        write_pcap(path, &frames);
    }

    async fn post_json(router: &Router, uri: &str, payload: Value) -> (StatusCode, Value) {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("X-Fnet-Token", "test-token")
                    .header("Content-Type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        (status, body_json(response).await)
    }

    async fn get_json(router: &Router, uri: &str) -> (StatusCode, Value) {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        (status, body_json(response).await)
    }

    #[tokio::test]
    async fn smb_decrypt_endpoint_validation_and_errors() {
        if fnet_core::tshark::find_tool("tshark", "").is_none() {
            return;
        }
        let (dir, state) = test_state();
        let capture = dir.path().join("smb2_deep.pcap");
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("tests")
            .join("data")
            .join("smb2_deep.pcap");
        fs::copy(&source, &capture).unwrap();
        let job = state
            .jobs
            .create(
                &capture.to_string_lossy(),
                &["checkBox_49".to_string()],
                Map::new(),
                1,
            )
            .unwrap();
        let job_id = job.lock().id.clone();

        let empty_capture = dir.path().join("no_payload.pcap");
        write_pcap(
            &empty_capture,
            &[(
                1,
                tcp_ip_packet([10, 0, 0, 1], [10, 0, 0, 2], 50000, 445, 1000, 5000, &[]),
            )],
        );
        let empty_job = state
            .jobs
            .create(
                &empty_capture.to_string_lossy(),
                &["checkBox_49".to_string()],
                Map::new(),
                1,
            )
            .unwrap();
        let empty_job_id = empty_job.lock().id.clone();

        let router = build_router(state);

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/smb/decrypt")
                    .header("Content-Type", "application/json")
                    .body(Body::from(json!({"job": job_id}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let (status, body) = post_json(&router, "/api/smb/decrypt", json!({})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["ok"], false);
        assert!(body["error"].as_str().unwrap().contains("缺少任务 ID"));

        let (status, body) = post_json(
            &router,
            "/api/smb/decrypt",
            json!({"job": "0123456789abcdef"}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["ok"], false);
        assert_eq!(body["error"], "任务不存在或流量包已被删除");

        let (status, body) = post_json(&router, "/api/smb/decrypt", json!({"job": job_id})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["ok"], false);
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("缺少 NT 哈希、密码或会话密钥"));

        let (status, body) = post_json(
            &router,
            "/api/smb/decrypt",
            json!({"job": job_id, "password": "wrong", "stream": "abc"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], false);
        assert_eq!(body["error"], "TCP 流编号必须是数字");
        assert_eq!(body["job"], job_id);
        assert_eq!(body["text"], "");
        assert_eq!(body["log"], json!([]));
        assert_eq!(body["files"], json!([]));
        assert_eq!(body["keys"], json!([]));
        assert_eq!(body["flags"], json!([]));
        assert_eq!(body["sessions"], json!([]));
        assert_eq!(body["decrypted"], 0);

        let (status, body) = post_json(
            &router,
            "/api/smb/decrypt",
            json!({"job": empty_job_id, "password": "wrong"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], false);
        assert_eq!(body["error"], "流量包中没有 TCP 载荷");
        assert_eq!(body["decrypted"], 0);
        assert_eq!(body["files"], json!([]));

        let (status, body) = post_json(
            &router,
            "/api/smb/decrypt",
            json!({"job": job_id, "password": "wrong", "nt_hash": "", "stream": "0"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], false);
        assert_eq!(body["decrypted"], 0);
        assert!(body["error"].as_str().unwrap().len() > 0);
        for key in [
            "ok",
            "job",
            "text",
            "log",
            "files",
            "keys",
            "flags",
            "sessions",
            "decrypted",
            "error",
        ] {
            assert!(body.get(key).is_some(), "missing {key}");
        }
        assert!(body["files"].is_array());
        assert!(body["keys"].is_array());
        assert!(body["flags"].is_array());
        assert!(body["sessions"].is_array());
        assert!(body["log"].is_array());
    }

    #[tokio::test]
    async fn smb_decrypt_endpoint_success_and_autofill() {
        if fnet_core::tshark::find_tool("tshark", "").is_none() {
            return;
        }
        let (dir, state) = test_state();
        let capture = dir.path().join("smb3_synth.pcap");
        write_smb3_pcap(&capture, SYNTH_PASSWORD);
        let job = state
            .jobs
            .create(
                &capture.to_string_lossy(),
                &["checkBox_49".to_string()],
                Map::new(),
                1,
            )
            .unwrap();
        let job_id = job.lock().id.clone();
        let output_dir = job.lock().output_dir.clone();
        let router = build_router(state);

        let (status, body) = post_json(
            &router,
            "/api/smb/decrypt",
            json!({"job": job_id, "password": "wrong"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], false);
        assert_eq!(body["decrypted"], 0);
        assert_eq!(body["keys"], json!([]));
        assert_eq!(body["files"], json!([]));
        assert!(body["error"].as_str().unwrap().contains("没有解密"));
        assert!(!output_dir.join("smb3_keys.txt").exists());

        let (status, body) = post_json(
            &router,
            "/api/smb/decrypt",
            json!({"job": job_id, "password": SYNTH_PASSWORD}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true, "{body}");
        assert_eq!(body["job"], job_id);
        assert_eq!(body["decrypted"], 4);
        assert_eq!(body["flags"], json!(["flag{smb3_decrypted}"]));
        assert_eq!(body["error"], "");
        assert!(body["text"].as_str().unwrap().contains("解密 4 条"));
        assert!(body["log"]
            .as_array()
            .unwrap()
            .iter()
            .any(|line| line.as_str().unwrap_or("").contains("解密成功")));
        let sessions = body["sessions"].as_array().unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0]["user"], SYNTH_USER);
        assert_eq!(sessions[0]["domain"], SYNTH_DOMAIN);
        assert_eq!(sessions[0]["dialect"], "SMB 3.1.1");
        assert_eq!(sessions[0]["cipher"], "AES-GCM");
        assert_eq!(sessions[0]["decrypted"], 4);
        assert!(sessions[0]["preauth_frames"].is_array());
        let keys = body["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0]["session_key"], hex::encode(SYNTH_SESSION_KEY));
        assert_eq!(keys[0]["cipher_key"], sessions[0]["session_key"]);
        assert_eq!(keys[0]["user"], SYNTH_USER);
        assert_eq!(keys[0]["domain"], SYNTH_DOMAIN);
        assert_eq!(keys[0]["cipher"], "AES-GCM");
        let files = body["files"].as_array().unwrap();
        let file_names: Vec<&str> = files
            .iter()
            .map(|item| item["name"].as_str().unwrap())
            .collect();
        for expected in [
            "smb3_decrypted.txt",
            "smb3_files.txt",
            "smb3_keys.txt",
            "smb3_file_1_secret.txt.bin",
        ] {
            assert!(file_names.contains(&expected), "{file_names:?}");
        }
        for item in files {
            assert!(item["size"].as_u64().unwrap() > 0, "{item}");
        }
        assert_eq!(
            fs::read(output_dir.join("smb3_file_1_secret.txt.bin")).unwrap(),
            b"flag{smb3_decrypted}"
        );
        assert!(fs::read_to_string(output_dir.join("smb3_files.txt"))
            .unwrap()
            .contains("secret.txt"));
        assert!(fs::read_to_string(output_dir.join("smb3_decrypted.txt"))
            .unwrap()
            .contains("CREATE"));
        assert!(fs::read_to_string(output_dir.join("smb3_keys.txt"))
            .unwrap()
            .starts_with("# stream\t"));

        let (status, body) =
            post_json(&router, "/api/smb/decrypt", json!({"job": job_id})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true, "{body}");
        assert_eq!(body["decrypted"], 4);
        let log = body["log"].as_array().unwrap();
        assert!(log.iter().any(|line| line
            .as_str()
            .unwrap_or("")
            .contains("已自动填入：会话密钥 来自 上次 SMB3 解密（smb3_keys.txt）")), "{log:?}");
        assert!(log
            .iter()
            .any(|line| line.as_str().unwrap_or("").contains("流 0:")));

        let nt_hash = hex::encode(smb3::nt_hash_from_password(SYNTH_PASSWORD));
        let (status, body) = post_json(
            &router,
            "/api/smb/decrypt",
            json!({"job": job_id, "nt_hash": nt_hash}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true, "{body}");
        let (status, body) = post_json(
            &router,
            "/api/smb/decrypt",
            json!({"job": job_id, "hash": nt_hash}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true, "{body}");

        let (status, body) = post_json(
            &router,
            "/api/smb/decrypt",
            json!({"job": job_id, "session_key": hex::encode(SYNTH_SESSION_KEY)}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true, "{body}");
        assert_eq!(body["decrypted"], 4);

        let (status, hints) =
            get_json(&router, &format!("/api/smb/hints?job={job_id}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(hints["ok"], true);
        assert_eq!(hints["hints"]["session_key"], hex::encode(SYNTH_SESSION_KEY));
        assert_eq!(
            hints["sources"]["session_key"],
            "上次 SMB3 解密（smb3_keys.txt）"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stream_endpoint_truncates_large_follow_output() {
        use std::os::unix::fs::PermissionsExt;

        let (dir, _state) = test_state();
        let capture = dir.path().join("large-stream.pcap");
        write_pcap(
            &capture,
            &[(
                1,
                tcp_ip_packet(
                    [10, 0, 0, 1],
                    [10, 0, 0, 2],
                    40000,
                    80,
                    1000,
                    0,
                    b"GET / HTTP/1.1\r\n\r\n",
                ),
            )],
        );
        let stub = dir.path().join("stub-tshark");
        let script = r#"#!/bin/sh
case "$*" in
  *"frame.protocols"*)
    printf '1\teth:ip:tcp\n'
    ;;
  *" -T fields "*)
    printf '0\t\n'
    ;;
  *"follow,tcp,ascii,0")
    head -c 5000000 /dev/zero | tr '\0' 'a'
    ;;
esac
"#;
        fs::write(&stub, script).unwrap();
        let mut perms = fs::metadata(&stub).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&stub, perms).unwrap();
        let mut config = Config::new(Some(dir.path().join("config.ini")));
        config.set("tshark", &stub.to_string_lossy(), "paths");
        config.set("tshark_protocol_prefilter", "false", "config");
        config.set("tshark_cache", "false", "config");
        let config = Arc::new(config);
        let toolbox = ToolBox::new(config.clone());
        let jobs = JobManager::with_handlers(
            config.clone(),
            toolbox.clone(),
            Arc::new(handler_registry()),
        )
        .with_cache_dir(dir.path().join("cache"));
        let state = AppState::new(config, toolbox, jobs).with_token("test-token");
        let job = state
            .jobs
            .create(
                &capture.to_string_lossy(),
                &["checkBox_10".to_string()],
                Map::new(),
                1,
            )
            .unwrap();
        let job_id = job.lock().id.clone();
        let router = build_router(state);
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/stream?job={job_id}&frame=1"))
                    .header("X-Fnet-Token", "test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["job"], job_id);
        assert_eq!(body["frame"], 1);
        assert_eq!(body["protocol"], "tcp");
        assert_eq!(body["stream"], 0);
        assert_eq!(body["format"], "ascii");
        assert_eq!(body["truncated"], true);
        assert_eq!(body["bytes"], 4 * 1024 * 1024);
        assert_eq!(body["limit"], 4 * 1024 * 1024);
        let text = body["text"].as_str().unwrap();
        assert_eq!(text.len(), 4 * 1024 * 1024);
        assert!(text.bytes().all(|byte| byte == b'a'));
    }

    #[test]
    fn startup_banner_is_pipe_safe() {
        let mut buffer = Vec::new();
        assert_eq!(
            announce_startup("127.0.0.1:8765", "token123", &mut buffer),
            output::WriteOutcome::Ok
        );
        assert_eq!(
            String::from_utf8(buffer).unwrap(),
            "Fnet WebUI 已启动: http://127.0.0.1:8765\n访问令牌: token123\n"
        );

        struct BrokenPipe;
        impl Write for BrokenPipe {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "closed",
                ))
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        assert_eq!(
            announce_startup("127.0.0.1:8765", "token123", BrokenPipe),
            output::WriteOutcome::BrokenPipe
        );
    }

    #[tokio::test]
    async fn stream_file_response_handles_invalid_header_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.bin");
        fs::write(&path, b"payload").unwrap();
        let response = stream_file_response(
            path,
            "数据\n.bin",
            "invalid/content\ntype",
            false,
        );
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/octet-stream"
        );
        assert_eq!(response.headers().get(CONTENT_LENGTH).unwrap(), "7");
        assert!(response.headers().get(CONTENT_DISPOSITION).is_some());
        assert_eq!(body_bytes(response).await, b"payload");
    }

    #[test]
    fn compare_csv_and_html_escape_fields_and_handle_empty_sections() {
        let result = json!({
            "base": "base1234",
            "target": "target5678",
            "base_name": "base <b>.log",
            "target_name": "target \"q\".log",
            "added": [{
                "kind": "flag",
                "level": "good",
                "frame": "7",
                "summary": "a,b\"c",
                "detail": "line1\nline2 <script>alert(1)</script>",
                "feature": "关键字检测",
                "checkbox": "checkBox_10",
                "seq": 1,
                "id": "f00001",
                "extra": {"k": "v"},
                "annotation": {"status": "confirmed"}
            }],
            "removed": [],
            "common": [],
            "counts": {"base": 1, "target": 2, "added": 1, "removed": 0, "common": 0},
            "kinds": {},
            "truncated": true
        });
        let csv = compare_csv(&result);
        let lines: Vec<&str> = csv.split("\r\n").collect();
        assert_eq!(lines[0], COMPARE_CSV_COLUMNS.join(","));
        assert!(
            lines[1].starts_with(
                "added,flag,good,7,\"a,b\"\"c\",\"line1\nline2 <script>alert(1)</script>\""
            ),
            "{}",
            lines[1]
        );
        assert!(
            lines[1].contains("\"{\"\"k\"\":\"\"v\"\"}\""),
            "{}",
            lines[1]
        );
        assert!(
            lines[1].contains("\"{\"\"status\"\":\"\"confirmed\"\"}\""),
            "{}",
            lines[1]
        );
        assert_eq!(lines.last(), Some(&""));
        let html = compare_html(&result);
        assert!(html.contains("&lt;b&gt;"));
        assert!(html.contains("&quot;q&quot;"));
        assert!(!html.contains("<script"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("data-truncated=\"true\""));
        assert!(html.contains("（无）"));
        assert!(html.contains("Fnet 任务对比报告"));
        assert!(html.contains("base1234") && html.contains("target5678"));
    }

    #[test]
    fn accept_encoding_parser_handles_qvalues_case_wildcards_and_multi_headers() {
        let mut headers = HeaderMap::new();
        assert!(!accepts_gzip(&headers));
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        assert!(accepts_gzip(&headers));

        let cases: &[(&str, bool)] = &[
            ("", false),
            ("identity", false),
            ("br", false),
            ("gzip", true),
            ("GZip", true),
            ("x-gzip", true),
            ("gzip, deflate, br", true),
            ("br;q=1.0, gzip;q=0.5", true),
            ("*", true),
            ("*;q=0.5", true),
            ("gzip;q=0", false),
            ("gzip;q=0.000", false),
            ("GZIP;Q=0", false),
            ("gzip;q=0, *", false),
            ("*;q=0, gzip", true),
            ("*;q=0", false),
            ("gzip;q=0.001", true),
            ("gzip;q=1.5", false),
            ("gzip;q=bogus", false),
            ("gzip ; q = 0", false),
            ("gzip ; q = 0.25", true),
            ("deflate;q=0.5, gzip;q=0.4", true),
            ("gzip;q=0.4, deflate;q=0.5", true),
        ];
        for (value, expected) in cases {
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT_ENCODING, HeaderValue::from_str(value).unwrap());
            assert_eq!(accepts_gzip(&headers), *expected, "{value}");
        }

        let mut multi = HeaderMap::new();
        multi.append(ACCEPT_ENCODING, HeaderValue::from_static("deflate"));
        multi.append(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        assert!(accepts_gzip(&multi));
        let mut multi_zero = HeaderMap::new();
        multi_zero.append(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        multi_zero.append(ACCEPT_ENCODING, HeaderValue::from_static("gzip;q=0"));
        assert!(accepts_gzip(&multi_zero));
    }

    #[test]
    fn gzip_helpers_roundtrip_and_etag_vary_contract() {
        let raw = b"fn main() { println!(\"fnet gzip\"); }\n".repeat(32);
        let compressed = gzip_bytes(&raw).expect("gzip");
        assert_eq!(&compressed[..2], &[0x1f, 0x8b]);
        assert!(compressed.len() < raw.len());
        let mut decoder = flate2::read::GzDecoder::new(compressed.as_slice());
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut out).unwrap();
        assert_eq!(out, raw);

        let identity = etag_for(&raw);
        let gzip = etag_for_gzip(&identity);
        assert!(identity.starts_with('"') && identity.ends_with('"'));
        assert_eq!(gzip, format!("{}-gzip\"", identity.trim_end_matches('"')));
        assert_ne!(gzip, identity);
        assert!(is_compressible_content_type("text/javascript; charset=utf-8"));
        assert!(is_compressible_content_type("application/json; charset=utf-8"));
        assert!(is_compressible_content_type("image/svg+xml"));
        assert!(!is_compressible_content_type("image/png"));
        assert!(!is_compressible_content_type("application/octet-stream"));
        assert!(!is_compressible_content_type("font/woff2"));
        assert!(is_json_content_type("application/json; charset=utf-8"));
        assert!(!is_json_content_type("text/csv; charset=utf-8"));

        let mut headers = HeaderMap::new();
        add_vary_accept_encoding(&mut headers);
        assert_eq!(headers.get(VARY).unwrap(), "Accept-Encoding");
        headers.insert(VARY, HeaderValue::from_static("Origin"));
        add_vary_accept_encoding(&mut headers);
        assert_eq!(headers.get(VARY).unwrap(), "Origin, Accept-Encoding");
        add_vary_accept_encoding(&mut headers);
        assert_eq!(headers.get(VARY).unwrap(), "Origin, Accept-Encoding");
        headers.insert(VARY, HeaderValue::from_static("accept-encoding"));
        add_vary_accept_encoding(&mut headers);
        assert_eq!(headers.get(VARY).unwrap(), "accept-encoding");
    }

    #[test]
    fn large_json_candidate_skips_small_errors_streaming_and_non_json() {
        let response = |status: StatusCode, content_type: &str, body: Vec<u8>| {
            Response::builder()
                .status(status)
                .header(CONTENT_TYPE, content_type)
                .body(Body::from(body))
                .unwrap()
        };
        let large = vec![b'x'; MIN_GZIP_JSON_BYTES];
        assert_eq!(
            large_json_candidate(&response(
                StatusCode::OK,
                "application/json; charset=utf-8",
                large.clone()
            )),
            Some(MIN_GZIP_JSON_BYTES)
        );
        assert_eq!(
            large_json_candidate(&response(
                StatusCode::OK,
                "application/json",
                vec![b'x'; MIN_GZIP_JSON_BYTES - 1]
            )),
            None
        );
        assert_eq!(
            large_json_candidate(&response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "application/json",
                large.clone()
            )),
            None
        );
        assert_eq!(
            large_json_candidate(&response(
                StatusCode::OK,
                "text/event-stream",
                large.clone()
            )),
            None
        );
        assert_eq!(
            large_json_candidate(&response(
                StatusCode::OK,
                "application/octet-stream",
                large.clone()
            )),
            None
        );
        let already_encoded = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_ENCODING, "gzip")
            .body(Body::from(large.clone()))
            .unwrap();
        assert_eq!(large_json_candidate(&already_encoded), None);
        let streaming = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from_stream(futures_util::stream::iter(vec![
                Ok::<_, std::io::Error>(axum::body::Bytes::from(large)),
            ])))
            .unwrap();
        assert_eq!(large_json_candidate(&streaming), None);
    }

    fn gunzip_bytes(bytes: &[u8]) -> Vec<u8> {
        let mut decoder = flate2::read::GzDecoder::new(bytes);
        let mut out = Vec::new();
        decoder.read_to_end(&mut out).unwrap();
        out
    }

    fn test_meta(len: u64, stamp: i64) -> AssetMeta {
        #[cfg(unix)]
        {
            AssetMeta {
                len,
                modified: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(stamp as u64)),
                dev: 1,
                ino: 1,
                ctime: stamp,
                ctime_nsec: 0,
            }
        }
        #[cfg(not(unix))]
        {
            AssetMeta {
                len,
                modified: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(stamp as u64)),
            }
        }
    }

    fn test_asset(meta: AssetMeta, bytes: &[u8], gzip: Option<&[u8]>) -> CachedAsset {
        let identity_etag = etag_for(bytes);
        let identity = Arc::new(AssetEncoding {
            bytes: Bytes::from(bytes.to_vec()),
            etag: identity_etag.clone(),
        });
        let gzip = match gzip {
            Some(compressed) => GzipState::Ready(Arc::new(AssetEncoding {
                bytes: Bytes::from(compressed.to_vec()),
                etag: etag_for_gzip(&identity_etag),
            })),
            None => GzipState::NotComputed,
        };
        CachedAsset {
            meta,
            compressible: true,
            identity,
            gzip,
            last_used: 0,
        }
    }

    fn gzip_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        headers
    }

    #[tokio::test]
    async fn static_asset_cache_hits_reuse_bytes_and_invalidate_on_change() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("cached.js");
        let raw = b"const fnetCachedAsset = true;\n".repeat(256);
        fs::write(&target, &raw).unwrap();
        let target = target.canonicalize().unwrap();
        let cache = StaticAssetCache::default();
        let content_type = "text/javascript; charset=utf-8";

        let first_response =
            serve_static_asset(&cache, &gzip_headers(), &target, content_type).expect("first");
        assert_eq!(first_response.status(), StatusCode::OK);
        assert_eq!(
            first_response.headers().get(CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        let first_etag = first_response
            .headers()
            .get(ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let first_body = body_bytes(first_response).await;
        assert_eq!(gunzip_bytes(&first_body), raw);

        let meta = AssetMeta::from_metadata(&fs::metadata(&target).unwrap());
        let cached_first = cache.lookup(&target, &meta).expect("cache entry");
        assert_eq!(cached_first.identity.bytes.as_ref(), raw.as_slice());
        assert_eq!(cached_first.identity.etag, etag_for(&raw));
        let gzip_first = match &cached_first.gzip {
            GzipState::Ready(gzip) => gzip.clone(),
            _ => panic!("gzip representation should be cached"),
        };
        assert_eq!(
            gzip_first.etag,
            etag_for_gzip(&cached_first.identity.etag)
        );
        assert_eq!(gzip_first.etag, first_etag);
        assert_eq!(gzip_first.bytes.as_ref(), first_body.as_slice());

        let second_response =
            serve_static_asset(&cache, &gzip_headers(), &target, content_type).expect("second");
        assert_eq!(
            second_response
                .headers()
                .get(ETAG)
                .unwrap()
                .to_str()
                .unwrap(),
            first_etag
        );
        assert_eq!(body_bytes(second_response).await, first_body);
        let cached_second = cache.lookup(&target, &meta).unwrap();
        assert!(Arc::ptr_eq(
            &cached_first.identity,
            &cached_second.identity
        ));
        match (&cached_first.gzip, &cached_second.gzip) {
            (GzipState::Ready(a), GzipState::Ready(b)) => assert!(Arc::ptr_eq(a, b)),
            _ => panic!("gzip representation should stay cached"),
        }

        let identity_response =
            serve_static_asset(&cache, &HeaderMap::new(), &target, content_type)
                .expect("identity response");
        assert_eq!(identity_response.status(), StatusCode::OK);
        assert!(identity_response.headers().get(CONTENT_ENCODING).is_none());
        assert_eq!(
            identity_response
                .headers()
                .get(ETAG)
                .unwrap()
                .to_str()
                .unwrap(),
            cached_first.identity.etag
        );
        assert_eq!(body_bytes(identity_response).await, raw);

        let mut revalidate = gzip_headers();
        revalidate.insert(IF_NONE_MATCH, HeaderValue::from_str(&first_etag).unwrap());
        let not_modified = serve_static_asset(&cache, &revalidate, &target, content_type)
            .expect("revalidate");
        assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            not_modified.headers().get(ETAG).unwrap().to_str().unwrap(),
            first_etag
        );
        assert!(not_modified.headers().get(VARY).is_some());
        assert!(body_bytes(not_modified).await.is_empty());

        let file = fs::OpenOptions::new().write(true).open(&target).unwrap();
        file.set_modified(SystemTime::now() + Duration::from_secs(5))
            .unwrap();
        drop(file);
        let touched_meta = AssetMeta::from_metadata(&fs::metadata(&target).unwrap());
        assert_ne!(touched_meta, meta);
        assert!(cache.lookup(&target, &touched_meta).is_none());
        let touched_response =
            serve_static_asset(&cache, &gzip_headers(), &target, content_type)
                .expect("touched response");
        assert_eq!(
            touched_response
                .headers()
                .get(ETAG)
                .unwrap()
                .to_str()
                .unwrap(),
            first_etag
        );
        assert_eq!(
            gunzip_bytes(&body_bytes(touched_response).await),
            raw,
            "mtime-only change keeps content"
        );
        let cached_after_touch = cache.lookup(&target, &touched_meta).unwrap();
        assert!(!Arc::ptr_eq(
            &cached_first.identity,
            &cached_after_touch.identity
        ));

        let raw2 = b"const fnetCachedAsset = 'updated';\n".repeat(300);
        fs::write(&target, &raw2).unwrap();
        let updated_response =
            serve_static_asset(&cache, &gzip_headers(), &target, content_type)
                .expect("updated response");
        let updated_etag = updated_response
            .headers()
            .get(ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert_ne!(updated_etag, first_etag);
        assert_eq!(
            gunzip_bytes(&body_bytes(updated_response).await),
            raw2
        );
        let updated_identity =
            serve_static_asset(&cache, &HeaderMap::new(), &target, content_type)
                .expect("updated identity");
        assert_eq!(
            updated_identity
                .headers()
                .get(ETAG)
                .unwrap()
                .to_str()
                .unwrap(),
            etag_for(&raw2)
        );
        assert_eq!(body_bytes(updated_identity).await, raw2);

        let mut stale = gzip_headers();
        stale.insert(IF_NONE_MATCH, HeaderValue::from_str(&first_etag).unwrap());
        let stale_response = serve_static_asset(&cache, &stale, &target, content_type)
            .expect("stale revalidation");
        assert_eq!(stale_response.status(), StatusCode::OK);
        assert_eq!(
            stale_response
                .headers()
                .get(ETAG)
                .unwrap()
                .to_str()
                .unwrap(),
            updated_etag
        );
        assert_eq!(gunzip_bytes(&body_bytes(stale_response).await), raw2);
    }

    #[tokio::test]
    async fn static_asset_cache_populates_gzip_lazily_and_reuses_it() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("lazy.js");
        let raw = b"console.log('lazy gzip');\n".repeat(256);
        fs::write(&target, &raw).unwrap();
        let target = target.canonicalize().unwrap();
        let cache = StaticAssetCache::default();
        let content_type = "text/javascript; charset=utf-8";

        let identity_response =
            serve_static_asset(&cache, &HeaderMap::new(), &target, content_type)
                .expect("identity response");
        assert!(identity_response.headers().get(CONTENT_ENCODING).is_none());
        assert_eq!(body_bytes(identity_response).await, raw);
        let meta = AssetMeta::from_metadata(&fs::metadata(&target).unwrap());
        let cached = cache.lookup(&target, &meta).unwrap();
        assert!(matches!(cached.gzip, GzipState::NotComputed));

        let compressed_response =
            serve_static_asset(&cache, &gzip_headers(), &target, content_type)
                .expect("gzip response");
        assert_eq!(
            compressed_response.headers().get(CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        let compressed_body = body_bytes(compressed_response).await;
        assert_eq!(gunzip_bytes(&compressed_body), raw);
        let cached = cache.lookup(&target, &meta).unwrap();
        let gzip_arc = match cached.gzip {
            GzipState::Ready(gzip) => gzip,
            _ => panic!("gzip representation should be cached after first gzip request"),
        };
        assert_eq!(gzip_arc.bytes.as_ref(), compressed_body.as_slice());

        let again = serve_static_asset(&cache, &gzip_headers(), &target, content_type)
            .expect("gzip response again");
        assert_eq!(again.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
        assert_eq!(body_bytes(again).await, compressed_body);
        let cached_again = cache.lookup(&target, &meta).unwrap();
        match cached_again.gzip {
            GzipState::Ready(gzip) => assert!(Arc::ptr_eq(&gzip_arc, &gzip)),
            _ => panic!("gzip representation should remain cached"),
        }
    }

    #[test]
    fn static_cache_evicts_lru_entries_and_enforces_byte_cap() {
        let cache = StaticAssetCache::new(2, 1024);
        let p1 = PathBuf::from("a");
        let p2 = PathBuf::from("b");
        let p3 = PathBuf::from("c");
        let m1 = test_meta(3, 1);
        let m2 = test_meta(3, 2);
        let m3 = test_meta(3, 3);
        cache.insert(p1.clone(), test_asset(m1.clone(), b"aaa", None));
        cache.insert(p2.clone(), test_asset(m2.clone(), b"bbb", None));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.total_bytes(), 6);

        assert!(cache.lookup(&p1, &m1).is_some());
        cache.insert(p3.clone(), test_asset(m3.clone(), b"ccc", None));
        assert_eq!(cache.len(), 2);
        assert!(cache.lookup(&p1, &m1).is_some());
        assert!(cache.lookup(&p2, &m2).is_none());
        assert!(cache.lookup(&p3, &m3).is_some());
        assert_eq!(cache.total_bytes(), 6);

        let huge = vec![b'x'; 1025];
        let m4 = test_meta(huge.len() as u64, 4);
        cache.insert(PathBuf::from("huge"), test_asset(m4.clone(), &huge, None));
        assert_eq!(cache.len(), 2);
        assert!(cache.total_bytes() <= 1024);
        assert!(cache.lookup(&PathBuf::from("huge"), &m4).is_none());

        let byte_cache = StaticAssetCache::new(10, 10);
        let p1 = PathBuf::from("byte-a");
        let p2 = PathBuf::from("byte-b");
        let p3 = PathBuf::from("byte-c");
        let p4 = PathBuf::from("byte-d");
        let m1 = test_meta(6, 1);
        let m2 = test_meta(6, 2);
        let m3 = test_meta(4, 3);
        let m4 = test_meta(1, 4);
        byte_cache.insert(p1.clone(), test_asset(m1.clone(), b"aaaaaa", None));
        byte_cache.insert(p2.clone(), test_asset(m2.clone(), b"bbbbbb", None));
        assert_eq!(byte_cache.len(), 1);
        assert!(byte_cache.lookup(&p1, &m1).is_none());
        assert_eq!(byte_cache.total_bytes(), 6);
        byte_cache.insert(p3.clone(), test_asset(m3.clone(), b"cccc", None));
        assert_eq!(byte_cache.len(), 2);
        assert_eq!(byte_cache.total_bytes(), 10);
        byte_cache.insert(p4.clone(), test_asset(m4.clone(), b"d", None));
        assert_eq!(byte_cache.len(), 2);
        assert!(byte_cache.total_bytes() <= 10);
        assert!(byte_cache.lookup(&p2, &m2).is_none());
        assert!(byte_cache.lookup(&p3, &m3).is_some());
        assert!(byte_cache.lookup(&p4, &m4).is_some());
    }

    #[test]
    fn static_cache_default_limits_cap_entries() {
        let cache = StaticAssetCache::default();
        assert_eq!(cache.max_entries, STATIC_CACHE_MAX_ENTRIES);
        assert_eq!(cache.max_bytes, STATIC_CACHE_MAX_BYTES);
        for i in 0..(STATIC_CACHE_MAX_ENTRIES as u64 + 8) {
            let path = PathBuf::from(format!("asset-{i}"));
            let meta = test_meta(1, i as i64);
            cache.insert(path, test_asset(meta, b"x", None));
        }
        assert_eq!(cache.len(), STATIC_CACHE_MAX_ENTRIES);
        assert!(cache.total_bytes() <= STATIC_CACHE_MAX_BYTES);
    }

    #[test]
    fn static_cache_set_gzip_respects_byte_cap_and_metadata() {
        let cache = StaticAssetCache::new(4, 10);
        let p1 = PathBuf::from("gzip-a");
        let p2 = PathBuf::from("gzip-b");
        let m1 = test_meta(4, 1);
        let m2 = test_meta(4, 2);
        cache.insert(p1.clone(), test_asset(m1.clone(), b"aaaa", None));
        cache.insert(p2.clone(), test_asset(m2.clone(), b"bbbb", None));
        assert_eq!(cache.total_bytes(), 8);

        let gzip = GzipState::Ready(Arc::new(AssetEncoding {
            bytes: Bytes::from_static(b"gggg"),
            etag: "\"gzip\"".to_string(),
        }));
        cache.set_gzip(&p1, &test_meta(4, 99), gzip.clone());
        assert!(matches!(
            cache.lookup(&p1, &m1).unwrap().gzip,
            GzipState::NotComputed
        ));

        cache.set_gzip(&p1, &m1, gzip.clone());
        assert!(cache.lookup(&p2, &m2).is_none());
        assert!(cache.lookup(&p1, &m1).is_some());
        assert_eq!(cache.total_bytes(), 8);
        assert!(matches!(
            cache.lookup(&p1, &m1).unwrap().gzip,
            GzipState::Ready(_)
        ));

        let too_large = GzipState::Ready(Arc::new(AssetEncoding {
            bytes: Bytes::from_static(b"ggggggg"),
            etag: "\"gzip-large\"".to_string(),
        }));
        cache.set_gzip(&p1, &m1, too_large);
        assert_eq!(cache.total_bytes(), 8);
        match cache.lookup(&p1, &m1).unwrap().gzip {
            GzipState::Ready(existing) => assert_eq!(existing.bytes.as_ref(), b"gggg"),
            _ => panic!("oversized gzip must not replace cached gzip"),
        }
    }

    #[test]
    fn static_cache_is_thread_safe_and_keeps_accounting_consistent() {
        let cache = StaticAssetCache::new(8, 4096);
        std::thread::scope(|scope| {
            for thread_id in 0..8u64 {
                let cache = &cache;
                scope.spawn(move || {
                    for i in 0..200u64 {
                        let path = PathBuf::from(format!("asset-{thread_id}-{i}"));
                        let meta = test_meta(16, (thread_id * 1000 + i) as i64);
                        let size = ((thread_id + i) % 32 + 1) as usize;
                        let bytes = vec![b'x'; size];
                        cache.insert(path.clone(), test_asset(meta.clone(), &bytes, None));
                        let _ = cache.lookup(&path, &meta);
                        let gzip = GzipState::Ready(Arc::new(AssetEncoding {
                            bytes: Bytes::from(vec![b'g'; 3]),
                            etag: "\"gzip-test\"".to_string(),
                        }));
                        cache.set_gzip(&path, &meta, gzip);
                        let _ = cache.lookup(&path, &test_meta(16, 999_999));
                    }
                });
            }
        });
        let state = cache.state.lock();
        assert!(state.entries.len() <= cache.max_entries);
        assert!(state.total_bytes <= cache.max_bytes);
        let sum: usize = state.entries.values().map(CachedAsset::byte_size).sum();
        assert_eq!(state.total_bytes, sum, "cache byte accounting drifted");
    }

    fn test_state_with_cache(dir: &Path) -> AppState {
        isolate_home();
        let config = Arc::new(Config::new(Some(dir.join("config.ini"))));
        let toolbox = ToolBox::new(config.clone());
        let jobs = JobManager::with_handlers(
            config.clone(),
            toolbox.clone(),
            Arc::new(handler_registry()),
        )
        .with_cache_dir(dir.join("cache"));
        AppState::new(config, toolbox, jobs).with_token("test-token")
    }

    fn write_maintenance_file(path: &Path, size: usize) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, vec![b'm'; size]).unwrap();
    }

    fn age_maintenance_file(path: &Path, age_secs: u64) {
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(age_secs))
            .unwrap();
    }

    fn write_maintenance_job(cache: &Path, id: &str, status: &str, extra: &[(&str, usize)]) -> PathBuf {
        write_maintenance_job_ref(
            cache,
            id,
            status,
            &format!("/tmp/{id}.pcap"),
            json!({}),
            extra,
        )
    }

    fn write_maintenance_job_ref(
        cache: &Path,
        id: &str,
        status: &str,
        pcap: &str,
        params: Value,
        extra: &[(&str, usize)],
    ) -> PathBuf {
        let dir = cache.join("jobs").join(id);
        fs::create_dir_all(&dir).unwrap();
        let payload = json!({
            "id": id,
            "pcap": pcap,
            "pcap_name": format!("{id}.pcap"),
            "kind": "pcap",
            "features": ["checkBox_10"],
            "feature_titles": ["checkBox_10"],
            "params": params,
            "status": status,
            "progress": 100,
            "created": "2026-01-02T03:04:05",
            "started": "2026-01-02T03:04:05",
            "finished": "2026-01-02T03:04:06",
            "succeeded": 1,
            "failed": 0,
            "completed": ["checkBox_10"],
            "feature_status": {"checkBox_10": "done"},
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
            fs::write(dir.join(name), vec![b'j'; *size]).unwrap();
        }
        dir
    }

    #[tokio::test]
    async fn maintenance_usage_endpoint_reports_disk_usage_and_requires_token() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state_with_cache(dir.path());
        let router = build_router(state.clone());

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/maintenance")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = body_json(response).await;
        assert_eq!(body["ok"], false);
        assert!(body["error"].as_str().unwrap().contains("无效的访问令牌"));

        let (status, empty) = get_json(&router, "/api/maintenance").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(empty["ok"], true);
        assert_eq!(empty["total_bytes"], 0);
        assert_eq!(empty["tshark_cache"]["bytes"], 0);
        assert_eq!(empty["tshark_cache"]["files"], 0);
        assert_eq!(empty["jobs"]["count"], 0);
        assert_eq!(empty["jobs"]["active"], 0);
        assert_eq!(empty["jobs"]["deletable"], 0);
        assert_eq!(empty["uploads"]["files"], 0);
        assert_eq!(empty["usage"]["total_bytes"], 0);

        let cache = dir.path().join("cache");
        write_maintenance_file(&cache.join("tshark").join("a.tsv"), 10);
        write_maintenance_file(&cache.join("tshark").join("sub").join("b.tsv"), 20);
        write_maintenance_file(&cache.join("uploads").join("upload.pcap"), 5);
        write_maintenance_file(&cache.join("uploads").join("upload.log"), 7);
        write_maintenance_job(&cache, "aaaaaaaaaaaaaaaa", "done", &[("report.txt", 30)]);
        write_maintenance_job(&cache, "bbbbbbbbbbbbbbbb", "error", &[]);
        write_maintenance_job(&cache, "cccccccccccccccc", "cancelled", &[]);
        write_maintenance_job(&cache, "dddddddddddddddd", "paused", &[]);
        write_maintenance_job(&cache, "eeeeeeeeeeeeeeee", "running", &[]);
        write_maintenance_job(&cache, "ffffffffffffffff", "queued", &[]);
        write_maintenance_job(&cache, "1111111111111111", "interrupted", &[]);

        let (status, body) = get_json(&router, "/api/maintenance").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["tshark_cache"]["bytes"], 30);
        assert_eq!(body["tshark_cache"]["files"], 2);
        assert_eq!(
            body["tshark_cache"]["path"].as_str().unwrap(),
            cache.join("tshark").to_string_lossy()
        );
        assert_eq!(body["uploads"]["bytes"], 12);
        assert_eq!(body["uploads"]["files"], 2);
        assert_eq!(body["uploads"]["deletable"], 0);
        assert_eq!(body["uploads"]["deletable_bytes"], 0);
        assert_eq!(body["uploads"]["recent"], 2);
        assert_eq!(body["uploads"]["recent_bytes"], 12);
        assert_eq!(body["uploads"]["grace_secs"], 600);
        assert_eq!(body["jobs"]["count"], 7);
        assert_eq!(body["jobs"]["active"], 4);
        assert_eq!(body["jobs"]["deletable"], 3);
        let total = body["total_bytes"].as_u64().unwrap();
        let jobs_bytes = body["jobs"]["bytes"].as_u64().unwrap();
        assert!(jobs_bytes > 30);
        assert_eq!(total, 30 + jobs_bytes + 12);
        assert_eq!(body["usage"]["total_bytes"], total);
        assert_eq!(body["usage"]["jobs"]["deletable"], 3);

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/maintenance?token=test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn maintenance_clean_validates_targets_and_cleans_safely() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state_with_cache(dir.path());
        let router = build_router(state);
        let cache = dir.path().join("cache");
        write_maintenance_file(&cache.join("tshark").join("a.tsv"), 10);
        write_maintenance_file(&cache.join("tshark").join("sub").join("b.tsv"), 20);
        write_maintenance_file(&cache.join("keys").join("key.pem"), 4);
        write_maintenance_file(&cache.join("rules").join("rules.yar"), 6);
        write_maintenance_file(&cache.join("uploads").join("keep.pcap"), 8);
        let done = write_maintenance_job(
            &cache,
            "aaaaaaaaaaaaaaaa",
            "done",
            &[("annotations.json", 12), ("report.txt", 18)],
        );
        let error = write_maintenance_job(&cache, "bbbbbbbbbbbbbbbb", "error", &[]);
        let cancelled = write_maintenance_job(&cache, "cccccccccccccccc", "cancelled", &[]);
        let paused = write_maintenance_job(&cache, "dddddddddddddddd", "paused", &[]);
        let running = write_maintenance_job(&cache, "eeeeeeeeeeeeeeee", "running", &[]);

        let response = request_with(
            &router,
            "POST",
            "/api/maintenance/clean",
            &[
                ("X-Fnet-Token", "test-token"),
                ("Content-Type", "application/json"),
            ],
            "{bad json",
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert_eq!(body["ok"], false);
        assert!(body["error"].as_str().unwrap().contains("JSON 解析失败"));

        for payload in [
            json!({}),
            json!({"targets": []}),
            json!({"targets": "tshark_cache"}),
            json!({"targets": ["tshark_cache", 1]}),
            json!({"targets": ["nope"]}),
            json!({"targets": [""]}),
        ] {
            let (status, body) = post_json(&router, "/api/maintenance/clean", payload.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
            assert_eq!(body["ok"], false, "{payload}");
            let error = body["error"].as_str().unwrap();
            assert!(error.chars().any(|ch| ('\u{4e00}'..='\u{9fff}').contains(&ch)), "{error}");
        }

        let (status, body) = post_json(
            &router,
            "/api/maintenance/clean",
            json!({"targets": ["tshark_cache"]}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["ok"], false);
        assert!(body["error"].as_str().unwrap().contains("无法清理 tshark 缓存"));
        assert!(cache.join("tshark").join("a.tsv").is_file());

        let before = get_json(&router, "/api/maintenance").await.1;
        let expected_jobs_freed = 12 + 18 + 8; // annotations + report in done dir, plus job.json sizes vary
        assert!(expected_jobs_freed > 0);
        let (status, body) = post_json(
            &router,
            "/api/maintenance/clean",
            json!({"targets": ["completed_jobs"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["cleaned"]["targets"], json!(["completed_jobs"]));
        assert_eq!(body["cleaned"]["jobs_deleted"], 3);
        let freed = body["cleaned"]["bytes_freed"].as_u64().unwrap();
        assert!(freed >= expected_jobs_freed);
        assert_eq!(
            body["usage"]["total_bytes"].as_u64().unwrap(),
            before["total_bytes"].as_u64().unwrap() - freed
        );
        assert!(!done.exists());
        assert!(!error.exists());
        assert!(!cancelled.exists());
        assert!(paused.exists());
        assert!(running.exists());
        assert_eq!(body["usage"]["jobs"]["deletable"], 0);
        assert_eq!(body["usage"]["jobs"]["active"], 2);
        assert_eq!(body["usage"]["jobs"]["count"], 2);
        assert!(cache.join("keys").join("key.pem").is_file());
        assert!(cache.join("rules").join("rules.yar").is_file());
        assert!(cache.join("uploads").join("keep.pcap").is_file());
        assert!(cache.join("tshark").join("a.tsv").is_file());

        fs::remove_dir_all(&running).unwrap();
        let (status, body) = post_json(
            &router,
            "/api/maintenance/clean",
            json!({"targets": ["tshark_cache"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["cleaned"]["targets"], json!(["tshark_cache"]));
        assert_eq!(body["cleaned"]["bytes_freed"], 30);
        assert_eq!(body["cleaned"]["jobs_deleted"], 0);
        assert_eq!(body["usage"]["tshark_cache"]["bytes"], 0);
        assert_eq!(body["usage"]["tshark_cache"]["files"], 0);
        assert_eq!(fs::read_dir(cache.join("tshark")).unwrap().count(), 0);
        assert!(paused.exists());
        assert!(cache.join("keys").join("key.pem").is_file());
        assert!(cache.join("rules").join("rules.yar").is_file());
        assert!(cache.join("uploads").join("keep.pcap").is_file());
    }

    #[tokio::test]
    async fn maintenance_clean_removes_live_terminal_jobs_and_keeps_live_paused_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state_with_cache(dir.path());
        let cache = dir.path().join("cache");
        let input = dir.path().join("input.log");
        fs::write(&input, "GET / HTTP/1.1\n").unwrap();
        let done = state
            .jobs
            .create(
                &input.to_string_lossy(),
                &["checkBox_10".into()],
                Map::new(),
                1,
            )
            .unwrap();
        let done_id = done.lock().id.clone();
        let done_dir = done.lock().output_dir.clone();
        {
            let mut guard = done.lock();
            guard.status = "done".into();
            guard.progress = 100;
        }
        let paused = state
            .jobs
            .create(
                &input.to_string_lossy(),
                &["checkBox_10".into()],
                Map::new(),
                1,
            )
            .unwrap();
        let paused_id = paused.lock().id.clone();
        let paused_dir = paused.lock().output_dir.clone();
        paused.lock().status = "paused".into();
        write_maintenance_file(&done_dir.join("annotations.json"), 20);

        let router = build_router(state.clone());
        let (status, body) = post_json(
            &router,
            "/api/maintenance/clean",
            json!({"targets": ["completed_jobs"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["cleaned"]["jobs_deleted"], 1);
        assert!(!done_dir.exists());
        assert!(paused_dir.exists());
        assert!(state.jobs.get(&done_id).is_none());
        assert!(state.jobs.get(&paused_id).is_some());
        assert_eq!(body["usage"]["jobs"]["deletable"], 0);
        assert_eq!(body["usage"]["jobs"]["active"], 1);
        assert!(cache.join("jobs").join(&paused_id).is_dir());
    }

    #[tokio::test]
    async fn maintenance_endpoints_enforce_token_and_same_origin_rules() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state_with_cache(dir.path());
        let router = build_router(state);
        let cache = dir.path().join("cache");
        write_maintenance_file(&cache.join("tshark").join("a.tsv"), 10);

        let response = request_with(
            &router,
            "POST",
            "/api/maintenance/clean",
            &[("Content-Type", "application/json")],
            r#"{"targets":["tshark_cache"]}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = body_json(response).await;
        assert_eq!(body["ok"], false);
        assert!(body["error"].as_str().unwrap().contains("无效的访问令牌"));

        let response = request_with(
            &router,
            "POST",
            "/api/maintenance/clean",
            &[
                ("Host", "127.0.0.1:8765"),
                ("Origin", "http://evil.example"),
                ("X-Fnet-Token", "test-token"),
                ("Content-Type", "application/json"),
            ],
            r#"{"targets":["tshark_cache"]}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = body_json(response).await;
        assert!(body["error"].as_str().unwrap().contains("跨站请求被拒绝"));
        assert!(cache.join("tshark").join("a.tsv").is_file());

        let response = request_with(
            &router,
            "POST",
            "/api/maintenance/clean",
            &[
                ("Host", "127.0.0.1:8765"),
                ("Sec-Fetch-Site", "cross-site"),
                ("X-Fnet-Token", "test-token"),
                ("Content-Type", "application/json"),
            ],
            r#"{"targets":["tshark_cache"]}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = request_with(
            &router,
            "POST",
            "/api/maintenance/clean",
            &[
                ("Host", "127.0.0.1:8765"),
                ("Origin", "http://127.0.0.1:8765"),
                ("X-Fnet-Token", "test-token"),
                ("Content-Type", "application/json"),
            ],
            r#"{"targets":["tshark_cache"]}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["cleaned"]["bytes_freed"], 10);
        assert_eq!(body["usage"]["tshark_cache"]["bytes"], 0);
    }

    #[tokio::test]
    async fn maintenance_uploads_clean_removes_only_unreferenced_files_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state_with_cache(dir.path());
        let router = build_router(state.clone());
        let cache = dir.path().join("cache");
        let uploads = cache.join("uploads");
        write_maintenance_file(&cache.join("keys").join("keep.pem"), 4);
        write_maintenance_file(&cache.join("rules").join("keep.yar"), 5);
        write_maintenance_file(&cache.join("tshark").join("keep.tsv"), 6);
        write_maintenance_file(&uploads.join("done.pcap"), 8);
        write_maintenance_file(&uploads.join("error.pcap"), 9);
        write_maintenance_file(&uploads.join("cancelled.pcap"), 10);
        write_maintenance_file(&uploads.join("paused.pcap"), 11);
        write_maintenance_file(&uploads.join("running.pcap"), 12);
        write_maintenance_file(&uploads.join("queued.pcap"), 13);
        write_maintenance_file(&uploads.join("param.log"), 15);
        write_maintenance_file(&uploads.join("live.log"), 16);
        write_maintenance_file(&uploads.join("orphan.pcap"), 21);
        write_maintenance_file(&uploads.join("nested").join("orphan.log"), 22);
        age_maintenance_file(&uploads.join("orphan.pcap"), 3600);
        age_maintenance_file(&uploads.join("nested").join("orphan.log"), 3600);
        write_maintenance_file(&uploads.join("upload-deadbeef.part"), 23);
        for (id, status, name) in [
            ("aaaaaaaaaaaaaaaa", "done", "done.pcap"),
            ("bbbbbbbbbbbbbbbb", "error", "error.pcap"),
            ("cccccccccccccccc", "cancelled", "cancelled.pcap"),
            ("dddddddddddddddd", "paused", "paused.pcap"),
            ("eeeeeeeeeeeeeeee", "running", "running.pcap"),
            ("ffffffffffffffff", "queued", "queued.pcap"),
        ] {
            let target = uploads.join(name);
            write_maintenance_job_ref(
                &cache,
                id,
                status,
                &target.to_string_lossy(),
                json!({}),
                &[("report.txt", 3)],
            );
        }
        write_maintenance_job_ref(
            &cache,
            "1111111111111111",
            "paused",
            "/tmp/other.pcap",
            json!({"nested": {"files": [uploads.join("param.log").to_string_lossy()]}}),
            &[],
        );
        let live = state
            .jobs
            .create(
                &uploads.join("live.log").to_string_lossy(),
                &["checkBox_10".into()],
                Map::new(),
                1,
            )
            .unwrap();
        live.lock().status = "running".into();

        let (status, before) = get_json(&router, "/api/maintenance").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(before["uploads"]["path"].as_str().unwrap(), uploads.to_string_lossy());
        assert_eq!(before["uploads"]["files"], 11);
        assert_eq!(before["uploads"]["bytes"], 8 + 9 + 10 + 11 + 12 + 13 + 15 + 16 + 21 + 22 + 23);
        assert_eq!(before["uploads"]["deletable"], 2);
        assert_eq!(before["uploads"]["deletable_bytes"], 43);
        assert_eq!(before["uploads"]["recent"], 0);
        assert_eq!(before["uploads"]["recent_bytes"], 0);
        assert_eq!(before["uploads"]["grace_secs"], 600);
        assert_eq!(before["usage"]["uploads"]["deletable"], 2);

        let (status, body) = post_json(
            &router,
            "/api/maintenance/clean",
            json!({"targets": ["uploads", "unknown_target"]}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["ok"], false);
        assert!(uploads.join("orphan.pcap").is_file());

        let before_total = before["total_bytes"].as_u64().unwrap();
        let (status, body) = post_json(
            &router,
            "/api/maintenance/clean",
            json!({"targets": ["uploads"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["cleaned"]["targets"], json!(["uploads"]));
        assert_eq!(body["cleaned"]["jobs_deleted"], 0);
        assert_eq!(body["cleaned"]["files_deleted"], 2);
        assert_eq!(body["cleaned"]["files_skipped_recent"], 0);
        assert_eq!(body["cleaned"]["bytes_freed"], 43);
        assert_eq!(body["usage"]["uploads"]["files"], 9);
        assert_eq!(body["usage"]["uploads"]["deletable"], 0);
        assert_eq!(body["usage"]["uploads"]["deletable_bytes"], 0);
        assert_eq!(body["usage"]["uploads"]["recent"], 0);
        assert_eq!(body["usage"]["uploads"]["recent_bytes"], 0);
        assert_eq!(
            body["usage"]["total_bytes"].as_u64().unwrap(),
            before_total - 43
        );

        for name in [
            "done.pcap",
            "error.pcap",
            "cancelled.pcap",
            "paused.pcap",
            "running.pcap",
            "queued.pcap",
            "param.log",
            "live.log",
            "upload-deadbeef.part",
        ] {
            assert!(
                uploads.join(name).is_file(),
                "upload {name} should be preserved"
            );
        }
        assert!(!uploads.join("orphan.pcap").exists());
        assert!(!uploads.join("nested").join("orphan.log").exists());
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
        ] {
            assert!(cache.join("jobs").join(id).join("job.json").is_file());
        }
        assert!(state.jobs.get(&live.lock().id).is_some());

        let (status, again) = post_json(
            &router,
            "/api/maintenance/clean",
            json!({"targets": ["uploads"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(again["cleaned"]["targets"], json!(["uploads"]));
        assert_eq!(again["cleaned"]["jobs_deleted"], 0);
        assert_eq!(again["cleaned"]["files_deleted"], 0);
        assert_eq!(again["cleaned"]["files_skipped_recent"], 0);
        assert_eq!(again["cleaned"]["bytes_freed"], 0);
        assert_eq!(again["usage"]["uploads"]["deletable"], 0);
        assert_eq!(again["usage"]["uploads"]["files"], 9);
    }

    #[tokio::test]
    async fn maintenance_uploads_grace_protects_recent_files_and_reports_fields() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state_with_cache(dir.path());
        let router = build_router(state);
        let cache = dir.path().join("cache");
        let uploads = cache.join("uploads");
        write_maintenance_file(&uploads.join("old-orphan.pcap"), 21);
        age_maintenance_file(&uploads.join("old-orphan.pcap"), 3600);
        write_maintenance_file(&uploads.join("recent-orphan.pcap"), 22);
        write_maintenance_file(&uploads.join("recent-referenced.pcap"), 23);
        write_maintenance_file(&uploads.join("recent-part.part"), 24);
        write_maintenance_file(&uploads.join("old-referenced.pcap"), 25);
        age_maintenance_file(&uploads.join("old-referenced.pcap"), 3600);
        write_maintenance_job_ref(
            &cache,
            "aaaaaaaaaaaaaaaa",
            "done",
            &uploads.join("recent-referenced.pcap").to_string_lossy(),
            json!({"extra": {"file": uploads.join("old-referenced.pcap").to_string_lossy()}}),
            &[],
        );

        let (status, before) = get_json(&router, "/api/maintenance").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(before["uploads"]["files"], 5);
        assert_eq!(before["uploads"]["bytes"], 21 + 22 + 23 + 24 + 25);
        assert_eq!(before["uploads"]["deletable"], 1);
        assert_eq!(before["uploads"]["deletable_bytes"], 21);
        assert_eq!(before["uploads"]["recent"], 1);
        assert_eq!(before["uploads"]["recent_bytes"], 22);
        assert_eq!(before["uploads"]["grace_secs"], 600);
        assert_eq!(before["usage"]["uploads"]["recent"], 1);
        assert_eq!(before["usage"]["uploads"]["recent_bytes"], 22);
        assert_eq!(before["usage"]["uploads"]["grace_secs"], 600);

        let (status, body) = post_json(
            &router,
            "/api/maintenance/clean",
            json!({"targets": ["uploads", "unknown_target"]}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["ok"], false);
        assert!(uploads.join("old-orphan.pcap").is_file());

        let before_total = before["total_bytes"].as_u64().unwrap();
        let (status, body) = post_json(
            &router,
            "/api/maintenance/clean",
            json!({"targets": ["uploads"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["cleaned"]["targets"], json!(["uploads"]));
        assert_eq!(body["cleaned"]["jobs_deleted"], 0);
        assert_eq!(body["cleaned"]["files_deleted"], 1);
        assert_eq!(body["cleaned"]["files_skipped_recent"], 1);
        assert_eq!(body["cleaned"]["bytes_freed"], 21);
        assert_eq!(
            body["usage"]["total_bytes"].as_u64().unwrap(),
            before_total - 21
        );
        assert_eq!(body["usage"]["uploads"]["files"], 4);
        assert_eq!(body["usage"]["uploads"]["deletable"], 0);
        assert_eq!(body["usage"]["uploads"]["deletable_bytes"], 0);
        assert_eq!(body["usage"]["uploads"]["recent"], 1);
        assert_eq!(body["usage"]["uploads"]["recent_bytes"], 22);
        assert_eq!(body["usage"]["uploads"]["grace_secs"], 600);
        assert!(!uploads.join("old-orphan.pcap").exists());
        for name in [
            "recent-orphan.pcap",
            "recent-referenced.pcap",
            "recent-part.part",
            "old-referenced.pcap",
        ] {
            assert!(
                uploads.join(name).is_file(),
                "upload {name} should be preserved"
            );
        }

        let zero_dir = tempfile::tempdir().unwrap();
        fs::write(
            zero_dir.path().join("config.ini"),
            "[config]\nmaintenance_upload_grace_secs = 0\n",
        )
        .unwrap();
        let zero_state = test_state_with_cache(zero_dir.path());
        let zero_router = build_router(zero_state);
        let zero_uploads = zero_dir.path().join("cache").join("uploads");
        write_maintenance_file(&zero_uploads.join("fresh.pcap"), 31);
        let (status, usage) = get_json(&zero_router, "/api/maintenance").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(usage["uploads"]["grace_secs"], 0);
        assert_eq!(usage["uploads"]["recent"], 0);
        assert_eq!(usage["uploads"]["recent_bytes"], 0);
        assert_eq!(usage["uploads"]["deletable"], 1);
        assert_eq!(usage["uploads"]["deletable_bytes"], 31);
        let (status, body) = post_json(
            &zero_router,
            "/api/maintenance/clean",
            json!({"targets": ["uploads"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["cleaned"]["files_deleted"], 1);
        assert_eq!(body["cleaned"]["files_skipped_recent"], 0);
        assert_eq!(body["cleaned"]["bytes_freed"], 31);
        assert!(!zero_uploads.join("fresh.pcap").exists());
    }

    #[tokio::test]
    async fn maintenance_uploads_clean_enforces_token_and_same_origin() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state_with_cache(dir.path());
        let router = build_router(state);
        let cache = dir.path().join("cache");
        let orphan = cache.join("uploads").join("orphan.pcap");
        write_maintenance_file(&orphan, 12);
        age_maintenance_file(&orphan, 3600);

        let response = request_with(
            &router,
            "POST",
            "/api/maintenance/clean",
            &[("Content-Type", "application/json")],
            r#"{"targets":["uploads"]}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = body_json(response).await;
        assert_eq!(body["ok"], false);
        assert!(body["error"].as_str().unwrap().contains("无效的访问令牌"));
        assert!(orphan.is_file());

        let response = request_with(
            &router,
            "POST",
            "/api/maintenance/clean",
            &[
                ("Host", "127.0.0.1:8765"),
                ("Origin", "http://evil.example"),
                ("X-Fnet-Token", "test-token"),
                ("Content-Type", "application/json"),
            ],
            r#"{"targets":["uploads"]}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = body_json(response).await;
        assert!(body["error"].as_str().unwrap().contains("跨站请求被拒绝"));
        assert!(orphan.is_file());

        let response = request_with(
            &router,
            "POST",
            "/api/maintenance/clean",
            &[
                ("Host", "127.0.0.1:8765"),
                ("Sec-Fetch-Site", "cross-site"),
                ("X-Fnet-Token", "test-token"),
                ("Content-Type", "application/json"),
            ],
            r#"{"targets":["uploads"]}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(orphan.is_file());

        let response = request_with(
            &router,
            "POST",
            "/api/maintenance/clean",
            &[
                ("Host", "127.0.0.1:8765"),
                ("Origin", "http://127.0.0.1:8765"),
                ("X-Fnet-Token", "test-token"),
                ("Content-Type", "application/json"),
            ],
            r#"{"targets":["uploads"]}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["cleaned"]["targets"], json!(["uploads"]));
        assert_eq!(body["cleaned"]["files_deleted"], 1);
        assert_eq!(body["cleaned"]["files_skipped_recent"], 0);
        assert_eq!(body["cleaned"]["bytes_freed"], 12);
        assert_eq!(body["usage"]["uploads"]["deletable"], 0);
        assert_eq!(body["usage"]["uploads"]["recent"], 0);
        assert!(!orphan.exists());
    }
}
