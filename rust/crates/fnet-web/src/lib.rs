//! HTTP WebUI server for the Rust port of Fnet.
//!
//! Serves the existing Python SPA (``fnet/webui/static`` with ``__TOKEN__``,
//! ``__NONCE__``, ``__VERSION__`` and ``__APP__`` substitution) and the full
//! JSON API of ``fnet/webui/server.py``: token-protected endpoints behind
//! ``X-Fnet-Token`` / ``?token=``, streaming uploads, analysis jobs, batch
//! queue, findings, reports, packet navigation, live capture, rules,
//! annotations and cracking services.

pub mod crack;
pub mod live;
pub mod mcp;
pub mod pcapoip;
pub mod services;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{OriginalUri, Path as AxumPath, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use chrono::Local;
use fnet_core::config::Config;
use fnet_core::findings::{self, MAX_FINDINGS};
use fnet_core::job::{JobError, JobManager};
use fnet_core::logger::level_tag;
use fnet_core::paths;
use fnet_core::registry::{self, CATEGORIES, FEATURES};
use fnet_core::report::{self, DEFAULT_SECTIONS};
use fnet_core::tshark::{self, ToolBox, TOOL_NAMES};
use fnet_core::webapi::{self, BatchManager};
use fnet_core::{APP_DISPLAY_NAME, VERSION};
use fnet_features::handler_registry;
use futures_util::StreamExt;
use parking_lot::Mutex;
use rand::RngCore;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::crack::{CrackManager, NtlmCrackManager};
use crate::live::LiveCapture;

pub const MAX_JSON: usize = 4 * 1024 * 1024;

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
        }
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = token.into();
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

fn json_response_with(status: StatusCode, value: &Value) -> Response {
    let body = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
    (
        status,
        [
            (CONTENT_TYPE, "application/json; charset=utf-8".to_string()),
            (CACHE_CONTROL, "no-store".to_string()),
            (HeaderName::from_static("x-content-type-options"), "nosniff".to_string()),
            (HeaderName::from_static("referrer-policy"), "no-referrer".to_string()),
        ],
        body,
    )
        .into_response()
}

fn json_reply(value: Value) -> Response {
    json_response_with(StatusCode::OK, &value)
}

fn error_response(status: StatusCode, message: &str) -> Response {
    json_response_with(status, &json!({"ok": false, "error": message}))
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

fn value_text(value: Option<&Value>) -> String {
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

fn parse_int_value(value: Option<&Value>, default: i64) -> i64 {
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
    let path = paths::log_dir().join("fnet.log");
    let Ok(text) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    let start = total.saturating_sub(limit);
    let mut records = Vec::new();
    for (offset, line) in lines[start..].iter().enumerate() {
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
// SMB3 hints (subset of fnet/smb_hints.py)
// ---------------------------------------------------------------------------

fn empty_smb_hints() -> Value {
    let mut hints = Map::new();
    let mut sources = Map::new();
    for field in SMB_HINT_FIELDS {
        hints.insert((*field).to_string(), Value::String(String::new()));
        sources.insert((*field).to_string(), Value::String(String::new()));
    }
    json!({
        "hints": Value::Object(hints),
        "sources": Value::Object(sources),
        "accounts": [],
        "notes": [],
    })
}

fn finding_extra(finding: &Value) -> Map<String, Value> {
    finding
        .get("extra")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

fn smb_hints_for_job(
    jobs: &JobManager,
    job_id: &str,
    stream: &str,
    cracked: &[Value],
) -> Value {
    let mut hints = empty_smb_hints();
    let found = match jobs.findings_for(job_id, "", "", "", 1_000_000) {
        Some(found) => found,
        None => return hints,
    };
    let items = found
        .get("findings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let requested = stream.trim().chars().filter(|ch| ch.is_ascii_digit()).collect::<String>();
    struct Account {
        user: String,
        domain: String,
        stream: String,
        password: String,
        password_source: String,
        nt_hash: String,
        nt_source: String,
        hash: String,
        mode: String,
        source: String,
    }
    let mut accounts: Vec<Account> = Vec::new();
    let mut encrypted: Vec<String> = Vec::new();
    let get_account = |accounts: &mut Vec<Account>, user: &str, domain: &str, stream_id: &str| -> usize {
        if let Some(index) = accounts.iter().position(|item| {
            item.user == user && item.domain == domain && item.stream == stream_id
        }) {
            return index;
        }
        accounts.push(Account {
            user: user.to_string(),
            domain: domain.to_string(),
            stream: stream_id.to_string(),
            password: String::new(),
            password_source: String::new(),
            nt_hash: String::new(),
            nt_source: String::new(),
            hash: String::new(),
            mode: String::new(),
            source: String::new(),
        });
        accounts.len() - 1
    };
    for item in &items {
        let extra = finding_extra(item);
        let protocol = value_text(extra.get("protocol")).to_lowercase();
        if protocol != "smb2" && protocol != "ntlm" {
            continue;
        }
        let stream_id: String = value_text(extra.get("stream"))
            .chars()
            .filter(|ch| ch.is_ascii_digit())
            .collect();
        let user = value_text(extra.get("user"));
        let domain = value_text(extra.get("domain"));
        let account = value_text(extra.get("account"));
        let smb = value_text(extra.get("smb")).to_lowercase();
        if smb == "encrypted" {
            if !stream_id.is_empty() && !encrypted.contains(&stream_id) {
                encrypted.push(stream_id.clone());
            }
            if user.is_empty() && domain.is_empty() && account.is_empty() {
                continue;
            }
        } else if user.is_empty() && domain.is_empty() && account.is_empty() {
            continue;
        }
        let index = get_account(&mut accounts, &user, &domain, &stream_id);
        let kind = value_text(item.get("kind")).to_lowercase();
        let label = if smb == "encrypted" {
            "SMB3 加密流量"
        } else if protocol == "ntlm" {
            "NTLM HASH提取"
        } else if kind == "hash" {
            "SMB NetNTLMv2 哈希"
        } else {
            "SMB NTLM 认证"
        };
        if accounts[index].source.is_empty() {
            accounts[index].source = label.to_string();
        }
        let hash = value_text(extra.get("hash"));
        let nt_hash = value_text(extra.get("nt_hash"));
        if accounts[index].hash.is_empty() && !hash.is_empty() {
            accounts[index].hash = hash.clone();
        }
        if accounts[index].mode.is_empty() {
            let mode = value_text(extra.get("mode"));
            if !mode.is_empty() {
                accounts[index].mode = mode;
            }
        }
        let bare = if nt_hash.chars().count() == 32 && nt_hash.chars().all(|ch| ch.is_ascii_hexdigit()) {
            Some(nt_hash)
        } else if hash.chars().count() == 32 && hash.chars().all(|ch| ch.is_ascii_hexdigit()) {
            Some(hash)
        } else {
            None
        };
        if let Some(value) = bare {
            if accounts[index].nt_hash.is_empty() {
                accounts[index].nt_hash = value;
                accounts[index].nt_source = label.to_string();
            }
        }
    }
    for entry in cracked {
        let password = value_text(entry.get("password"));
        if password.is_empty() {
            continue;
        }
        let user = value_text(entry.get("user"));
        let domain = value_text(entry.get("domain"));
        let stream_id: String = value_text(entry.get("stream"))
            .chars()
            .filter(|ch| ch.is_ascii_digit())
            .collect();
        let source = {
            let text = value_text(entry.get("source"));
            if text.is_empty() { "破解任务结果".to_string() } else { text }
        };
        let target = accounts.iter().position(|item| {
            (!user.is_empty() || !domain.is_empty())
                && item.user.eq_ignore_ascii_case(&user)
                && item.domain.eq_ignore_ascii_case(&domain)
                && (stream_id.is_empty() || item.stream == stream_id)
        });
        let target = target.or_else(|| {
            if accounts.len() == 1
                && (stream_id.is_empty() || accounts[0].stream == stream_id)
            {
                Some(0)
            } else if !stream_id.is_empty() {
                let scoped: Vec<usize> = accounts
                    .iter()
                    .enumerate()
                    .filter(|(_, item)| item.stream == stream_id)
                    .map(|(index, _)| index)
                    .collect();
                if scoped.len() == 1 {
                    Some(scoped[0])
                } else {
                    None
                }
            } else {
                None
            }
        });
        if let Some(index) = target {
            if accounts[index].password.is_empty() {
                accounts[index].password = password;
                accounts[index].password_source = source;
            }
        } else if !user.is_empty() || !domain.is_empty() || !stream_id.is_empty() {
            let index = get_account(&mut accounts, &user, &domain, &stream_id);
            if accounts[index].source.is_empty() {
                accounts[index].source = source.clone();
            }
            if accounts[index].password.is_empty() {
                accounts[index].password = password;
                accounts[index].password_source = source;
            }
        } else if accounts.is_empty() {
            let index = get_account(&mut accounts, "", "", "");
            accounts[index].source = source.clone();
            accounts[index].password = password;
            accounts[index].password_source = source;
        }
    }
    let mut chosen_stream = requested.clone();
    let mut stream_source = if requested.is_empty() {
        String::new()
    } else {
        "用户指定的 TCP 流".to_string()
    };
    if chosen_stream.is_empty() {
        chosen_stream = accounts
            .iter()
            .find(|item| !item.stream.is_empty() && encrypted.contains(&item.stream))
            .map(|item| item.stream.clone())
            .or_else(|| encrypted.first().cloned())
            .unwrap_or_default();
        if !chosen_stream.is_empty() {
            stream_source = "SMB3 加密流量".to_string();
        }
    }
    let account = if !chosen_stream.is_empty() {
        accounts.iter().find(|item| item.stream == chosen_stream)
    } else {
        None
    }
    .or_else(|| accounts.iter().find(|item| !item.user.is_empty() || !item.domain.is_empty()))
    .or_else(|| accounts.first());
    let mut h = Map::new();
    let mut s = Map::new();
    for field in SMB_HINT_FIELDS {
        h.insert((*field).to_string(), Value::String(String::new()));
        s.insert((*field).to_string(), Value::String(String::new()));
    }
    if let Some(account) = account {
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
        if !account.password.is_empty() {
            h.insert("password".into(), Value::String(account.password.clone()));
            let source = if account.password_source.is_empty() {
                "SMB 凭据结果".to_string()
            } else {
                account.password_source.clone()
            };
            s.insert("password".into(), Value::String(source));
        }
        if !account.nt_hash.is_empty() {
            h.insert("nt_hash".into(), Value::String(account.nt_hash.clone()));
            let source = if account.nt_source.is_empty() {
                "SMB 账号发现".to_string()
            } else {
                account.nt_source.clone()
            };
            s.insert("nt_hash".into(), Value::String(source));
        }
    } else if let Some(first) = cracked.iter().find(|entry| !value_text(entry.get("password")).is_empty()) {
        h.insert("password".into(), Value::String(value_text(first.get("password"))));
        let source = {
            let text = value_text(first.get("source"));
            if text.is_empty() { "破解任务结果".to_string() } else { text }
        };
        s.insert("password".into(), Value::String(source));
    }
    if !chosen_stream.is_empty() {
        h.insert("stream".into(), Value::String(chosen_stream.clone()));
        let source = if stream_source.is_empty() {
            "SMB3 加密流量".to_string()
        } else {
            stream_source
        };
        s.insert("stream".into(), Value::String(source));
    }
    let mut notes: Vec<String> = Vec::new();
    let get = |map: &Map<String, Value>, key: &str| -> String {
        map.get(key).and_then(Value::as_str).unwrap_or("").to_string()
    };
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
    if !get(&h, "user").is_empty() || !get(&h, "domain").is_empty() {
        let label = if !get(&h, "domain").is_empty() && !get(&h, "user").is_empty() {
            format!("{}\\{}", get(&h, "domain"), get(&h, "user"))
        } else {
            format!("{}{}", get(&h, "domain"), get(&h, "user"))
        };
        notes.push(format!("账号 {label} 来自 {}", get(&s, "user")));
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
        notes.push(
            "没有发现任何可用的 SMB3 解密线索：请先运行 NTLM 验证 / SMB 密码候选 破解 NetNTLMv2，或手动填写账号、密码与会话密钥".into(),
        );
    }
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
    hints["hints"] = Value::Object(h);
    hints["sources"] = Value::Object(s);
    hints["accounts"] = Value::Array(accounts_json);
    hints["notes"] = Value::Array(notes.into_iter().map(Value::String).collect());
    hints
}

// ---------------------------------------------------------------------------
// Static / index
// ---------------------------------------------------------------------------

async fn health() -> Response {
    json_reply(json!({"ok": true, "version": VERSION}))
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
    let csp = format!(
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'nonce-{nonce}'; img-src 'self' data:; connect-src 'self'"
    );
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (CACHE_CONTROL, "no-store".to_string()),
            (HeaderName::from_static("content-security-policy"), csp),
            (HeaderName::from_static("x-content-type-options"), "nosniff".to_string()),
            (HeaderName::from_static("referrer-policy"), "no-referrer".to_string()),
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
                (HeaderName::from_static("x-content-type-options"), "nosniff".to_string()),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => error_response(StatusCode::NOT_FOUND, "未找到"),
    }
}

// ---------------------------------------------------------------------------
// Meta / config
// ---------------------------------------------------------------------------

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
        "themes": themes_payload(),
        "theme": if theme.is_empty() { "dark".to_string() } else { theme },
        "language": if language.is_empty() { "zh".to_string() } else { language },
        "tools": tools,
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
    json_reply(json!({"ok": true, "jobs": state.jobs.list_dicts()}))
}

async fn history_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    json_reply(json!({"ok": true, "jobs": state.jobs.history(100)}))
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
}

fn job_payload(state: &AppState, job_id: &str, cursor: u64) -> Response {
    let Some(job) = state.jobs.get(job_id) else {
        return error_response(StatusCode::NOT_FOUND, "任务不存在");
    };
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
    json_reply(json!({
        "ok": true,
        "job": job_dict,
        "logs": records.iter().map(|record| record.as_dict()).collect::<Vec<_>>(),
        "cursor": last_seq,
        "artifacts": artifacts,
    }))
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
    job_payload(&state, &job_id, cursor)
}

async fn log_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    if let Some(job_id) = query.get("job").filter(|value| !value.is_empty()) {
        let cursor = query
            .get("cursor")
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(0);
        return job_payload(&state, job_id, cursor);
    }
    let limit = query
        .get("limit")
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(300);
    json_reply(json!({"ok": true, "logs": global_log_tail(limit)}))
}

// ---------------------------------------------------------------------------
// Downloads / findings / report / packet
// ---------------------------------------------------------------------------

fn file_download_response(bytes: Vec<u8>, filename: &str, content_type: &str, inline: bool) -> Response {
    let disposition = if inline { "inline" } else { "attachment" };
    let encoded = percent_encode(filename);
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, content_type.to_string()),
            (
                CONTENT_DISPOSITION,
                format!("{disposition}; filename*=UTF-8''{encoded}"),
            ),
            (CACHE_CONTROL, "no-store".to_string()),
            (HeaderName::from_static("x-content-type-options"), "nosniff".to_string()),
            (HeaderName::from_static("referrer-policy"), "no-referrer".to_string()),
        ],
        bytes,
    )
        .into_response()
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
            file_download_response(bytes, &name, "application/octet-stream", false)
        }
        Err(_) => error_response(StatusCode::NOT_FOUND, "文件不存在"),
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
        let Some(result) = state.jobs.export_findings(&job_id, "csv") else {
            return error_response(StatusCode::NOT_FOUND, "任务不存在");
        };
        let content = result["content"].as_str().unwrap_or("").to_string();
        let filename = result["filename"].as_str().unwrap_or("findings.csv");
        return file_download_response(
            content.into_bytes(),
            filename,
            "text/csv; charset=utf-8",
            false,
        );
    }
    let limit = safe_limit(query.get("limit"), 5000, 50_000);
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
    payload.insert("job".into(), Value::String(job_id.clone()));
    if let Value::Object(mut map) = found {
        if let Some(Value::Array(items)) = map.get_mut("findings") {
            webapi::merge_annotations(&state.jobs, &job_id, items);
        }
        for (key, value) in map {
            payload.insert(key, value);
        }
    }
    json_reply(Value::Object(payload))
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
        .map(String::as_str)
        .unwrap_or("html");
    let sections = query
        .get("sections")
        .map(String::as_str)
        .filter(|text| !text.is_empty());
    let Some(result) = webapi::export_report(&state.jobs, &job_id, format, sections) else {
        return error_response(StatusCode::NOT_FOUND, "任务不存在");
    };
    let content = result["content"].as_str().unwrap_or("").to_string();
    let filename = result["filename"].as_str().unwrap_or("report.html").to_string();
    let content_type = result["content_type"]
        .as_str()
        .unwrap_or("text/html; charset=utf-8")
        .to_string();
    let inline = query
        .get("inline")
        .map(|value| matches!(value.to_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let mut response = file_download_response(
        content.into_bytes(),
        &filename,
        &content_type,
        inline,
    );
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
    let Some(pcap) = state.jobs.pcap_for(&job_id).filter(|path| !path.is_empty()) else {
        return error_response(StatusCode::NOT_FOUND, "任务不存在或流量包已被删除");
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
    let base = query.get("base").cloned().unwrap_or_default();
    let target = query.get("target").cloned().unwrap_or_default();
    if base.is_empty() || target.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "需要 base 和 target 任务 ID");
    }
    let Some(result) = state.jobs.compare(&base, &target, MAX_FINDINGS) else {
        return error_response(StatusCode::NOT_FOUND, "任务不存在");
    };
    let mut payload = Map::new();
    payload.insert("ok".into(), Value::Bool(true));
    if let Value::Object(map) = result {
        for (key, value) in map {
            payload.insert(key, value);
        }
    }
    json_reply(Value::Object(payload))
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
        .map(String::as_str)
        .filter(|text| !text.is_empty());
    let Some(result) = webapi::merged_report(&state.jobs, &ids, &format, sections) else {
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
            "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
                .parse()
                .unwrap(),
        );
    }
    response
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
    let Some(notes) = webapi::load_annotations(&state.jobs, &job_id) else {
        return error_response(StatusCode::NOT_FOUND, "任务不存在");
    };
    json_reply(json!({"ok": true, "job": job_id, "annotations": Value::Object(notes)}))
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
}

async fn capture_interfaces(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    json_reply(json!({"ok": true, "interfaces": state.live.interfaces()}))
}

async fn capture_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = require_token(&state, &headers, &query) {
        return resp;
    }
    json_reply(json!({"ok": true, "capture": state.live.status()}))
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
            return Err(error_response(StatusCode::BAD_REQUEST, "请求体过大"));
        }
    }
    let bytes = match axum::body::to_bytes(body, MAX_JSON + 1).await {
        Ok(bytes) => bytes,
        Err(_) => return Err(error_response(StatusCode::BAD_REQUEST, "请求体过大")),
    };
    if bytes.len() > MAX_JSON {
        return Err(error_response(StatusCode::BAD_REQUEST, "请求体过大"));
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
    let action_name = value_text(data.get("action"));
    let pcap = value_text(data.get("pcap"));
    match action_name.as_str() {
        "stats" => {
            let sub = value_text(data.get("sub"));
            if fnet_core::logfile::is_log_input(&pcap) {
                let result = match sub.as_str() {
                    "timeline" => services::log_timeline(&pcap, parse_int_value(data.get("buckets"), 60)),
                    "hierarchy" => services::log_level_hierarchy(&pcap),
                    "ip" => services::log_top_entities(&pcap, parse_int_value(data.get("limit"), 20)),
                    "entities" => {
                        let dimension = value_text(data.get("dimension"));
                        let limit = parse_int_value(data.get("limit"), 50);
                        let success_regex = value_text(data.get("success_regex"));
                        let fail_regex = value_text(data.get("fail_regex"));
                        let subnet = data.get("subnet_prefix");
                        services::log_entity_stats(
                            &pcap,
                            &dimension,
                            limit,
                            &success_regex,
                            subnet,
                            &fail_regex,
                        )
                    }
                    "topology" => services::log_topology(&pcap),
                    "protocol" => services::log_protocol_detail(
                        &pcap,
                        &value_text(data.get("protocol")),
                        parse_int_value(data.get("limit"), 300),
                    ),
                    "timeline_packets" => services::log_timeline_packets(
                        &pcap,
                        data.get("start"),
                        data.get("end"),
                        parse_int_value(data.get("limit"), 200),
                    ),
                    _ => json!({"ok": false, "text": "日志任务不支持该统计项", "kind": "log"}),
                };
                return json_reply(result);
            }
            let result = match sub.as_str() {
                "ports" => services::port_scan(&pcap, &state.toolbox),
                "http_uri" => services::http_uri_stats(&pcap, &state.toolbox),
                "ip" => services::ip_conversations(&pcap, &state.toolbox),
                "hierarchy" => services::protocol_hierarchy(&pcap, &state.toolbox),
                "timeline" => services::traffic_timeline(
                    &pcap,
                    &state.toolbox,
                    parse_int_value(data.get("buckets"), 60),
                ),
                "topology" => services::session_topology(&pcap, &state.toolbox),
                "protocol" => services::protocol_detail(
                    &pcap,
                    &state.toolbox,
                    &value_text(data.get("protocol")),
                    parse_int_value(data.get("limit"), 300),
                ),
                "timeline_packets" => services::timeline_packets(
                    &pcap,
                    &state.toolbox,
                    data.get("start"),
                    data.get("end"),
                    parse_int_value(data.get("limit"), 200),
                ),
                _ => return error_response(StatusCode::BAD_REQUEST, "未知统计项"),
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
    if text.chars().count() > 2_000_000 {
        return error_response(StatusCode::BAD_REQUEST, "文本过长");
    }
    json_reply(services::decode_text(&text))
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
    match state.jobs.resume(&job_id) {
        Some(job) => json_reply(json!({"ok": true, "job": job.lock().as_dict()})),
        None => error_response(StatusCode::BAD_REQUEST, "任务不可恢复"),
    }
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
        Some(Value::Null) | None => data.get("id"),
        Some(value) => Some(value),
    };
    let status = value_text(data.get("status"));
    let note = data
        .get("note")
        .or_else(|| data.get("annotation"))
        .map(|value| value_text(Some(value)))
        .unwrap_or_default();
    match webapi::set_annotation(&state.jobs, &job_id, seq, &status, &note) {
        Ok(Some(result)) => json_reply(result),
        Ok(None) => error_response(StatusCode::NOT_FOUND, "任务不存在"),
        Err(message) => error_response(StatusCode::BAD_REQUEST, &message),
    }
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
    let job_id = value_text(data.get("job"));
    if job_id.trim().is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "缺少任务 ID");
    }
    let Some(pcap) = state.jobs.pcap_for(&job_id).filter(|path| !path.is_empty()) else {
        return error_response(StatusCode::NOT_FOUND, "任务不存在或流量包已被删除");
    };
    if state.toolbox.path("tshark").is_none() {
        return error_response(StatusCode::BAD_REQUEST, "未找到 tshark，无法读取流量包");
    }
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
    let _ = pcap;
    let text = "SMB3 解密在 Rust 版本中尚未实现";
    json_reply(json!({
        "ok": false,
        "job": job_id,
        "text": text,
        "log": autofill,
        "files": [],
        "keys": [],
        "flags": [],
        "sessions": [],
        "decrypted": 0,
        "error": text,
    }))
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
    match state.jobs.delete_history(&job_id) {
        Ok(true) => json_reply(json!({"ok": true, "text": "历史任务已删除"})),
        Ok(false) => json_reply(json!({"ok": false, "text": "任务不存在"})),
        Err(message) => error_response(StatusCode::BAD_REQUEST, &message),
    }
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
    boundary: Vec<u8>,
    buf: Vec<u8>,
    state: MpState,
    filename: Option<String>,
    temp: Option<PathBuf>,
    upload_dir: PathBuf,
    limit: u64,
    total: u64,
    file: Option<fs::File>,
}

impl MultipartParser {
    fn new(boundary: Vec<u8>, upload_dir: PathBuf, limit: u64) -> Self {
        MultipartParser {
            boundary,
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

    fn marker(&self) -> Vec<u8> {
        let mut marker = b"\r\n--".to_vec();
        marker.extend_from_slice(&self.boundary);
        marker
    }

    fn delimiter(&self) -> Vec<u8> {
        let mut delimiter = b"--".to_vec();
        delimiter.extend_from_slice(&self.boundary);
        delimiter
    }

    fn write_bytes(&mut self, data: &[u8]) -> Result<(), String> {
        if let Some(file) = self.file.as_mut() {
            file.write_all(data).map_err(|err| err.to_string())?;
        }
        Ok(())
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
                    let delimiter = self.delimiter();
                    if let Some(pos) = find_bytes(&self.buf, &delimiter) {
                        self.buf.drain(..pos + delimiter.len());
                        self.state = MpState::AfterBoundary;
                    } else {
                        let keep = delimiter.len().saturating_sub(1);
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
                                    self.file = Some(file);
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
                    let marker = self.marker();
                    if let Some(pos) = find_bytes(&self.buf, &marker) {
                        if matches!(self.state, MpState::Body) {
                            let data = self.buf[..pos].to_vec();
                            self.write_bytes(&data)?;
                        }
                        self.buf.drain(..pos + marker.len());
                        if matches!(self.state, MpState::Body) {
                            self.state = MpState::AfterBoundary;
                        } else {
                            self.state = MpState::AfterBoundary;
                        }
                    } else {
                        let keep = marker.len().saturating_sub(1);
                        if self.buf.len() > keep {
                            let cut = self.buf.len() - keep;
                            if matches!(self.state, MpState::Body) {
                                let data = self.buf[..cut].to_vec();
                                self.write_bytes(&data)?;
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
        self.file.take();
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
    let size = fs::metadata(&temp).map(|meta| meta.len()).unwrap_or(0);
    if size == 0 || !temp.is_file() {
        cleanup_temp(&temp);
        return error_response(StatusCode::BAD_REQUEST, "上传内容为空");
    }
    let name = safe_name(&filename);
    if matches!(
        kind,
        "keylog" | "tls_keylog" | "tls-keylog" | "tls_key" | "key" | "private_key"
            | "tls_private_key" | "tls-key"
    ) {
        let payload = fs::read(&temp).unwrap_or_default();
        cleanup_temp(&temp);
        return match upload_key(state, &name, &payload, kind) {
            Ok(value) => json_reply(value),
            Err(resp) => resp,
        };
    }
    if matches!(kind, "rules" | "rule" | "yara") {
        let result = upload_rules(state, &name, &temp);
        if result.is_err() {
            cleanup_temp(&temp);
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
        cleanup_temp(&temp);
        return error_response(
            StatusCode::BAD_REQUEST,
            "仅支持 pcap/pcapng/cap/dmp/etl 流量包，或 log/txt/out/jsonl/ndjson/json/csv/tsv 日志文件",
        );
    }
    let upload_dir = temp.parent().map(Path::to_path_buf).unwrap_or_else(|| paths::cache_dir().join("uploads"));
    let target = upload_dir.join(format!("{}_{name}", random_hex(4)));
    if let Err(err) = fs::rename(&temp, &target) {
        cleanup_temp(&temp);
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
        .route("/api/log", get(log_endpoint))
        .route("/api/compare", get(compare_endpoint))
        .route("/api/topology", get(topology_endpoint))
        .route("/api/annotations", get(annotations_info).post(annotations_set))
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
        std::thread::spawn(move || {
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
    use http_body_util::BodyExt;
    use tower::ServiceExt;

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
        let (dir, state) = test_state();
        let router = build_router(state);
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
                "compare_jobs",
                "get_report",
                "resume_job",
                "list_jobs"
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
            .handle_message(json!({"jsonrpc": "2.0", "id": 7, "method": "nope"}))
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
}
