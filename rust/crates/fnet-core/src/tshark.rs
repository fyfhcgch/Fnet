//! Bridge to the external command line tools Fnet drives.
//!
//! Mirrors ``fnet/tools/runner.py``: tool discovery, shell-free subprocess
//! execution with timeout/cancellation, ``TShark`` field extraction with
//! known-field validation, job-scoped memory LRU cache, optional disk TSV
//! cache with TTL/size pruning, and the conservative display-filter protocol
//! prefilter.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use encoding_rs::GB18030;
use parking_lot::{Condvar, Mutex};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::context::CancelToken;
use crate::logger::LogSink;
use crate::paths;

pub const TRUNCATION_MARKER: &str = "…[已截断]";
pub const DEFAULT_CACHE_MAX_MB: u64 = 512;
pub const DEFAULT_CACHE_TTL_DAYS: u64 = 14;
pub const DEFAULT_MEMORY_CACHE_MB: u64 = 32;
pub const DEFAULT_MEMORY_CACHE_ENTRIES: usize = 256;
pub const DEFAULT_PROTOCOL_CACHE_ENTRIES: usize = 16;
const PREFILTER_OVERLAP_MAX_BYTES: u64 = 8 * 1024 * 1024;
const MAX_PROBE_OVERLAPS: usize = 2;
const WEB_OVERLAP_PROTOCOLS: &[&str] = &[
    "http", "http2", "http3", "websocket", "ntlmssp", "smb", "smb2", "nbss",
];
const WEB_PAYLOAD_MARKERS: &[&[u8]] = &[
    b"HTTP/",
    b"GET /",
    b"POST /",
    b"PUT /",
    b"HEAD /",
    b"Host:",
    b"NTLMSSP",
    b"\xfeSMB",
    b"SMB",
    b"Upgrade: websocket",
];
const LEGACY_REMOVED_FIELDS: &[&str] = &["ntlmssp.ntlmauthenticate", "ntlmssp.ntlmchallenge"];
const CACHE_PRUNE_INTERVAL: f64 = 300.0;
static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const OBJECTS_CACHE_MAGIC: &[u8; 8] = b"FNETOBJ1";

const TOOL_NOISE_PREFIXES: &[&str] = &[
    "Running as user ",
    "tshark: ",
    "wireshark: ",
    "dumpcap: ",
];

// ---------------------------------------------------------------------------
// Tool discovery
// ---------------------------------------------------------------------------

fn exe_name(name: &str) -> String {
    if cfg!(target_os = "windows") && !name.to_lowercase().ends_with(".exe") {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    if cfg!(target_os = "windows") {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn which(name: &str) -> Option<String> {
    let exe = exe_name(name);
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for candidate in [dir.join(&exe), dir.join(name)] {
            if is_executable(&candidate) {
                return Some(candidate.to_string_lossy().to_string());
            }
        }
    }
    None
}

fn tool_candidates(name: &str) -> Vec<PathBuf> {
    let exe = exe_name(name);
    let tools_dir = paths::tools_dir();
    let project_root = paths::project_root();
    let mut candidates = vec![
        tools_dir.join(&exe),
        tools_dir.join(name).join(&exe),
        project_root.join("plugins").join(name).join(&exe),
        project_root.join("plugins").join("Wireshark").join(&exe),
    ];
    if cfg!(target_os = "windows") {
        candidates.push(PathBuf::from(r"C:\Program Files\Wireshark").join(&exe));
        candidates.push(PathBuf::from(r"C:\Program Files (x86)\Wireshark").join(&exe));
    } else if cfg!(target_os = "macos") {
        for dir in [
            "/Applications/Wireshark.app/Contents/MacOS",
            "/opt/homebrew/bin",
            "/usr/local/bin",
        ] {
            candidates.push(Path::new(dir).join(&exe));
        }
    } else {
        for dir in [
            "/usr/bin",
            "/usr/local/bin",
            "/usr/sbin",
            "/usr/local/sbin",
            "/snap/bin",
            "/var/lib/flatpak/exports/bin",
        ] {
            candidates.push(Path::new(dir).join(&exe));
        }
    }
    candidates
}

/// Resolve an external tool, preferring trustworthy locations.
pub fn find_tool(name: &str, configured: &str) -> Option<String> {
    if !configured.trim().is_empty() {
        let candidate = paths::expanduser(configured.trim());
        if is_executable(&candidate) {
            return Some(candidate.to_string_lossy().to_string());
        }
    }
    if let Some(found) = which(name) {
        return Some(found);
    }
    for candidate in tool_candidates(name) {
        if is_executable(&candidate) {
            return Some(candidate.to_string_lossy().to_string());
        }
    }
    None
}

pub fn tool_version(path: &str, timeout: u64) -> String {
    for flag in ["--version", "-v", "-V"] {
        let (code, out) = run(
            &[path.to_string(), flag.to_string()],
            timeout,
            None,
            None,
            false,
            None,
        );
        if code == 0 && !out.trim().is_empty() {
            return out
                .trim()
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
        }
    }
    String::new()
}

fn decode_bytes(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    if let Ok(text) = std::str::from_utf8(data) {
        return text.to_string();
    }
    let (decoded, _, had_errors) = GB18030.decode(data);
    if !had_errors {
        return decoded.into_owned();
    }
    data.iter().map(|&b| b as char).collect()
}

fn first_diagnostic(text: &str) -> String {
    for line in text.lines() {
        let stripped = line.trim();
        if !stripped.is_empty() && !TOOL_NOISE_PREFIXES.iter().any(|p| stripped.starts_with(p)) {
            return stripped.to_string();
        }
    }
    String::new()
}

/// Cut ``value`` to at most ``limit`` UTF-8 bytes, keeping text intact.
pub fn truncate_bytes(value: &str, limit: usize) -> String {
    if limit == 0 {
        return value.to_string();
    }
    let encoded = value.as_bytes();
    if encoded.len() <= limit {
        return value.to_string();
    }
    let mut clipped = &encoded[..limit];
    loop {
        match std::str::from_utf8(clipped) {
            Ok(text) => return format!("{text}{TRUNCATION_MARKER}"),
            Err(_) => {
                if clipped.is_empty() {
                    return TRUNCATION_MARKER.to_string();
                }
                clipped = &clipped[..clipped.len() - 1];
            }
        }
    }
}

fn decode_field(value: &str) -> String {
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        let inner = &value[1..value.len() - 1];
        if inner.contains("\"\"") {
            inner.replace("\"\"", "\"")
        } else {
            inner.to_string()
        }
    } else {
        value.to_string()
    }
}

// ---------------------------------------------------------------------------
// Subprocess execution
// ---------------------------------------------------------------------------

fn spawn_error(cmd: &[String], err: std::io::Error) -> (i32, String) {
    if err.kind() == std::io::ErrorKind::NotFound {
        (
            127,
            format!("找不到可执行文件: {}", cmd.first().map(String::as_str).unwrap_or("")),
        )
    } else {
        (
            126,
            format!(
                "无法执行 {}: {}",
                cmd.first().map(String::as_str).unwrap_or(""),
                err
            ),
        )
    }
}

fn collect_reader(mut reader: impl Read + Send + 'static) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 65536];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send(buffer);
    });
    rx
}

fn write_stdin(mut stdin: impl Write + Send + 'static, data: Vec<u8>) {
    std::thread::spawn(move || {
        let _ = stdin.write_all(&data);
        let _ = stdin.flush();
    });
}

fn echo_command_line(cmd: &[String]) -> String {
    format!("执行: {}", cmd.join(" "))
}

/// Run ``cmd`` and return ``(returncode, combined output)``.
///
/// ``stderr`` is merged into the returned text (stdout first, then stderr)
/// so callers can show the tail of a failure.  ``timeout <= 0`` disables the
/// watchdog; the child is always killed on timeout/cancel.
#[derive(Clone, Copy, Default)]
struct CancelSignal<'a> {
    job: Option<&'a CancelToken>,
    abort: Option<&'a CancelToken>,
}

impl<'a> CancelSignal<'a> {
    fn new(job: Option<&'a CancelToken>, abort: Option<&'a CancelToken>) -> Self {
        Self { job, abort }
    }

    fn is_set(&self) -> bool {
        self.job.map(|token| token.is_set()).unwrap_or(false)
            || self.abort.map(|token| token.is_set()).unwrap_or(false)
    }

    fn poll_interval(&self) -> Duration {
        Duration::from_millis(if self.abort.is_some() { 1 } else { 5 })
    }
}

pub fn run(
    cmd: &[String],
    timeout: u64,
    stdin: Option<&[u8]>,
    cancel: Option<&CancelToken>,
    echo: bool,
    env: Option<&HashMap<String, String>>,
) -> (i32, String) {
    run_with_signal(cmd, timeout, stdin, CancelSignal::new(cancel, None), echo, env)
}

fn spawn_process(command: &mut Command) -> std::io::Result<std::process::Child> {
    #[cfg(unix)]
    {
        let mut attempt = 0u64;
        loop {
            match command.spawn() {
                Ok(child) => return Ok(child),
                // ETXTBSY is transient when a script/binary is being replaced
                // (including parallel test fixtures) and clears on retry.
                Err(err) if err.raw_os_error() == Some(26) && attempt < 10 => {
                    attempt += 1;
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(err) => return Err(err),
            }
        }
    }
    #[cfg(not(unix))]
    {
        command.spawn()
    }
}

fn run_with_signal(
    cmd: &[String],
    timeout: u64,
    stdin: Option<&[u8]>,
    signal: CancelSignal<'_>,
    echo: bool,
    env: Option<&HashMap<String, String>>,
) -> (i32, String) {
    if cmd.is_empty() {
        return (127, "找不到可执行文件: ".to_string());
    }
    if signal.is_set() {
        return (130, "\n[已取消]".to_string());
    }
    if echo {
        let _ = crate::output::stderr_line(&echo_command_line(cmd));
    }
    let mut command = Command::new(&cmd[0]);
    command.args(&cmd[1..]);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    if let Some(env) = env {
        for (key, value) in env {
            command.env(key, value);
        }
    }
    let mut child = match spawn_process(&mut command) {
        Ok(child) => child,
        Err(err) => return spawn_error(cmd, err),
    };
    if let Some(data) = stdin {
        if let Some(handle) = child.stdin.take() {
            write_stdin(handle, data.to_vec());
        }
    }
    let stdout_rx = collect_reader(child.stdout.take().unwrap());
    let stderr_rx = collect_reader(child.stderr.take().unwrap());
    let started = Instant::now();
    let mut timed_out = false;
    let mut cancelled = false;
    let status = loop {
        if signal.is_set() {
            cancelled = true;
            let _ = child.kill();
            break child.wait().ok();
        }
        if timeout > 0 && started.elapsed() >= Duration::from_secs(timeout) {
            timed_out = true;
            let _ = child.kill();
            break child.wait().ok();
        }
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => std::thread::sleep(signal.poll_interval()),
            Err(_) => break None,
        }
    };
    let stdout = stdout_rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_default();
    let stderr = stderr_rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_default();
    let mut out = stdout;
    out.extend_from_slice(&stderr);
    let text = decode_bytes(&out);
    if cancelled {
        return (130, format!("{text}\n[已取消]"));
    }
    if timed_out {
        return (124, format!("{text}\n[命令执行超时]"));
    }
    match status {
        Some(status) => (status.code().unwrap_or(1), text),
        None => (1, text),
    }
}

struct LineRunResult {
    code: i32,
    stderr: String,
    timed_out: bool,
    cancelled: bool,
}

/// Stream stdout lines from a child process, calling ``on_line`` for each.
fn run_stdout_lines(
    cmd: &[String],
    timeout: u64,
    signal: CancelSignal<'_>,
    mut on_line: impl FnMut(&str),
) -> LineRunResult {
    if cmd.is_empty() {
        return LineRunResult {
            code: 127,
            stderr: "找不到可执行文件: ".into(),
            timed_out: false,
            cancelled: false,
        };
    }
    if signal.is_set() {
        return LineRunResult {
            code: 130,
            stderr: String::new(),
            timed_out: false,
            cancelled: true,
        };
    }
    let mut command = Command::new(&cmd[0]);
    command.args(&cmd[1..]);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match spawn_process(&mut command) {
        Ok(child) => child,
        Err(err) => {
            let (code, text) = spawn_error(cmd, err);
            return LineRunResult {
                code,
                stderr: text,
                timed_out: false,
                cancelled: false,
            };
        }
    };
    let stdout = child.stdout.take().unwrap();
    let stderr_rx = collect_reader(child.stderr.take().unwrap());
    let (line_tx, line_rx) = mpsc::sync_channel::<Option<String>>(1024);
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut buffer = Vec::new();
        loop {
            buffer.clear();
            match reader.read_until(b'\n', &mut buffer) {
                Ok(0) => break,
                Ok(_) => {
                    while matches!(buffer.last(), Some(b'\n') | Some(b'\r')) {
                        buffer.pop();
                    }
                    let line = String::from_utf8_lossy(&buffer).to_string();
                    if line_tx.send(Some(line)).is_err() {
                        return;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = line_tx.send(None);
    });
    let started = Instant::now();
    let mut timed_out = false;
    let mut cancelled = false;
    let mut stdout_done = false;
    let mut status: Option<std::process::ExitStatus> = None;
    loop {
        if signal.is_set() {
            cancelled = true;
            let _ = child.kill();
            status = child.wait().ok();
            break;
        }
        if timeout > 0 && started.elapsed() >= Duration::from_secs(timeout) {
            timed_out = true;
            let _ = child.kill();
            status = child.wait().ok();
            break;
        }
        if !stdout_done {
            match line_rx.recv_timeout(signal.poll_interval()) {
                Ok(Some(line)) => on_line(&line),
                Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected) => stdout_done = true,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        } else {
            let sleep_ms = if signal.abort.is_some() { 1 } else { 2 };
            std::thread::sleep(Duration::from_millis(sleep_ms));
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(Some(exit)) => status = Some(exit),
                Ok(None) => {}
                Err(_) => status = None,
            }
        }
        if stdout_done && status.is_some() {
            break;
        }
        if stdout_done && status.is_none() {
            // Child still running after closing stdout; wait for exit unless
            // it has already been reaped above.
            match child.try_wait() {
                Ok(Some(exit)) => {
                    status = Some(exit);
                    break;
                }
                Ok(None) => {}
                Err(_) => break,
            }
        }
    }
    let stderr = decode_bytes(
        &stderr_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_default(),
    );
    let code = match status {
        Some(status) => status.code().unwrap_or(1),
        None => 1,
    };
    LineRunResult {
        code,
        stderr,
        timed_out,
        cancelled,
    }
}

/// Count frames using capinfos, then tshark ``io,stat``, then the native reader.
pub fn count_frames(pcap: &str, tshark_path: &str, timeout: u64) -> u64 {
    if let Some(capinfos) = which("capinfos") {
        let (code, out) = run(
            &[
                capinfos,
                "-c".into(),
                "-M".into(),
                pcap.to_string(),
            ],
            timeout,
            None,
            None,
            false,
            None,
        );
        if code == 0 {
            if let Some(caps) = Regex::new(r"Number of packets:\s*(\d+)")
                .unwrap()
                .captures(&out)
            {
                if let Ok(value) = caps[1].parse::<u64>() {
                    return value;
                }
            }
        }
    }
    if !tshark_path.is_empty() {
        let (code, out) = run(
            &[
                tshark_path.to_string(),
                "-r".into(),
                pcap.to_string(),
                "-q".into(),
                "-z".into(),
                "io,stat,0".into(),
            ],
            timeout,
            None,
            None,
            false,
            None,
        );
        if code == 0 {
            let re = Regex::new(r"\|\s*[\d.]+ <>\s*[\d.]+\s*\|\s*(\d+)\s*\|").unwrap();
            let matches: Vec<&str> = re
                .captures_iter(&out)
                .filter_map(|caps| caps.get(1).map(|m| m.as_str()))
                .collect();
            if let Some(last) = matches.last() {
                if let Ok(value) = last.parse::<u64>() {
                    return value;
                }
            }
        }
    }
    crate::pcap::count_packets(pcap)
}

// ---------------------------------------------------------------------------
// Cache pruning
// ---------------------------------------------------------------------------

fn mtime_secs(meta: &fs::Metadata) -> f64 {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Evict old/oversized ``.tsv`` files from ``directory``.
pub fn prune_cache(
    directory: &Path,
    max_bytes: u64,
    ttl_seconds: f64,
    now: Option<f64>,
) -> (usize, u64) {
    let reference = now.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    });
    let mut removed = 0usize;
    let mut freed = 0u64;
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(_) => return (0, 0),
    };
    let mut kept: Vec<(f64, u64, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let managed = path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext == "tsv" || ext == "objects")
            .unwrap_or(false);
        if !path.is_file() || !managed {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let mtime = mtime_secs(&meta);
        if ttl_seconds > 0.0 && reference - mtime > ttl_seconds {
            if fs::remove_file(&path).is_ok() {
                removed += 1;
                freed += meta.len();
            }
            continue;
        }
        kept.push((mtime, meta.len(), path));
    }
    if max_bytes > 0 {
        let mut total: u64 = kept.iter().map(|(_, size, _)| *size).sum();
        if total > max_bytes {
            kept.sort_by(|a, b| {
                a.0.partial_cmp(&b.0)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then(a.1.cmp(&b.1))
                    .then(a.2.cmp(&b.2))
            });
            for (_, size, path) in kept {
                if total <= max_bytes {
                    break;
                }
                if fs::remove_file(&path).is_ok() {
                    removed += 1;
                    freed += size;
                    total = total.saturating_sub(size);
                }
            }
        }
    }
    (removed, freed)
}

fn schedule_cache_maintenance(directory: &Path, max_bytes: u64, ttl_seconds: f64) {
    static LAST_PRUNE: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    let table = LAST_PRUNE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = directory.to_string_lossy().to_string();
    let now = Instant::now();
    {
        let mut map = table.lock();
        if let Some(last) = map.get(&key) {
            if now.duration_since(*last).as_secs_f64() < CACHE_PRUNE_INTERVAL {
                return;
            }
        }
        map.insert(key, now);
    }
    let _ = prune_cache(directory, max_bytes, ttl_seconds, None);
}

// ---------------------------------------------------------------------------
// Memory cache
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct CachedRows {
    pub rows: Vec<Vec<String>>,
    pub truncated: usize,
    pub capped: bool,
    pub size: usize,
}

fn estimate_rows_bytes(rows: &[Vec<String>]) -> usize {
    let mut total = 64usize;
    for row in rows {
        total += 56;
        for value in row {
            total += 49 + value.len();
        }
    }
    total
}

/// Identity of one tshark field query, used for superset cache projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QueryMeta {
    pub pcap_identity: (String, u64, u128),
    pub tshark_path: String,
    pub fields: Vec<String>,
    pub display_filter: String,
    pub extra: Vec<String>,
    pub two_pass: bool,
    pub max_field_bytes: usize,
    pub max_rows: usize,
}

impl QueryMeta {
    fn base_matches(&self, other: &QueryMeta) -> bool {
        self.pcap_identity == other.pcap_identity
            && self.tshark_path == other.tshark_path
            && self.display_filter == other.display_filter
            && self.extra == other.extra
            && self.two_pass == other.two_pass
            && self.max_field_bytes == other.max_field_bytes
            && self.max_rows == other.max_rows
    }
}

enum FieldsAttempt {
    Rows(Vec<Vec<String>>),
    Cancelled,
    Failed {
        code: i32,
        stderr: String,
        saw_output: bool,
        timed_out: bool,
    },
}

struct ProbeWait {
    done: Mutex<bool>,
    cond: Condvar,
}

impl ProbeWait {
    fn new() -> Self {
        ProbeWait {
            done: Mutex::new(false),
            cond: Condvar::new(),
        }
    }

    fn mark_done(&self) {
        let mut done = self.done.lock();
        *done = true;
        self.cond.notify_all();
    }

    fn wait(&self, cancel: Option<&CancelToken>, abort: Option<&CancelToken>) {
        let mut done = self.done.lock();
        while !*done
            && !cancel.map(|token| token.is_set()).unwrap_or(false)
            && !abort.map(|token| token.is_set()).unwrap_or(false)
        {
            self.cond.wait_for(&mut done, Duration::from_millis(5));
        }
    }
}

struct ProbeWaitGuard<'a>(&'a ProbeWait);

impl Drop for ProbeWaitGuard<'_> {
    fn drop(&mut self) {
        self.0.mark_done();
    }
}

struct CacheEntry {
    key: String,
    rows: Vec<Vec<String>>,
    truncated: usize,
    capped: bool,
    size: usize,
    meta: Option<QueryMeta>,
    last: u64,
}

struct MemCacheInner {
    max_bytes: usize,
    max_entries: usize,
    protocol_entries: usize,
    rows: Vec<CacheEntry>,
    protocols: Vec<(String, Option<HashSet<String>>, u64)>,
    tick: u64,
    bytes: usize,
    hits: u64,
    misses: u64,
    evictions: u64,
    skipped: u64,
}

struct ProbeOverlapClaim<'a> {
    cache: &'a TSharkMemoryCache,
    key: String,
}

impl Drop for ProbeOverlapClaim<'_> {
    fn drop(&mut self) {
        self.cache.release_probe_overlap(&self.key);
    }
}

/// Thread-safe, byte/entry bounded LRU for one job's tshark results.
pub struct TSharkMemoryCache {
    inner: Mutex<MemCacheInner>,
    gates: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    probe_overlap: Mutex<HashMap<String, usize>>,
    payload_hints: Mutex<HashMap<String, bool>>,
}

impl TSharkMemoryCache {
    pub fn new(max_bytes: usize, max_entries: usize) -> Self {
        Self::with_protocol_entries(max_bytes, max_entries, DEFAULT_PROTOCOL_CACHE_ENTRIES)
    }

    pub fn with_protocol_entries(
        max_bytes: usize,
        max_entries: usize,
        protocol_entries: usize,
    ) -> Self {
        TSharkMemoryCache {
            inner: Mutex::new(MemCacheInner {
                max_bytes,
                max_entries,
                protocol_entries,
                rows: Vec::new(),
                protocols: Vec::new(),
                tick: 0,
                bytes: 0,
                hits: 0,
                misses: 0,
                evictions: 0,
                skipped: 0,
            }),
            gates: Mutex::new(HashMap::new()),
            probe_overlap: Mutex::new(HashMap::new()),
            payload_hints: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn try_claim_probe_overlap(&self, key: &str) -> bool {
        let mut claims = self.probe_overlap.lock();
        let count = claims.entry(key.to_string()).or_insert(0);
        if *count >= MAX_PROBE_OVERLAPS {
            return false;
        }
        *count += 1;
        true
    }

    pub(crate) fn release_probe_overlap(&self, key: &str) {
        let mut claims = self.probe_overlap.lock();
        if let Some(count) = claims.get_mut(key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                claims.remove(key);
            }
        }
    }

    pub(crate) fn get_payload_hint(&self, key: &str) -> Option<bool> {
        self.payload_hints.lock().get(key).copied()
    }

    pub(crate) fn put_payload_hint(&self, key: &str, value: bool) {
        let mut hints = self.payload_hints.lock();
        if hints.len() >= 64 {
            hints.clear();
        }
        hints.insert(key.to_string(), value);
    }

    /// Per-key lock used to collapse concurrent identical tshark queries.
    pub(crate) fn gate(&self, key: &str) -> Arc<Mutex<()>> {
        let mut gates = self.gates.lock();
        gates
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn cached_rows(entry: &CacheEntry) -> CachedRows {
        CachedRows {
            rows: entry.rows.clone(),
            truncated: entry.truncated,
            capped: entry.capped,
            size: entry.size,
        }
    }

    fn project_rows(
        entry_fields: &[String],
        rows: &[Vec<String>],
        requested: &[String],
    ) -> Option<Vec<Vec<String>>> {
        let mut mapping: Vec<usize> = Vec::with_capacity(requested.len());
        for name in requested {
            let index = entry_fields.iter().position(|field| field == name)?;
            mapping.push(index);
        }
        Some(
            rows.iter()
                .map(|row| {
                    mapping
                        .iter()
                        .map(|&index| row.get(index).cloned().unwrap_or_default())
                        .collect()
                })
                .collect(),
        )
    }

    pub fn get(&self, key: &str) -> Option<CachedRows> {
        let mut inner = self.inner.lock();
        inner.tick += 1;
        let tick = inner.tick;
        let mut found = None;
        if let Some(entry) = inner.rows.iter_mut().find(|entry| entry.key == key) {
            entry.last = tick;
            found = Some(Self::cached_rows(entry));
        }
        if found.is_some() {
            inner.hits += 1;
        } else {
            inner.misses += 1;
        }
        found
    }

    /// Look up an exact query key or project a superset query with the same
    /// capture/filter/options.  Projection is skipped for truncated/capped
    /// entries so warning counts stay identical to a direct tshark run.
    pub(crate) fn lookup_query(&self, key: &str, meta: &QueryMeta) -> Option<CachedRows> {
        let mut inner = self.inner.lock();
        inner.tick += 1;
        let tick = inner.tick;
        let mut exact = None;
        for entry in inner.rows.iter_mut() {
            if entry.key == key {
                entry.last = tick;
                exact = Some(Self::cached_rows(entry));
                break;
            }
        }
        if exact.is_some() {
            inner.hits += 1;
            return exact;
        }
        let mut projected: Option<CachedRows> = None;
        for entry in inner.rows.iter_mut() {
            if entry.truncated != 0 || entry.capped {
                continue;
            }
            let Some(entry_meta) = entry.meta.as_ref() else {
                continue;
            };
            if !meta.base_matches(entry_meta) {
                continue;
            }
            let Some(rows) = Self::project_rows(&entry_meta.fields, &entry.rows, &meta.fields)
            else {
                continue;
            };
            entry.last = tick;
            let size = estimate_rows_bytes(&rows);
            projected = Some(CachedRows {
                rows,
                truncated: 0,
                capped: false,
                size,
            });
            break;
        }
        if projected.is_some() {
            inner.hits += 1;
        } else {
            inner.misses += 1;
        }
        projected
    }

    fn put_entry(
        &self,
        key: &str,
        rows: &[Vec<String>],
        truncated: usize,
        capped: bool,
        meta: Option<QueryMeta>,
    ) -> bool {
        let size = estimate_rows_bytes(rows);
        let mut inner = self.inner.lock();
        if inner.max_bytes == 0 || inner.max_entries == 0 {
            inner.skipped += 1;
            return false;
        }
        if size > inner.max_bytes {
            inner.skipped += 1;
            return false;
        }
        let rows = rows.to_vec();
        inner.tick += 1;
        let tick = inner.tick;
        if let Some(pos) = inner.rows.iter().position(|entry| entry.key == key) {
            let old = inner.rows.remove(pos);
            inner.bytes = inner.bytes.saturating_sub(old.size);
        }
        inner.rows.push(CacheEntry {
            key: key.to_string(),
            rows,
            truncated,
            capped,
            size,
            meta,
            last: tick,
        });
        inner.bytes += size;
        while !inner.rows.is_empty()
            && (inner.bytes > inner.max_bytes || inner.rows.len() > inner.max_entries)
        {
            let pos = inner
                .rows
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.last)
                .map(|(index, _)| index)
                .unwrap_or(0);
            let evicted = inner.rows.remove(pos);
            inner.bytes = inner.bytes.saturating_sub(evicted.size);
            inner.evictions += 1;
        }
        true
    }

    pub fn put(&self, key: &str, rows: &[Vec<String>], truncated: usize, capped: bool) -> bool {
        self.put_entry(key, rows, truncated, capped, None)
    }

    pub(crate) fn put_query(
        &self,
        key: &str,
        rows: &[Vec<String>],
        truncated: usize,
        capped: bool,
        meta: QueryMeta,
    ) -> bool {
        self.put_entry(key, rows, truncated, capped, Some(meta))
    }

    /// Returns ``Some(value)`` when the key is cached (``value`` may be None).
    pub fn get_protocols(&self, key: &str) -> Option<Option<HashSet<String>>> {
        let mut inner = self.inner.lock();
        inner.tick += 1;
        let tick = inner.tick;
        if let Some((_, value, last)) = inner.protocols.iter_mut().find(|(k, _, _)| k == key) {
            *last = tick;
            Some(value.clone())
        } else {
            None
        }
    }

    pub fn put_protocols(&self, key: &str, value: Option<HashSet<String>>) {
        let mut inner = self.inner.lock();
        if inner.protocol_entries == 0 {
            return;
        }
        inner.tick += 1;
        let tick = inner.tick;
        inner.protocols.retain(|(k, _, _)| k != key);
        inner.protocols.push((key.to_string(), value, tick));
        while inner.protocols.len() > inner.protocol_entries {
            let pos = inner
                .protocols
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, _, last))| *last)
                .map(|(index, _)| index)
                .unwrap_or(0);
            inner.protocols.remove(pos);
        }
    }

    pub fn clear(&self) {
        let mut inner = self.inner.lock();
        inner.rows.clear();
        inner.protocols.clear();
        inner.bytes = 0;
        drop(inner);
        self.payload_hints.lock().clear();
    }

    pub fn stats(&self) -> Value {
        let inner = self.inner.lock();
        json!({
            "entries": inner.rows.len(),
            "bytes": inner.bytes,
            "max_bytes": inner.max_bytes,
            "max_entries": inner.max_entries,
            "hits": inner.hits,
            "misses": inner.misses,
            "evictions": inner.evictions,
            "skipped": inner.skipped,
            "protocols": inner.protocols.len(),
        })
    }
}

impl Default for TSharkMemoryCache {
    fn default() -> Self {
        Self::new(
            (DEFAULT_MEMORY_CACHE_MB as usize) * 1024 * 1024,
            DEFAULT_MEMORY_CACHE_ENTRIES,
        )
    }
}

// ---------------------------------------------------------------------------
// Protocol prefilter
// ---------------------------------------------------------------------------

const ALWAYS_FIELD_PREFIXES: &[&str] = &["frame", "_ws"];

fn protocol_field_aliases(prefix: &str) -> Vec<&'static str> {
    match prefix {
        "usbhid" => vec!["usb", "usbhid"],
        "usbms" => vec!["usb", "usbms", "scsi"],
        "mbtcp" => vec!["mbtcp", "modbus"],
        "icmp" => vec!["icmp"],
        "tls" => vec!["tls", "quic", "dtls"],
        "http" => vec!["http", "http2", "http3", "websocket"],
        "http3" => vec!["http3", "quic"],
        "dns" => vec!["dns", "mdns"],
        "gtp" => vec!["gtp", "gtpv2", "gtpprime", "gtp_ext_hdr"],
        "iec60870_asdu" => vec!["iec60870_asdu", "iec60870_104", "iec60870_101"],
        "iec60870_104" => vec!["iec60870_104", "iec60870_asdu"],
        _ => Vec::new(),
    }
}

fn export_protocol_aliases(protocol: &str) -> Vec<&'static str> {
    match protocol.to_lowercase().as_str() {
        "http" => vec!["http", "http2", "http3"],
        "smb" => vec!["smb", "smb2"],
        "ftp" => vec!["ftp", "ftp-data"],
        "imf" => vec!["imf", "smtp", "imap", "pop"],
        "tftp" => vec!["tftp"],
        "dicom" => vec!["dicom"],
        _ => Vec::new(),
    }
}

const KNOWN_PROTOCOL_TOKENS: &[&str] = &[
    "http", "http2", "http3", "websocket", "quic", "tls", "dns", "mdns", "icmp", "icmpv6",
    "arp", "ip", "ipv6", "tcp", "udp", "telnet", "ftp", "ftp-data", "smtp", "imap", "pop",
    "mysql", "gtp", "gtpv2", "gtpprime", "gtp_ext_hdr", "kerberos", "ntlmssp", "smb", "smb2",
    "nbss", "ldap", "modbus", "mbtcp", "mbudp", "mbrtu", "mqtt", "mqttsn", "s7comm", "omron",
    "goose", "r-goose", "mms", "iec60870_asdu", "iec60870_104", "iec60870_101", "usb", "usbhid",
    "usbms", "bthci_cmd", "bthci_acl", "bthci_evt", "btatt", "btl2cap", "bluetooth", "eapol",
    "wlan", "wlan_radio", "radiotap", "scsi", "resp", "pgsql", "mongo", "ssh", "data",
    "data-text-lines", "x509sat", "x509ce", "tpkt", "cotp", "t125", "rdp",
];

fn protocol_label_single(name: &str) -> String {
    let label = match name.to_lowercase().as_str() {
        "http" => "HTTP",
        "http2" => "HTTP/2",
        "http3" => "HTTP/3",
        "websocket" => "WebSocket",
        "quic" => "QUIC",
        "tls" => "TLS",
        "dns" => "DNS",
        "mdns" => "mDNS",
        "icmp" => "ICMP",
        "icmpv6" => "ICMPv6",
        "arp" => "ARP",
        "ip" => "IP",
        "ipv6" => "IPv6",
        "tcp" => "TCP",
        "udp" => "UDP",
        "telnet" => "Telnet",
        "ftp" => "FTP",
        "ftp-data" => "FTP-DATA",
        "smtp" => "SMTP",
        "imap" => "IMAP",
        "pop" => "POP3",
        "mysql" => "MySQL",
        "gtp" => "GTP",
        "gtpv2" => "GTPv2",
        "gtpprime" => "GTP'",
        "gtp_ext_hdr" => "GTP",
        "kerberos" => "Kerberos",
        "ntlmssp" => "NTLMSSP",
        "smb" => "SMB",
        "smb2" => "SMB2",
        "nbss" => "NBSS",
        "ldap" => "LDAP",
        "modbus" => "Modbus",
        "mbtcp" => "Modbus/TCP",
        "mbudp" => "Modbus/UDP",
        "mbrtu" => "Modbus RTU",
        "mqtt" => "MQTT",
        "mqttsn" => "MQTT-SN",
        "s7comm" => "S7comm",
        "omron" => "OMRON FINS",
        "goose" => "GOOSE",
        "r-goose" => "R-GOOSE",
        "mms" => "MMS",
        "iec60870_asdu" => "IEC 60870-5-104",
        "iec60870_104" => "IEC 60870-5-104",
        "iec60870_101" => "IEC 60870-5-101",
        "usb" => "USB",
        "usbhid" => "USB HID",
        "usbms" => "USB Mass Storage",
        "bthci_cmd" => "Bluetooth HCI",
        "bthci_acl" => "Bluetooth HCI",
        "bthci_evt" => "Bluetooth HCI",
        "btatt" => "Bluetooth ATT",
        "btl2cap" => "Bluetooth L2CAP",
        "bluetooth" => "Bluetooth",
        "eapol" => "EAPOL",
        "wlan" => "WLAN",
        "scsi" => "SCSI",
        "resp" => "RESP",
        "pgsql" => "PostgreSQL",
        "mongo" => "MongoDB",
        "ssh" => "SSH",
        "data" => "原始数据",
        _ => return name.to_string(),
    };
    label.to_string()
}

/// Human readable Chinese/technical label for missing protocol names.
pub fn protocol_label(names: &[String]) -> String {
    let mut labels: Vec<String> = Vec::new();
    for name in names {
        let label = protocol_label_single(name);
        if !label.is_empty() && !labels.contains(&label) {
            labels.push(label);
        }
    }
    if labels.is_empty() {
        "所需".to_string()
    } else {
        labels.join("/")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Str,
    Op(String),
    Num(String),
    Ident(String),
}

fn tokenize_filter(text: &str) -> Option<Vec<Token>> {
    let chars: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0usize;
    let length = chars.len();
    while index < length {
        let ch = chars[index];
        if ch.is_whitespace() {
            index += 1;
            continue;
        }
        if ch == '\'' || ch == '"' {
            let quote = ch;
            index += 1;
            let mut closed = false;
            while index < length {
                if chars[index] == '\\' {
                    index += 2;
                    continue;
                }
                if chars[index] == quote {
                    index += 1;
                    closed = true;
                    break;
                }
                index += 1;
            }
            if !closed {
                return None;
            }
            tokens.push(Token::Str);
            continue;
        }
        if index + 1 < length {
            let pair: String = chars[index..index + 2].iter().collect();
            if ["&&", "||", "==", "!=", ">=", "<=", "~="].contains(&pair.as_str()) {
                tokens.push(Token::Op(pair));
                index += 2;
                continue;
            }
        }
        if "()[]<>!~,:+-*/%&|^?{}".contains(ch) {
            tokens.push(Token::Op(ch.to_string()));
            index += 1;
            continue;
        }
        if ch.is_ascii_digit() {
            let mut end = index + 1;
            while end < length
                && (chars[end].is_alphanumeric() || matches!(chars[end], '.' | '_'))
            {
                end += 1;
            }
            tokens.push(Token::Num(chars[index..end].iter().collect()));
            index = end;
            continue;
        }
        if ch.is_alphabetic() || ch == '_' {
            let mut end = index + 1;
            while end < length
                && (chars[end].is_alphanumeric() || matches!(chars[end], '_' | '.' | '-'))
            {
                end += 1;
            }
            tokens.push(Token::Ident(chars[index..end].iter().collect()));
            index = end;
            continue;
        }
        return None;
    }
    Some(tokens)
}

const FILTER_WORD_OPS: &[&str] = &[
    "and", "or", "not", "contains", "matches", "eq", "ne", "gt", "ge", "lt", "le", "in",
    "bitwise_and", "bitwise_or", "bitwise_xor", "shl", "shr",
];
const FILTER_CMP_OPS: &[&str] = &[
    "contains", "matches", "eq", "ne", "gt", "ge", "lt", "le", "in", "bitwise_and",
    "bitwise_or", "bitwise_xor", "shl", "shr",
];

#[derive(Debug, Clone)]
enum Node {
    Proto {
        name: String,
        aliases: Vec<String>,
    },
    And(Box<Node>, Box<Node>),
    Or(Box<Node>, Box<Node>),
    Not,
    Cmp(Box<Node>, Box<Node>),
    Unknown,
}

struct FilterParser {
    tokens: Vec<Token>,
    pos: usize,
}

impl FilterParser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn take(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.pos).cloned();
        if token.is_some() {
            self.pos += 1;
        }
        token
    }

    fn peek_is(&self, expected: &Token) -> bool {
        self.peek() == Some(expected)
    }

    fn peek_word(&self) -> String {
        match self.peek() {
            Some(Token::Ident(value)) => value.to_lowercase(),
            _ => String::new(),
        }
    }

    fn parse(&mut self) -> Node {
        let node = self.parse_or();
        if self.pos != self.tokens.len() {
            return Node::Unknown;
        }
        node
    }

    fn parse_or(&mut self) -> Node {
        let mut node = self.parse_and();
        loop {
            let is_or = self.peek_is(&Token::Op("||".into())) || self.peek_word() == "or";
            if !is_or {
                break;
            }
            self.take();
            let right = self.parse_and();
            node = Node::Or(Box::new(node), Box::new(right));
        }
        node
    }

    fn parse_and(&mut self) -> Node {
        let mut node = self.parse_unary();
        loop {
            let is_and = self.peek_is(&Token::Op("&&".into())) || self.peek_word() == "and";
            if !is_and {
                break;
            }
            self.take();
            let right = self.parse_unary();
            node = Node::And(Box::new(node), Box::new(right));
        }
        node
    }

    fn parse_unary(&mut self) -> Node {
        if self.peek_is(&Token::Op("!".into())) || self.peek_word() == "not" {
            self.take();
            let _ = self.parse_unary();
            return Node::Not;
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Node {
        let left = self.parse_atom();
        let Some(token) = self.peek().cloned() else {
            return left;
        };
        match &token {
            Token::Op(value)
                if ["==", "!=", ">=", "<=", ">", "<", "~=", "~"].contains(&value.as_str()) =>
            {
                self.take();
                let right = self.parse_atom();
                return Node::Cmp(Box::new(left), Box::new(right));
            }
            Token::Ident(value) if FILTER_CMP_OPS.contains(&value.to_lowercase().as_str()) => {
                self.take();
                let right = self.parse_atom();
                return Node::Cmp(Box::new(left), Box::new(right));
            }
            _ => {}
        }
        left
    }

    fn classify_ident(name: &str) -> Node {
        if let Some((prefix, _)) = name.split_once('.') {
            let prefix = prefix.to_lowercase();
            if ALWAYS_FIELD_PREFIXES.contains(&prefix.as_str()) {
                return Node::Unknown;
            }
            let aliases = protocol_field_aliases(&prefix);
            let aliases = if aliases.is_empty() {
                vec![prefix.clone()]
            } else {
                aliases.into_iter().map(str::to_string).collect()
            };
            return Node::Proto { name: prefix, aliases };
        }
        let lowered = name.to_lowercase();
        if KNOWN_PROTOCOL_TOKENS.contains(&lowered.as_str()) {
            return Node::Proto {
                name: lowered.clone(),
                aliases: vec![lowered],
            };
        }
        Node::Unknown
    }

    fn parse_atom(&mut self) -> Node {
        let Some(token) = self.peek().cloned() else {
            return Node::Unknown;
        };
        match token {
            Token::Op(ref value) if value == "(" => {
                self.take();
                let node = self.parse_or();
                if !self.peek_is(&Token::Op(")".into())) {
                    return Node::Unknown;
                }
                self.take();
                node
            }
            Token::Op(ref value) if value == "!" => {
                self.take();
                let _ = self.parse_unary();
                Node::Not
            }
            Token::Str | Token::Num(_) => {
                self.take();
                Node::Unknown
            }
            Token::Ident(value) => {
                self.take();
                let lowered = value.to_lowercase();
                if lowered == "true" || lowered == "false" {
                    return Node::Unknown;
                }
                if FILTER_WORD_OPS.contains(&lowered.as_str()) {
                    return Node::Unknown;
                }
                if self.peek_is(&Token::Op("(".into())) {
                    let mut depth = 0i32;
                    while self.peek().is_some() {
                        let inner = self.take();
                        match inner {
                            Some(Token::Op(ref op)) if op == "(" => depth += 1,
                            Some(Token::Op(ref op)) if op == ")" => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    return Node::Unknown;
                }
                if self.peek_is(&Token::Op("[".into())) {
                    while self.peek().is_some() {
                        if self.take() == Some(Token::Op("]".into())) {
                            break;
                        }
                    }
                }
                Self::classify_ident(&value)
            }
            _ => Node::Unknown,
        }
    }
}

fn parse_display_filter(text: &str) -> Option<Node> {
    if text.trim().is_empty() {
        return None;
    }
    let tokens = tokenize_filter(text)?;
    if tokens.is_empty() {
        return None;
    }
    Some(FilterParser { tokens, pos: 0 }.parse())
}

fn formula_protocols(node: &Node, out: &mut HashSet<String>) {
    match node {
        Node::Proto { name, .. } => {
            out.insert(name.clone());
        }
        Node::And(a, b) | Node::Or(a, b) | Node::Cmp(a, b) => {
            formula_protocols(a, out);
            formula_protocols(b, out);
        }
        _ => {}
    }
}

fn filter_definitely_false(node: &Node, present: &HashSet<String>) -> bool {
    match node {
        Node::Proto { aliases, .. } => !aliases.iter().any(|name| present.contains(name)),
        Node::Unknown | Node::Not => false,
        Node::And(a, b) => {
            filter_definitely_false(a, present) || filter_definitely_false(b, present)
        }
        Node::Or(a, b) => {
            filter_definitely_false(a, present) && filter_definitely_false(b, present)
        }
        Node::Cmp(a, b) => {
            filter_definitely_false(a, present) || filter_definitely_false(b, present)
        }
    }
}

fn filter_missing_protocols(node: &Node, present: &HashSet<String>, out: &mut Vec<String>) {
    match node {
        Node::Proto { name, aliases } => {
            if !aliases.iter().any(|alias| present.contains(alias)) && !out.contains(name) {
                out.push(name.clone());
            }
        }
        Node::And(a, b) | Node::Or(a, b) | Node::Cmp(a, b) => {
            filter_missing_protocols(a, present, out);
            filter_missing_protocols(b, present, out);
        }
        _ => {}
    }
}

fn parse_protocol_hierarchy(text: &str) -> Option<HashSet<String>> {
    let re = Regex::new(r"^\s*([A-Za-z0-9_.\-]+)\s+frames:\s*\d+").unwrap();
    let mut protocols = HashSet::new();
    for line in text.lines() {
        if let Some(caps) = re.captures(line) {
            protocols.insert(caps[1].to_string());
        }
    }
    if protocols.is_empty() {
        None
    } else {
        Some(protocols)
    }
}

// ---------------------------------------------------------------------------
// TShark
// ---------------------------------------------------------------------------

/// Default concurrent tshark subprocess budget when config is ``0`` (auto).
pub fn default_tshark_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1)
        .clamp(1, 8)
}

struct TSharkLimiter {
    capacity: usize,
    state: Mutex<usize>,
    available: Condvar,
}

impl TSharkLimiter {
    fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        TSharkLimiter {
            capacity,
            state: Mutex::new(capacity),
            available: Condvar::new(),
        }
    }

    fn acquire(&self) -> TSharkPermit<'_> {
        let mut available = self.state.lock();
        while *available == 0 {
            self.available.wait(&mut available);
        }
        *available -= 1;
        TSharkPermit { limiter: self }
    }
}

struct TSharkPermit<'a> {
    limiter: &'a TSharkLimiter,
}

impl Drop for TSharkPermit<'_> {
    fn drop(&mut self) {
        let mut available = self.limiter.state.lock();
        *available = (*available + 1).min(self.limiter.capacity);
        self.limiter.available.notify_one();
    }
}

static FIELD_CACHE: OnceLock<Mutex<HashMap<String, Arc<HashSet<String>>>>> = OnceLock::new();
static FIELD_LOAD_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static INVALID_FIELD_CACHE: OnceLock<Mutex<HashMap<String, HashSet<String>>>> = OnceLock::new();

fn field_cache() -> &'static Mutex<HashMap<String, Arc<HashSet<String>>>> {
    FIELD_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn invalid_field_cache() -> &'static Mutex<HashMap<String, HashSet<String>>> {
    INVALID_FIELD_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn field_load_lock() -> &'static Mutex<()> {
    FIELD_LOAD_LOCK.get_or_init(|| Mutex::new(()))
}

/// Stable identity for a tool binary based on its path and file metadata,
/// avoiding a `--version` subprocess on every cache lookup.
fn tool_identity(path: &str) -> String {
    match fs::metadata(path) {
        Ok(meta) => {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("{path}\n{}\n{mtime}", meta.len())
        }
        Err(_) => format!("{path}\n0\n0"),
    }
}

fn sha256_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

#[derive(Default)]
struct CapturedLogSink {
    entries: Mutex<Vec<(String, String)>>,
}

impl CapturedLogSink {
    fn replay(&self, sink: &dyn LogSink) {
        let entries = std::mem::take(&mut *self.entries.lock());
        for (text, level) in entries {
            sink.log(&text, &level);
        }
    }
}

impl LogSink for CapturedLogSink {
    fn log(&self, text: &str, level: &str) {
        self.entries
            .lock()
            .push((text.to_string(), level.to_string()));
    }
}

#[derive(Debug, Default)]
pub struct PrefilteredFields {
    pub rows: Vec<Vec<String>>,
    pub missing: Vec<String>,
    pub source_missing: bool,
}

#[derive(Clone)]
pub struct TShark {
    pub path: String,
    pub cache: bool,
    pub retries: i64,
    pub timeout: u64,
    pub max_field_bytes: usize,
    pub max_rows: usize,
    pub cache_max_bytes: u64,
    pub cache_ttl_seconds: f64,
    pub memory_cache: Arc<TSharkMemoryCache>,
    pub protocol_prefilter: bool,
    pub log_sink: Option<Arc<dyn LogSink>>,
    limiter: Arc<TSharkLimiter>,
    cache_root: Option<PathBuf>,
}

impl TShark {
    pub fn new(path: impl Into<String>) -> Self {
        TShark {
            path: path.into(),
            cache: true,
            retries: 1,
            timeout: 600,
            max_field_bytes: 262_144,
            max_rows: 2_000_000,
            cache_max_bytes: DEFAULT_CACHE_MAX_MB * 1024 * 1024,
            cache_ttl_seconds: (DEFAULT_CACHE_TTL_DAYS * 86_400) as f64,
            memory_cache: Arc::new(TSharkMemoryCache::default()),
            protocol_prefilter: true,
            log_sink: None,
            limiter: Arc::new(TSharkLimiter::new(default_tshark_concurrency())),
            cache_root: None,
        }
    }

    pub fn with_memory_cache(mut self, cache: Arc<TSharkMemoryCache>) -> Self {
        self.memory_cache = cache;
        self
    }

    pub fn with_cache_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.cache_root = Some(root.into());
        self
    }

    pub fn with_log_sink(mut self, sink: Arc<dyn LogSink>) -> Self {
        self.log_sink = Some(sink);
        self
    }

    fn log_debug(&self, text: &str) {
        if let Some(sink) = &self.log_sink {
            sink.debug(text);
        }
    }

    fn log_info(&self, text: &str) {
        if let Some(sink) = &self.log_sink {
            sink.info(text);
        }
    }

    fn log_warn(&self, text: &str) {
        if let Some(sink) = &self.log_sink {
            sink.warn(text);
        }
    }

    fn log_error(&self, text: &str) {
        if let Some(sink) = &self.log_sink {
            sink.error(text);
        }
    }

    fn file_identity(pcap: &str) -> (String, u64, u128) {
        match fs::metadata(pcap) {
            Ok(meta) => {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                (pcap.to_string(), meta.len(), mtime)
            }
            Err(_) => (pcap.to_string(), 0, 0),
        }
    }

    fn protocols_args(&self, pcap: &str) -> Vec<String> {
        vec![
            self.path.clone(),
            "-r".into(),
            pcap.to_string(),
            "-q".into(),
            "-z".into(),
            "io,phs".into(),
        ]
    }

    fn protocol_cache_key(pcap: &str) -> String {
        let identity = Self::file_identity(pcap);
        format!("{}\n{}\n{}", identity.0, identity.1, identity.2)
    }

    fn cached_protocols(
        &self,
        pcap: &str,
        cancel: Option<&CancelToken>,
    ) -> Option<Option<HashSet<String>>> {
        let path = Path::new(pcap);
        if fs::metadata(path).is_err() || !path.is_file() {
            return Some(None);
        }
        if cancel.map(|token| token.is_set()).unwrap_or(false) {
            return Some(None);
        }
        let key = Self::protocol_cache_key(pcap);
        if let Some(value) = self.memory_cache.get_protocols(&key) {
            return Some(value);
        }
        let cache_path = self.cache_path(&self.protocols_args(pcap))?;
        let text = Self::read_cache(&cache_path)?;
        let value = parse_protocol_hierarchy(&text)?;
        self.memory_cache
            .put_protocols(&key, Some(value.clone()));
        Some(Some(value))
    }

    pub fn protocols(
        &self,
        pcap: &str,
        cancel: Option<&CancelToken>,
    ) -> Option<HashSet<String>> {
        let path = Path::new(pcap);
        if fs::metadata(path).is_err() {
            return None;
        }
        if !path.is_file() {
            return None;
        }
        if cancel.map(|token| token.is_set()).unwrap_or(false) {
            return None;
        }
        let key = Self::protocol_cache_key(pcap);
        if let Some(value) = self.memory_cache.get_protocols(&key) {
            return value;
        }
        let gate = self.memory_cache.gate(&format!("protocols\n{key}"));
        let _guard = gate.lock();
        if let Some(value) = self.memory_cache.get_protocols(&key) {
            return value;
        }
        if cancel.map(|token| token.is_set()).unwrap_or(false) {
            return None;
        }
        if let Some(value) = self.cached_protocols(pcap, cancel) {
            return value;
        }
        let args = self.protocols_args(pcap);
        let cache_path = self.cache_path(&args);
        let _permit = self.limiter.acquire();
        let (code, out) = self.run_tshark(&args, cancel);
        drop(_permit);
        if cancel.map(|token| token.is_set()).unwrap_or(false) {
            return None;
        }
        let value = if code == 0 {
            parse_protocol_hierarchy(&out)
        } else {
            None
        };

        if let (Some(path), Some(_)) = (&cache_path, &value) {
            self.store_cached_text(path, &out);
        }
        self.memory_cache.put_protocols(&key, value.clone());
        value
    }

    fn protocol_formula(&self, display_filter: &str) -> Option<Node> {
        if !self.protocol_prefilter || display_filter.is_empty() {
            return None;
        }
        let formula = parse_display_filter(display_filter)?;
        let mut needed = HashSet::new();
        formula_protocols(&formula, &mut needed);
        if needed.is_empty() {
            None
        } else {
            Some(formula)
        }
    }

    fn missing_protocols_for(formula: &Node, present: &HashSet<String>) -> Vec<String> {
        if !filter_definitely_false(formula, present) {
            return Vec::new();
        }
        let mut missing = Vec::new();
        filter_missing_protocols(formula, present, &mut missing);
        missing
    }

    fn recognized_capture_magic(bytes: &[u8]) -> bool {
        matches!(
            bytes.get(..4),
            Some([0xd4, 0xc3, 0xb2, 0xa1])
                | Some([0x4d, 0x3c, 0xb2, 0xa1])
                | Some([0xa1, 0xb2, 0xc3, 0xd4])
                | Some([0xa1, 0xb2, 0x3c, 0x4d])
                | Some([0x0a, 0x0d, 0x0d, 0x0a])
        )
    }

    fn web_payload_marker_present(bytes: &[u8]) -> bool {
        WEB_PAYLOAD_MARKERS
            .iter()
            .any(|marker| memchr::memmem::find(bytes, marker).is_some())
    }

    /// Whether overlapping speculative queries with the protocol probe is
    /// likely to pay off.  For HTTP/NTLM/SMB filters, small recognized
    /// captures without any web payload marker wait for the probe instead of
    /// spawning queries that will almost certainly be aborted, avoiding
    /// tshark startup contention on missing-protocol captures.  Unknown
    /// formats and non-web filters keep the overlap path.
    fn overlap_allowed(&self, pcap: &str, protocol_key: &str, needed: &HashSet<String>) -> bool {
        if needed.is_empty()
            || !needed
                .iter()
                .all(|name| WEB_OVERLAP_PROTOCOLS.contains(&name.as_str()))
        {
            return true;
        }
        if let Some(hint) = self.memory_cache.get_payload_hint(protocol_key) {
            return hint;
        }
        let hint = (|| {
            let Ok(bytes) = fs::read(pcap) else {
                return true;
            };
            if bytes.len() as u64 > PREFILTER_OVERLAP_MAX_BYTES {
                return true;
            }
            if !Self::recognized_capture_magic(&bytes) {
                return true;
            }
            Self::web_payload_marker_present(&bytes)
        })();
        self.memory_cache.put_payload_hint(protocol_key, hint);
        hint
    }

    pub fn filter_missing_protocols(
        &self,
        pcap: &str,
        display_filter: &str,
        cancel: Option<&CancelToken>,
    ) -> Option<Vec<String>> {
        let formula = self.protocol_formula(display_filter)?;
        let present = self.protocols(pcap, cancel)?;
        let missing = Self::missing_protocols_for(&formula, &present);
        if missing.is_empty() {
            None
        } else {
            Some(missing)
        }
    }

    fn memory_key(
        &self,
        identity: &(String, u64, u128),
        fields: &[String],
        queried: &[String],
        dropped: &[String],
        display_filter: &str,
        extra: &[String],
        two_pass: bool,
    ) -> String {
        let value = json!([
            [identity.0, identity.1, identity.2],
            self.path,
            fields,
            queried,
            dropped,
            display_filter,
            extra,
            two_pass,
            self.max_field_bytes,
            self.max_rows,
        ]);
        serde_json::to_string(&value).unwrap_or_default()
    }

    fn log_parse_warnings(&self, truncated: usize, capped: bool) {
        if capped {
            self.log_warn(&format!(
                "tshark 行数达到上限 {}，后续记录已丢弃",
                self.max_rows
            ));
        }
        if truncated > 0 {
            self.log_warn(&format!(
                "tshark 字段长度超过 {} 字节，已截断 {} 个值",
                self.max_field_bytes, truncated
            ));
        }
    }

    fn cache_dir(&self) -> PathBuf {
        match &self.cache_root {
            Some(dir) => dir.clone(),
            None => paths::cache_dir().join("tshark"),
        }
    }

    fn cache_path_in(cache_dir: &Path, tshark_path: &str, args: &[String]) -> Option<PathBuf> {
        let pos = args.iter().position(|arg| arg == "-r")?;
        let source = args.get(pos + 1)?;
        let meta = fs::metadata(source).ok()?;
        if !meta.is_file() {
            return None;
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let payload = json!([tool_identity(tshark_path), args, meta.len(), mtime]);
        let key = sha256_hex(&serde_json::to_string(&payload).unwrap_or_default());
        Some(cache_dir.join(format!("{key}.tsv")))
    }

    fn cache_path(&self, args: &[String]) -> Option<PathBuf> {
        if !self.cache {
            return None;
        }
        Self::cache_path_in(&self.cache_dir(), &self.path, args)
    }

    fn store_cached_text(&self, path: &Path, text: &str) {
        if crate::report::atomic_write(path, text).is_ok() {
            if let Some(parent) = path.parent() {
                schedule_cache_maintenance(parent, self.cache_max_bytes, self.cache_ttl_seconds);
            }
        }
    }

    fn touch_cache(path: &Path) {
        // Refresh mtime so TTL/LRU eviction follows last access.
        if let Ok(file) = fs::OpenOptions::new().write(true).open(path) {
            let _ = file.set_modified(SystemTime::now());
        }
    }

    fn read_cache(path: &Path) -> Option<String> {
        if !path.is_file() {
            return None;
        }
        let bytes = fs::read(path).ok()?;
        Self::touch_cache(path);
        Some(match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
        })
    }

    /// Parse a cached TSV file line by line without materialising the whole
    /// file as one string.  Matches the in-memory `parse_rows` behavior over
    /// `String::from_utf8_lossy(file_bytes)` exactly (line boundaries are
    /// ASCII, so per-line lossy decoding yields the same replacement text).
    fn parse_cache_file(
        path: &Path,
        fields: &[String],
        queried: &[String],
        dropped: &[String],
        max_field_bytes: usize,
        max_rows: usize,
    ) -> Option<(Vec<Vec<String>>, usize, bool)> {
        if !path.is_file() {
            return None;
        }
        let file = fs::File::open(path).ok()?;
        Self::touch_cache(path);
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut rows: Vec<Vec<String>> = Vec::new();
        let mut truncated = 0usize;
        let mut capped = false;
        let mut buffer: Vec<u8> = Vec::new();
        loop {
            buffer.clear();
            let read = match reader.read_until(b'\n', &mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            };
            let mut slice = &buffer[..read];
            if slice.last() == Some(&b'\n') {
                slice = &slice[..slice.len() - 1];
                if slice.last() == Some(&b'\r') {
                    slice = &slice[..slice.len() - 1];
                }
            }
            let lossy;
            let line: &str = match std::str::from_utf8(slice) {
                Ok(text) => text,
                Err(_) => {
                    lossy = String::from_utf8_lossy(slice);
                    &lossy
                }
            };
            let Some(values) = Self::parse_tshark_line(
                line,
                fields,
                queried,
                dropped,
                max_field_bytes,
                &mut truncated,
            ) else {
                continue;
            };
            rows.push(values);
            if max_rows > 0 && rows.len() >= max_rows {
                capped = true;
                break;
            }
        }
        Some((rows, truncated, capped))
    }

    fn run_tshark(&self, cmd: &[String], cancel: Option<&CancelToken>) -> (i32, String) {
        let attempts = self.retries.max(0) as usize + 1;
        let mut code = 1;
        let mut out = String::new();
        for attempt in 0..attempts {
            let (c, o) = run(cmd, self.timeout, None, cancel, false, None);
            code = c;
            out = o;
            if cancel.map(|token| token.is_set()).unwrap_or(false) {
                return (code, out);
            }
            if code == 0 {
                return (code, out);
            }
            if code == 126 || code == 127 {
                break;
            }
            if attempt + 1 < attempts {
                self.log_debug(&format!(
                    "tshark 退出码 {code}，重试 ({}/{})",
                    attempt + 1,
                    attempts - 1
                ));
                std::thread::sleep(Duration::from_secs_f64(
                    (0.5 * (attempt as f64 + 1.0)).min(2.0),
                ));
            }
        }
        (code, out)
    }

    fn tool_cache_key(&self) -> String {
        sha256_hex(&tool_identity(&self.path))
    }

    fn fields_cache_path(&self) -> PathBuf {
        let key = self.tool_cache_key();
        self.cache_dir().join(format!("fields_{key}.fields"))
    }

    fn invalid_fields_cache_path(&self) -> PathBuf {
        let key = self.tool_cache_key();
        self.cache_dir().join(format!("invalid_fields_{key}.txt"))
    }

    fn load_invalid_fields(&self) -> HashSet<String> {
        if let Some(names) = invalid_field_cache().lock().get(&self.path).cloned() {
            return names;
        }
        let mut names: HashSet<String> = HashSet::new();
        if let Ok(text) = fs::read_to_string(self.invalid_fields_cache_path()) {
            for line in text.lines() {
                let line = line.trim();
                if !line.is_empty() {
                    names.insert(line.to_string());
                }
            }
        }
        if !names.is_empty() {
            invalid_field_cache()
                .lock()
                .entry(self.path.clone())
                .or_default()
                .extend(names.iter().cloned());
        }
        names
    }

    /// Field names this tshark understands (cached in memory + on disk).
    pub fn known_fields(&self) -> Option<Arc<HashSet<String>>> {
        if let Some(names) = field_cache().lock().get(&self.path) {
            return Some(names.clone());
        }
        let _guard = field_load_lock().lock();
        if let Some(names) = field_cache().lock().get(&self.path) {
            return Some(names.clone());
        }
        let cache_path = self.fields_cache_path();
        if let Ok(text) = fs::read_to_string(&cache_path) {
            let names: HashSet<String> = text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_string)
                .collect();
            if !names.is_empty() {
                let names = Arc::new(names);
                field_cache().lock().insert(self.path.clone(), names.clone());
                return Some(names);
            }
        }
        let mut names: HashSet<String> = HashSet::new();
        let result = run_stdout_lines(
            &[self.path.clone(), "-G".into(), "fields".into()],
            120,
            CancelSignal::default(),
            |line| {
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.len() > 2 && parts[0] == "F" {
                    names.insert(parts[2].to_string());
                }
            },
        );
        if result.code != 0 {
            self.log_debug(&format!(
                "tshark -G fields 失败（退出码 {}），字段列表未知",
                result.code
            ));
            return None;
        }
        if let Some(parent) = cache_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut sorted: Vec<&String> = names.iter().collect();
        sorted.sort();
        let body = sorted
            .iter()
            .map(|name| name.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let _ = crate::report::atomic_write(&cache_path, &format!("{body}\n"));
        let names = Arc::new(names);
        field_cache().lock().insert(self.path.clone(), names.clone());
        Some(names)
    }

    fn parse_tshark_line(
        line: &str,
        fields: &[String],
        queried: &[String],
        dropped: &[String],
        max_field_bytes: usize,
        truncated: &mut usize,
    ) -> Option<Vec<String>> {
        if line.trim().is_empty() {
            return None;
        }
        if !line.starts_with('"') && TOOL_NOISE_PREFIXES.iter().any(|p| line.starts_with(p)) {
            return None;
        }
        let mut values: Vec<String> = line.split('\t').map(decode_field).collect();
        if !dropped.is_empty() {
            let mut expanded = Vec::with_capacity(fields.len());
            let mut position = 0usize;
            for name in fields {
                if queried.iter().any(|q| q == name) {
                    expanded.push(values.get(position).cloned().unwrap_or_default());
                    position += 1;
                } else {
                    expanded.push(String::new());
                }
            }
            values = expanded;
        }
        if max_field_bytes > 0 {
            for value in values.iter_mut() {
                if value.len() > max_field_bytes {
                    *value = truncate_bytes(value, max_field_bytes);
                    *truncated += 1;
                }
            }
        }
        Some(values)
    }

    #[cfg(test)]
    fn parse_rows(
        text: &str,
        fields: &[String],
        queried: &[String],
        dropped: &[String],
        max_field_bytes: usize,
        max_rows: usize,
    ) -> (Vec<Vec<String>>, usize, bool) {
        let mut rows: Vec<Vec<String>> = Vec::new();
        let mut truncated = 0usize;
        let mut capped = false;
        for line in text.lines() {
            let Some(values) = Self::parse_tshark_line(
                line,
                fields,
                queried,
                dropped,
                max_field_bytes,
                &mut truncated,
            ) else {
                continue;
            };
            rows.push(values);
            if max_rows > 0 && rows.len() >= max_rows {
                capped = true;
                break;
            }
        }
        (rows, truncated, capped)
    }

    fn split_fields(
        &self,
        fields: &[String],
        known: Option<&HashSet<String>>,
    ) -> (Vec<String>, Vec<String>) {
        let mut queried: Vec<String> = Vec::new();
        let mut dropped: Vec<String> = Vec::new();
        for name in fields {
            let ok = match known {
                None => true,
                Some(set) => set.contains(name),
            };
            if ok {
                queried.push(name.clone());
            } else {
                dropped.push(name.clone());
            }
        }
        (queried, dropped)
    }

    fn split_invalid_fields(
        fields: &[String],
        invalid: &HashSet<String>,
    ) -> (Vec<String>, Vec<String>) {
        let mut queried: Vec<String> = Vec::new();
        let mut dropped: Vec<String> = Vec::new();
        for name in fields {
            if invalid.contains(name) {
                dropped.push(name.clone());
            } else {
                queried.push(name.clone());
            }
        }
        (queried, dropped)
    }

    /// Field names tshark rejected, printed one per line in its stderr.
    fn invalid_fields_from_stderr(queried: &[String], stderr: &str) -> Vec<String> {
        let reported: HashSet<&str> = stderr
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        queried
            .iter()
            .filter(|name| reported.contains(name.as_str()))
            .cloned()
            .collect()
    }

    fn record_invalid_fields(&self, names: &[String]) {
        if names.is_empty() {
            return;
        }
        let mut cache = invalid_field_cache().lock();
        let entry = cache.entry(self.path.clone()).or_default();
        let before = entry.len();
        entry.extend(names.iter().cloned());
        if entry.len() == before {
            return;
        }
        let mut sorted: Vec<&String> = entry.iter().collect();
        sorted.sort();
        let body = sorted
            .iter()
            .map(|name| name.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let path = self.invalid_fields_cache_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = crate::report::atomic_write(&path, &format!("{body}\n"));
    }

    fn log_unsupported_fields(&self, dropped: &[String]) {
        if !dropped.is_empty() {
            self.log_debug(&format!(
                "tshark 不支持字段，已忽略: {}",
                dropped.join(", ")
            ));
        }
    }

    fn log_fields_failure(&self, code: i32, stderr: &str, saw_output: bool) {
        if !saw_output && stderr.trim().is_empty() {
            self.log_error(&format!("tshark 退出码 {code}"));
        } else {
            let diagnostic = first_diagnostic(stderr);
            if diagnostic.is_empty() {
                self.log_error(&format!("tshark 退出码 {code}"));
            } else {
                self.log_error(&diagnostic);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fields_attempt(
        &self,
        identity: &(String, u64, u128),
        pcap: &str,
        fields: &[String],
        queried: &[String],
        dropped: &[String],
        display_filter: &str,
        extra_slice: &[String],
        cancel: Option<&CancelToken>,
        abort: Option<&CancelToken>,
        probe_wait: Option<&ProbeWait>,
        two_pass: bool,
    ) -> FieldsAttempt {
        if queried.is_empty() {
            return FieldsAttempt::Rows(Vec::new());
        }
        if CancelSignal::new(cancel, abort).is_set() {
            return FieldsAttempt::Cancelled;
        }
        let mut cmd: Vec<String> = vec![self.path.clone(), "-r".into(), pcap.to_string()];
        if two_pass {
            cmd.push("-2".into());
        }
        cmd.push("-T".into());
        cmd.push("fields".into());
        if !display_filter.is_empty() {
            cmd.push("-Y".into());
            cmd.push(display_filter.to_string());
        }
        for field in queried {
            cmd.push("-e".into());
            cmd.push(field.clone());
        }
        cmd.extend([
            "-E".into(),
            "separator=\t".into(),
            "-E".into(),
            "occurrence=a".into(),
            "-E".into(),
            "quote=d".into(),
        ]);
        for item in extra_slice {
            cmd.push(item.clone());
        }
        let memory_key = self.memory_key(
            identity,
            fields,
            queried,
            dropped,
            display_filter,
            extra_slice,
            two_pass,
        );
        let meta = QueryMeta {
            pcap_identity: identity.clone(),
            tshark_path: self.path.clone(),
            fields: fields.to_vec(),
            display_filter: display_filter.to_string(),
            extra: extra_slice.to_vec(),
            two_pass,
            max_field_bytes: self.max_field_bytes,
            max_rows: self.max_rows,
        };
        if let Some(entry) = self.memory_cache.lookup_query(&memory_key, &meta) {
            self.log_debug("tshark 结果内存缓存命中");
            self.log_parse_warnings(entry.truncated, entry.capped);
            return FieldsAttempt::Rows(entry.rows);
        }
        if self.protocol_prefilter
            && !display_filter.is_empty()
            && extra_slice.is_empty()
            && !two_pass
        {
            if let Some(missing) = self.filter_missing_protocols(pcap, display_filter, cancel) {
                let text = format!("抓包中未出现 {} 协议，跳过", protocol_label(&missing));
                if self.log_sink.is_some() {
                    self.log_info(&text);
                } else {
                    self.log_debug(&format!("{text}（tshark 查询）"));
                }
                return FieldsAttempt::Rows(Vec::new());
            }
        }
        let gate = self.memory_cache.gate(&format!("fields\n{memory_key}"));
        let _guard = gate.lock();
        if CancelSignal::new(cancel, abort).is_set() {
            return FieldsAttempt::Cancelled;
        }
        if let Some(entry) = self.memory_cache.lookup_query(&memory_key, &meta) {
            self.log_debug("tshark 结果内存缓存命中");
            self.log_parse_warnings(entry.truncated, entry.capped);
            return FieldsAttempt::Rows(entry.rows);
        }
        let cache_path = self.cache_path(&cmd);
        if let Some(path) = &cache_path {
            if let Some((rows, truncated, capped)) = Self::parse_cache_file(
                path,
                fields,
                queried,
                dropped,
                self.max_field_bytes,
                self.max_rows,
            ) {
                self.log_debug(&format!(
                    "tshark 结果缓存命中: {}",
                    path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()
                ));
                self.memory_cache.put_query(
                    &memory_key,
                    &rows,
                    truncated,
                    capped,
                    meta,
                );
                self.log_parse_warnings(truncated, capped);
                return FieldsAttempt::Rows(rows);
            }
        }
        let signal = CancelSignal::new(cancel, abort);
        if signal.is_set() {
            return FieldsAttempt::Cancelled;
        }
        // Stream stdout lines: parse rows and mirror the raw TSV into the disk
        // cache without ever materialising the whole output in memory.
        let _permit = self.limiter.acquire();
        if signal.is_set() {
            return FieldsAttempt::Cancelled;
        }
        let temp_cache = cache_path.as_ref().map(|path| {
            let parent = path.parent().unwrap_or_else(|| Path::new("."));
            let _ = fs::create_dir_all(parent);
            let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            parent.join(format!(
                ".{}.{}.{}.tmp",
                path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                std::process::id(),
                seq
            ))
        });
        let mut cache_writer: Option<fs::File> = temp_cache
            .as_ref()
            .and_then(|path| fs::File::create(path).ok());
        let mut rows: Vec<Vec<String>> = Vec::new();
        let mut truncated = 0usize;
        let mut capped = false;
        let mut saw_output = false;
        let result = run_stdout_lines(&cmd, self.timeout, signal, |line| {
            if !line.trim().is_empty() {
                saw_output = true;
            }
            if let Some(writer) = cache_writer.as_mut() {
                let _ = writeln!(writer, "{line}");
            }
            if capped {
                return;
            }
            if let Some(values) = Self::parse_tshark_line(
                line,
                fields,
                queried,
                dropped,
                self.max_field_bytes,
                &mut truncated,
            ) {
                rows.push(values);
                if self.max_rows > 0 && rows.len() >= self.max_rows {
                    capped = true;
                }
            }
        });
        drop(_permit);
        if let Some(writer) = cache_writer.as_mut() {
            let _ = writer.flush();
        }
        drop(cache_writer);
        let cleanup_temp = |path: &Option<PathBuf>| {
            if let Some(path) = path {
                let _ = fs::remove_file(path);
            }
        };
        if result.cancelled || signal.is_set() {
            cleanup_temp(&temp_cache);
            return FieldsAttempt::Cancelled;
        }
        if let Some(wait) = probe_wait {
            wait.wait(cancel, abort);
            if signal.is_set() {
                cleanup_temp(&temp_cache);
                return FieldsAttempt::Cancelled;
            }
        }
        let code = result.code;
        if result.timed_out {
            self.log_debug("tshark 查询超时");
        }
        if code != 0 {
            cleanup_temp(&temp_cache);
            return FieldsAttempt::Failed {
                code,
                stderr: result.stderr,
                saw_output,
                timed_out: result.timed_out,
            };
        }
        if signal.is_set() {
            cleanup_temp(&temp_cache);
            return FieldsAttempt::Cancelled;
        }
        if let (Some(temp), Some(final_path)) = (&temp_cache, &cache_path) {
            if fs::rename(temp, final_path).is_err() {
                let _ = fs::remove_file(temp);
            } else if let Some(parent) = final_path.parent() {
                schedule_cache_maintenance(parent, self.cache_max_bytes, self.cache_ttl_seconds);
            }
        }
        self.memory_cache
            .put_query(&memory_key, &rows, truncated, capped, meta);
        self.log_parse_warnings(truncated, capped);
        FieldsAttempt::Rows(rows)
    }

    fn finish_fields_attempt(&self, attempt: FieldsAttempt) -> Vec<Vec<String>> {
        match attempt {
            FieldsAttempt::Rows(rows) => rows,
            FieldsAttempt::Cancelled => Vec::new(),
            FieldsAttempt::Failed {
                code,
                stderr,
                saw_output,
                ..
            } => {
                self.log_fields_failure(code, &stderr, saw_output);
                Vec::new()
            }
        }
    }

    /// Extract ``fields`` for matching frames, with caching and prefiltering.
    pub fn fields(
        &self,
        pcap: &str,
        fields: &[String],
        display_filter: &str,
        extra: Option<&[String]>,
        cancel: Option<&CancelToken>,
        two_pass: bool,
    ) -> Vec<Vec<String>> {
        self.fields_inner(
            pcap,
            fields,
            display_filter,
            extra,
            cancel,
            two_pass,
            None,
            None,
        )
    }

    /// Run a field query with protocol prefiltering.  On small captures the
    /// protocol hierarchy probe overlaps the query; if the probe reports
    /// missing protocols, the query rows and their log output are discarded
    /// and the missing protocol names are returned.  ``protocol_filter`` is
    /// the filter whose protocols gate the query (it differs from
    /// ``display_filter`` for derived queries whose skip message follows the
    /// original filter).
    #[allow(clippy::too_many_arguments)]
    pub fn fields_with_protocol_check(
        &self,
        pcap: &str,
        fields: &[String],
        display_filter: &str,
        protocol_filter: &str,
        extra: Option<&[String]>,
        cancel: Option<&CancelToken>,
        two_pass: bool,
    ) -> PrefilteredFields {
        if cancel.map(|token| token.is_set()).unwrap_or(false) {
            return PrefilteredFields::default();
        }
        let extra_slice = extra.unwrap_or(&[]);
        let (primary_formula, source_formula) = if extra_slice.is_empty() && !two_pass {
            let primary = self.protocol_formula(protocol_filter);
            let source = if display_filter == protocol_filter {
                None
            } else {
                self.protocol_formula(display_filter)
            };
            (primary, source)
        } else {
            (None, None)
        };
        if primary_formula.is_none() && source_formula.is_none() {
            return PrefilteredFields {
                rows: self.fields(pcap, fields, display_filter, extra, cancel, two_pass),
                missing: Vec::new(),
                source_missing: false,
            };
        }
        let missing_for = |present: Option<&HashSet<String>>| -> (Vec<String>, bool) {
            if let (Some(formula), Some(present)) = (&primary_formula, present) {
                let missing = Self::missing_protocols_for(formula, present);
                if !missing.is_empty() {
                    return (missing, false);
                }
            }
            if let (Some(formula), Some(present)) = (&source_formula, present) {
                let missing = Self::missing_protocols_for(formula, present);
                if !missing.is_empty() {
                    return (missing, true);
                }
            }
            (Vec::new(), false)
        };
        if let Some(known) = self.cached_protocols(pcap, cancel) {
            let (missing, source_missing) = missing_for(known.as_ref());
            if !missing.is_empty() {
                return PrefilteredFields {
                    rows: Vec::new(),
                    missing,
                    source_missing,
                };
            }
            return PrefilteredFields {
                rows: self.fields(pcap, fields, display_filter, extra, cancel, two_pass),
                missing: Vec::new(),
                source_missing: false,
            };
        }
        let size = fs::metadata(pcap).map(|meta| meta.len()).unwrap_or(0);
        if size > PREFILTER_OVERLAP_MAX_BYTES {
            let present = self.protocols(pcap, cancel);
            let (missing, source_missing) = missing_for(present.as_ref());
            if !missing.is_empty() {
                return PrefilteredFields {
                    rows: Vec::new(),
                    missing,
                    source_missing,
                };
            }
            return PrefilteredFields {
                rows: self.fields(pcap, fields, display_filter, extra, cancel, two_pass),
                missing: Vec::new(),
                source_missing: false,
            };
        }
        let protocol_key = Self::protocol_cache_key(pcap);
        let mut needed = HashSet::new();
        if let Some(formula) = &primary_formula {
            formula_protocols(formula, &mut needed);
        }
        if let Some(formula) = &source_formula {
            formula_protocols(formula, &mut needed);
        }
        if !self.overlap_allowed(pcap, &protocol_key, &needed)
            || !self.memory_cache.try_claim_probe_overlap(&protocol_key)
        {
            let present = self.protocols(pcap, cancel);
            let (missing, source_missing) = missing_for(present.as_ref());
            if !missing.is_empty() {
                return PrefilteredFields {
                    rows: Vec::new(),
                    missing,
                    source_missing,
                };
            }
            return PrefilteredFields {
                rows: self.fields(pcap, fields, display_filter, extra, cancel, two_pass),
                missing: Vec::new(),
                source_missing: false,
            };
        }
        let _claim = ProbeOverlapClaim {
            cache: self.memory_cache.as_ref(),
            key: protocol_key,
        };
        let captured = Arc::new(CapturedLogSink::default());
        let abort = CancelToken::new();
        let probe_wait = ProbeWait::new();
        let mut speculative = self.clone();
        speculative.protocol_prefilter = false;
        speculative.log_sink = Some(captured.clone());
        let (present, rows) = std::thread::scope(|scope| {
            let probe = scope.spawn(|| {
                let _done = ProbeWaitGuard(&probe_wait);
                let present = self.protocols(pcap, cancel);
                if let Some(set) = &present {
                    let primary_missing = primary_formula
                        .as_ref()
                        .map(|formula| !Self::missing_protocols_for(formula, set).is_empty())
                        .unwrap_or(false);
                    let source_missing = source_formula
                        .as_ref()
                        .map(|formula| !Self::missing_protocols_for(formula, set).is_empty())
                        .unwrap_or(false);
                    if primary_missing || source_missing {
                        abort.set();
                    }
                }
                present
            });
            let rows = speculative.fields_inner(
                pcap,
                fields,
                display_filter,
                extra,
                cancel,
                two_pass,
                Some(&abort),
                Some(&probe_wait),
            );
            let present = probe.join().unwrap_or(None);
            (present, rows)
        });
        let (missing, source_missing) = missing_for(present.as_ref());
        if !missing.is_empty() {
            return PrefilteredFields {
                rows: Vec::new(),
                missing,
                source_missing,
            };
        }
        if let Some(sink) = &self.log_sink {
            captured.replay(sink.as_ref());
        }
        PrefilteredFields {
            rows,
            missing: Vec::new(),
            source_missing: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fields_inner(
        &self,
        pcap: &str,
        fields: &[String],
        display_filter: &str,
        extra: Option<&[String]>,
        cancel: Option<&CancelToken>,
        two_pass: bool,
        abort: Option<&CancelToken>,
        probe_wait: Option<&ProbeWait>,
    ) -> Vec<Vec<String>> {
        if cancel.map(|token| token.is_set()).unwrap_or(false) {
            return Vec::new();
        }
        if abort.map(|token| token.is_set()).unwrap_or(false) {
            return Vec::new();
        }
        let identity = Self::file_identity(pcap);
        let extra_slice: &[String] = extra.unwrap_or(&[]);
        let cached_known = field_cache().lock().get(&self.path).cloned();
        if let Some(known) = cached_known {
            let (queried, dropped) = self.split_fields(fields, Some(&known));
            self.log_unsupported_fields(&dropped);
            if queried.is_empty() {
                return Vec::new();
            }
            return self.finish_fields_attempt(self.fields_attempt(
                &identity,
                pcap,
                fields,
                &queried,
                &dropped,
                display_filter,
                extra_slice,
                cancel,
                abort,
                probe_wait,
                two_pass,
            ));
        }
        // Cold field table: run the query directly with all requested fields.
        // Unsupported field names are reported by tshark on failure and
        // dropped before retrying; the full field listing is only loaded when
        // that fallback cannot identify them.  Fields removed from modern
        // Wireshark are dropped up front so the first query succeeds.
        let mut invalid: HashSet<String> = self.load_invalid_fields();
        let legacy_added: Vec<String> = fields
            .iter()
            .filter(|name| {
                LEGACY_REMOVED_FIELDS.contains(&name.as_str()) && !invalid.contains(*name)
            })
            .cloned()
            .collect();
        for name in &legacy_added {
            invalid.insert(name.clone());
        }
        let (mut queried, mut dropped) = Self::split_invalid_fields(fields, &invalid);
        let mut legacy_pending = !legacy_added.is_empty();
        let mut logged_dropped = false;
        if !dropped.is_empty() && legacy_added.is_empty() {
            self.log_unsupported_fields(&dropped);
            logged_dropped = true;
            if queried.is_empty() {
                return Vec::new();
            }
        }
        let mut known_fallback = false;
        loop {
            if abort.map(|token| token.is_set()).unwrap_or(false) {
                return Vec::new();
            }
            let attempt = self.fields_attempt(
                &identity,
                pcap,
                fields,
                &queried,
                &dropped,
                display_filter,
                extra_slice,
                cancel,
                abort,
                probe_wait,
                two_pass,
            );
            match attempt {
                FieldsAttempt::Rows(rows) => {
                    if !dropped.is_empty() && !logged_dropped {
                        if legacy_pending {
                            self.record_invalid_fields(&legacy_added);
                        }
                        self.log_unsupported_fields(&dropped);
                    }
                    return rows;
                }
                FieldsAttempt::Cancelled => return Vec::new(),
                FieldsAttempt::Failed {
                    code,
                    stderr,
                    saw_output,
                    timed_out,
                } => {
                    if timed_out {
                        if !dropped.is_empty() && !logged_dropped {
                            if legacy_pending {
                                self.record_invalid_fields(&legacy_added);
                            }
                            self.log_unsupported_fields(&dropped);
                        }
                        self.log_fields_failure(code, &stderr, saw_output);
                        return Vec::new();
                    }
                    if abort.map(|token| token.is_set()).unwrap_or(false) {
                        return Vec::new();
                    }
                    let rejected = Self::invalid_fields_from_stderr(&queried, &stderr);
                    if !rejected.is_empty() {
                        if legacy_pending {
                            let mut combined = legacy_added.clone();
                            combined.extend(rejected.iter().cloned());
                            self.record_invalid_fields(&combined);
                            legacy_pending = false;
                        } else {
                            self.record_invalid_fields(&rejected);
                        }
                        invalid.extend(rejected);
                        let (next_queried, next_dropped) =
                            Self::split_invalid_fields(fields, &invalid);
                        queried = next_queried;
                        dropped = next_dropped;
                        self.log_unsupported_fields(&dropped);
                        logged_dropped = true;
                        if queried.is_empty() {
                            return Vec::new();
                        }
                        continue;
                    }
                    if dropped.is_empty() && !known_fallback {
                        known_fallback = true;
                        let known = self.known_fields();
                        let (next_queried, next_dropped) =
                            self.split_fields(fields, known.as_deref());
                        if !next_dropped.is_empty() {
                            queried = next_queried;
                            dropped = next_dropped;
                            self.log_unsupported_fields(&dropped);
                            logged_dropped = true;
                            if queried.is_empty() {
                                return Vec::new();
                            }
                            continue;
                        }
                    }
                    if !dropped.is_empty() && !logged_dropped {
                        if legacy_pending {
                            self.record_invalid_fields(&legacy_added);
                        }
                        self.log_unsupported_fields(&dropped);
                    }
                    self.log_fields_failure(code, &stderr, saw_output);
                    return Vec::new();
                }
            }
        }
    }

    pub fn info(
        &self,
        pcap: &str,
        display_filter: &str,
        cancel: Option<&CancelToken>,
    ) -> Vec<Vec<String>> {
        self.fields(
            pcap,
            &[
                "frame.number".into(),
                "frame.time_relative".into(),
                "_ws.col.protocol".into(),
                "_ws.col.info".into(),
            ],
            display_filter,
            None,
            cancel,
            false,
        )
    }

    /// Conversation summary (`-z conv,<proto>`) with the same disk cache
    /// semantics as field extraction.
    pub fn conversation_output(
        &self,
        pcap: &str,
        protocol: &str,
        cancel: Option<&CancelToken>,
    ) -> String {
        let args = vec![
            self.path.clone(),
            "-r".into(),
            pcap.to_string(),
            "-q".into(),
            "-z".into(),
            format!("conv,{protocol}"),
        ];
        let cache_path = self.cache_path(&args);
        if let Some(path) = &cache_path {
            if let Some(text) = Self::read_cache(path) {
                return text;
            }
        }
        let (code, out) = run(&args, 600, None, cancel, false, None);
        if code != 0 {
            return String::new();
        }
        if let Some(path) = &cache_path {
            self.store_cached_text(path, &out);
        }
        out
    }

    fn export_cache_path(&self, pcap: &str, protocol: &str) -> Option<PathBuf> {
        if !self.cache {
            return None;
        }
        let meta = fs::metadata(pcap).ok()?;
        if !meta.is_file() {
            return None;
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let payload = json!([
            "export-objects",
            tool_identity(&self.path),
            protocol,
            meta.len(),
            mtime
        ]);
        let key = sha256_hex(&serde_json::to_string(&payload).unwrap_or_default());
        Some(self.cache_dir().join(format!("{key}.objects")))
    }

    fn relative_object_path(base: &Path, path: &Path) -> Option<String> {
        let rel = path.strip_prefix(base).ok()?;
        let mut parts: Vec<&str> = Vec::new();
        for component in rel.components() {
            match component {
                Component::Normal(name) => parts.push(name.to_str()?),
                Component::CurDir => {}
                _ => return None,
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join("/"))
        }
    }

    fn collect_object_files(
        base: &Path,
        directory: &Path,
        out: &mut Vec<(String, PathBuf)>,
    ) -> bool {
        let Ok(entries) = fs::read_dir(directory) else {
            return true;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let is_dir = entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
            if is_dir {
                if !Self::collect_object_files(base, &path, out) {
                    return false;
                }
            } else if entry.file_type().map(|kind| kind.is_file()).unwrap_or(false)
                || fs::metadata(&path).map(|meta| meta.is_file()).unwrap_or(false)
            {
                let Some(rel) = Self::relative_object_path(base, &path) else {
                    return false;
                };
                out.push((rel, path));
            }
        }
        true
    }

    fn write_objects_archive(&self, archive: &Path, directory: &Path) -> bool {
        let mut files: Vec<(String, PathBuf)> = Vec::new();
        if !Self::collect_object_files(directory, directory, &mut files) {
            return false;
        }
        let mut total: u64 = 0;
        for (_, path) in &files {
            let Ok(meta) = fs::metadata(path) else {
                return false;
            };
            total = total.saturating_add(meta.len());
        }
        if total > self.cache_max_bytes {
            return false;
        }
        let parent = archive.parent().unwrap_or_else(|| Path::new("."));
        let _ = fs::create_dir_all(parent);
        let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!(
            ".{}.{}.{}.tmp",
            archive
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_else(|| "objects".to_string()),
            std::process::id(),
            seq
        ));
        let result = (|| -> std::io::Result<()> {
            let file = fs::File::create(&temp)?;
            let mut writer = std::io::BufWriter::new(file);
            writer.write_all(OBJECTS_CACHE_MAGIC)?;
            writer.write_all(&(files.len() as u32).to_le_bytes())?;
            // Directory iteration order depends on the host filesystem
            // (tmpfs lists entries in reverse creation order, ext4 by hash).
            // Storing and restoring in reverse preserves the original
            // readdir order on both common layouts.
            for (rel, path) in files.iter().rev() {
                let meta = fs::metadata(path)?;
                let name = rel.as_bytes();
                writer.write_all(&(name.len() as u32).to_le_bytes())?;
                writer.write_all(name)?;
                writer.write_all(&meta.len().to_le_bytes())?;
                let mut reader = fs::File::open(path)?;
                let copied = std::io::copy(&mut reader, &mut writer)?;
                if copied != meta.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "object changed while caching",
                    ));
                }
            }
            writer.flush()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
            return false;
        }
        if fs::rename(&temp, archive).is_err() {
            let _ = fs::remove_file(&temp);
            return false;
        }
        schedule_cache_maintenance(parent, self.cache_max_bytes, self.cache_ttl_seconds);
        true
    }

    fn restore_objects_archive(archive: &Path, directory: &Path) -> bool {
        let Ok(file) = fs::File::open(archive) else {
            return false;
        };
        let mut reader = BufReader::new(file);
        let mut magic = [0u8; OBJECTS_CACHE_MAGIC.len()];
        if reader.read_exact(&mut magic).is_err() || &magic != OBJECTS_CACHE_MAGIC {
            return false;
        }
        let mut count_bytes = [0u8; 4];
        if reader.read_exact(&mut count_bytes).is_err() {
            return false;
        }
        let count = u32::from_le_bytes(count_bytes) as usize;
        if count > 1_000_000 {
            return false;
        }
        let _ = fs::create_dir_all(directory);
        for _ in 0..count {
            let mut name_len_bytes = [0u8; 4];
            if reader.read_exact(&mut name_len_bytes).is_err() {
                return false;
            }
            let name_len = u32::from_le_bytes(name_len_bytes) as usize;
            if name_len == 0 || name_len > 4096 {
                return false;
            }
            let mut name_bytes = vec![0u8; name_len];
            if reader.read_exact(&mut name_bytes).is_err() {
                return false;
            }
            let Ok(rel) = String::from_utf8(name_bytes) else {
                return false;
            };
            let mut size_bytes = [0u8; 8];
            if reader.read_exact(&mut size_bytes).is_err() {
                return false;
            }
            let size = u64::from_le_bytes(size_bytes);
            let mut target = directory.to_path_buf();
            let mut valid = true;
            for part in rel.split('/') {
                if part.is_empty() || part == "." || part == ".." {
                    valid = false;
                    break;
                }
                target.push(part);
            }
            if !valid || target == directory {
                return false;
            }
            if let Some(parent) = target.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let Ok(mut out) = fs::File::create(&target) else {
                return false;
            };
            let mut limited = reader.by_ref().take(size);
            match std::io::copy(&mut limited, &mut out) {
                Ok(copied) if copied == size => {}
                _ => return false,
            }
        }
        true
    }

    pub fn export_objects(
        &self,
        pcap: &str,
        protocol: &str,
        directory: &Path,
        cancel: Option<&CancelToken>,
    ) -> (i32, String) {
        self.export_objects_inner(pcap, protocol, directory, cancel, None, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn export_objects_inner(
        &self,
        pcap: &str,
        protocol: &str,
        directory: &Path,
        cancel: Option<&CancelToken>,
        abort: Option<&CancelToken>,
        write_cache: bool,
    ) -> (i32, String) {
        let _ = fs::create_dir_all(directory);
        let signal = CancelSignal::new(cancel, abort);
        if signal.is_set() {
            return (130, "\n[已取消]".to_string());
        }
        if self.protocol_prefilter {
            let key = protocol.to_lowercase();
            let aliases = {
                let known = export_protocol_aliases(&key);
                if known.is_empty() {
                    vec![key.clone()]
                } else {
                    known.into_iter().map(str::to_string).collect()
                }
            };
            if let Some(present) = self.protocols(pcap, cancel) {
                if !aliases.iter().any(|name| present.contains(name)) {
                    let text = format!(
                        "抓包中未出现 {} 协议，跳过对象导出",
                        protocol_label(&aliases)
                    );
                    if self.log_sink.is_some() {
                        self.log_info(&text);
                    } else {
                        self.log_debug(&text);
                    }
                    return (0, String::new());
                }
            }
        }
        let cache_path = self.export_cache_path(pcap, protocol);
        if let Some(path) = &cache_path {
            if path.is_file() && Self::restore_objects_archive(path, directory) {
                return (0, String::new());
            }
        }
        let _permit = self.limiter.acquire();
        if signal.is_set() {
            return (130, "\n[已取消]".to_string());
        }
        let result = run_with_signal(
            &[
                self.path.clone(),
                "-r".into(),
                pcap.to_string(),
                "--export-objects".into(),
                format!("{protocol},{}", directory.display()),
            ],
            self.timeout,
            None,
            signal,
            false,
            None,
        );
        drop(_permit);
        if result.0 == 0 && write_cache && !signal.is_set() {
            if let Some(path) = &cache_path {
                self.write_objects_archive(path, directory);
            }
        }
        result
    }

    /// Export protocol objects with protocol prefiltering.  On small captures
    /// the hierarchy probe overlaps the export; when the capture lacks the
    /// protocol (or an alias), the exported directory is reset to empty and
    /// `true` is returned so the caller can emit the skip messages.
    pub fn export_objects_with_protocol_check(
        &self,
        pcap: &str,
        protocol: &str,
        directory: &Path,
        cancel: Option<&CancelToken>,
    ) -> (i32, String, bool) {
        let key = protocol.to_lowercase();
        let aliases: Vec<String> = {
            let known = export_protocol_aliases(&key);
            if known.is_empty() {
                vec![key.clone()]
            } else {
                known.into_iter().map(str::to_string).collect()
            }
        };
        let missing_for = |present: &HashSet<String>| -> bool {
            !aliases.iter().any(|name| present.contains(name))
        };
        if !self.protocol_prefilter {
            let (code, out) = self.export_objects(pcap, protocol, directory, cancel);
            return (code, out, false);
        }
        if cancel.map(|token| token.is_set()).unwrap_or(false) {
            let _ = fs::create_dir_all(directory);
            return (0, String::new(), false);
        }
        if let Some(known) = self.cached_protocols(pcap, cancel) {
            if let Some(present) = &known {
                if missing_for(present) {
                    return (0, String::new(), true);
                }
            }
            let (code, out) = self.export_objects(pcap, protocol, directory, cancel);
            return (code, out, false);
        }
        let size = fs::metadata(pcap).map(|meta| meta.len()).unwrap_or(0);
        if size > PREFILTER_OVERLAP_MAX_BYTES {
            if let Some(present) = self.protocols(pcap, cancel) {
                if missing_for(&present) {
                    return (0, String::new(), true);
                }
            }
            let (code, out) = self.export_objects(pcap, protocol, directory, cancel);
            return (code, out, false);
        }
        let protocol_key = Self::protocol_cache_key(pcap);
        let needed: HashSet<String> = aliases.iter().cloned().collect();
        if !self.overlap_allowed(pcap, &protocol_key, &needed)
            || !self.memory_cache.try_claim_probe_overlap(&protocol_key)
        {
            if let Some(present) = self.protocols(pcap, cancel) {
                if missing_for(&present) {
                    return (0, String::new(), true);
                }
            }
            let (code, out) = self.export_objects(pcap, protocol, directory, cancel);
            return (code, out, false);
        }
        let _claim = ProbeOverlapClaim {
            cache: self.memory_cache.as_ref(),
            key: protocol_key,
        };
        let captured = Arc::new(CapturedLogSink::default());
        let abort = CancelToken::new();
        let mut speculative = self.clone();
        speculative.protocol_prefilter = false;
        speculative.log_sink = Some(captured.clone());
        let (present, exported) = std::thread::scope(|scope| {
            let probe = scope.spawn(|| {
                let present = self.protocols(pcap, cancel);
                if let Some(set) = &present {
                    if missing_for(set) {
                        abort.set();
                    }
                }
                present
            });
            let exported = speculative.export_objects_inner(
                pcap,
                protocol,
                directory,
                cancel,
                Some(&abort),
                false,
            );
            let present = probe.join().unwrap_or(None);
            (present, exported)
        });
        let missing = match &present {
            Some(present) => missing_for(present),
            None => false,
        };
        if missing {
            let _ = fs::remove_dir_all(directory);
            let _ = fs::create_dir_all(directory);
            return (0, String::new(), true);
        }
        if exported.0 == 0 && !cancel.map(|token| token.is_set()).unwrap_or(false) {
            if let Some(path) = self.export_cache_path(pcap, protocol) {
                self.write_objects_archive(&path, directory);
            }
        }
        if let Some(sink) = &self.log_sink {
            captured.replay(sink.as_ref());
        }
        (exported.0, exported.1, false)
    }
}

// ---------------------------------------------------------------------------
// ToolBox
// ---------------------------------------------------------------------------

pub const TOOL_NAMES: &[(&str, &str)] = &[
    ("tshark", "tshark"),
    ("wireshark", "wireshark"),
    ("java", "java"),
    ("aircrack", "aircrack-ng"),
    ("hashcat", "hashcat"),
    ("john", "john"),
    ("foremost", "foremost"),
    ("binwalk", "binwalk"),
    ("pcapfix", "pcapfix"),
    ("etl2pcapng", "etl2pcapng"),
    ("pyrdp_player", "pyrdp-player"),
    ("openssl", "openssl"),
];

const CONFIG_OVERRIDE_KEYS: &[&str] = &["tshark"];

/// Resolves and runs the external tools, remembering user overrides.
#[derive(Clone)]
pub struct ToolBox {
    pub config: Arc<Config>,
}

impl ToolBox {
    pub fn new(config: Arc<Config>) -> Self {
        ToolBox { config }
    }

    /// Return the user-configured override for ``key`` (may be empty).
    pub fn configured(&self, key: &str) -> String {
        if CONFIG_OVERRIDE_KEYS.contains(&key) {
            let from_config = self.config.get(key, "config", "");
            let trimmed = from_config.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
            self.config.get(key, "paths", "").trim().to_string()
        } else {
            self.config.get(key, "paths", "")
        }
    }

    pub fn path(&self, key: &str) -> Option<String> {
        let name = TOOL_NAMES
            .iter()
            .find(|(tool, _)| *tool == key)
            .map(|(_, name)| *name)
            .unwrap_or(key);
        find_tool(name, &self.configured(key))
    }

    pub fn tshark(&self) -> Option<TShark> {
        self.tshark_with_sink(None)
    }

    pub fn tshark_with_sink(&self, sink: Option<Arc<dyn LogSink>>) -> Option<TShark> {
        let path = match self.path("tshark") {
            Some(path) => path,
            None => {
                if let Some(sink) = &sink {
                    sink.error("未找到 tshark，请安装 wireshark-cli 或在设置中指定路径");
                }
                return None;
            }
        };
        let mem_enabled = self.config.get_bool("tshark_mem_cache", "config", true);
        let mem_mb = self
            .config
            .get_int("tshark_mem_cache_max_mb", "config", DEFAULT_MEMORY_CACHE_MB as i64)
            .max(0) as usize;
        let memory_cache = Arc::new(TSharkMemoryCache::new(
            if mem_enabled { mem_mb * 1024 * 1024 } else { 0 },
            DEFAULT_MEMORY_CACHE_ENTRIES,
        ));
        let configured_concurrency = self
            .config
            .get_int("tshark_max_concurrency", "config", 0);
        let concurrency = if configured_concurrency > 0 {
            configured_concurrency as usize
        } else {
            default_tshark_concurrency()
        };
        let tshark = TShark {
            path,
            cache: self.config.get_bool("tshark_cache", "config", true),
            retries: self.config.get_int("tshark_retry", "config", 1).max(0),
            timeout: self
                .config
                .get_int("tshark_timeout", "config", 600)
                .max(1) as u64,
            max_field_bytes: (self
                .config
                .get_int("tshark_max_field_kb", "config", 256)
                .max(0) as usize)
                * 1024,
            max_rows: self
                .config
                .get_int("tshark_max_rows", "config", 2_000_000)
                .max(0) as usize,
            cache_max_bytes: (self
                .config
                .get_int(
                    "tshark_cache_max_mb",
                    "config",
                    DEFAULT_CACHE_MAX_MB as i64,
                )
                .max(0) as u64)
                * 1024
                * 1024,
            cache_ttl_seconds: (self
                .config
                .get_int(
                    "tshark_cache_ttl_days",
                    "config",
                    DEFAULT_CACHE_TTL_DAYS as i64,
                )
                .max(0) as f64)
                * 86_400.0,
            memory_cache,
            protocol_prefilter: self
                .config
                .get_bool("tshark_protocol_prefilter", "config", true),
            log_sink: sink,
            limiter: Arc::new(TSharkLimiter::new(concurrency)),
            cache_root: None,
        };
        Some(tshark)
    }

    pub fn javapath(&self) -> String {
        self.path("java").unwrap_or_else(|| "java".to_string())
    }

    pub fn availability(&self) -> Vec<(&'static str, bool)> {
        TOOL_NAMES
            .iter()
            .map(|(key, _)| (*key, self.path(key).is_some()))
            .collect()
    }

    pub fn run_tool(
        &self,
        key: &str,
        args: &[String],
        timeout: u64,
        cancel: Option<&CancelToken>,
    ) -> (i32, String) {
        let Some(path) = self.path(key) else {
            let name = TOOL_NAMES
                .iter()
                .find(|(tool, _)| *tool == key)
                .map(|(_, name)| *name)
                .unwrap_or(key);
            return (127, format!("未找到 {name}"));
        };
        let mut cmd = vec![path];
        cmd.extend(args.iter().cloned());
        run(&cmd, timeout, None, cancel, true, None)
    }
}

pub fn executable_env_hint() -> HashMap<String, String> {
    let mut env: HashMap<String, String> = std::env::vars().collect();
    let tools = paths::tools_dir().to_string_lossy().to_string();
    let current = env.get("PATH").cloned().unwrap_or_default();
    let sep = if cfg!(target_os = "windows") { ";" } else { ":" };
    env.insert("PATH".into(), format!("{tools}{sep}{current}"));
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_bytes_keeps_char_boundaries() {
        assert_eq!(truncate_bytes("hello", 10), "hello");
        assert_eq!(truncate_bytes("hello", 0), "hello");
        assert_eq!(truncate_bytes("hello", 3), "hel…[已截断]");
        let cut = truncate_bytes("中文字", 4);
        assert!(cut.starts_with('中'));
        assert!(cut.ends_with(TRUNCATION_MARKER));
        assert!(cut.len() <= 4 + TRUNCATION_MARKER.len() + 2);
    }

    #[test]
    fn display_filter_parser_is_conservative() {
        let present: HashSet<String> = ["dns", "ip", "udp"].iter().map(|s| s.to_string()).collect();
        let missing = |filter: &str| -> Option<Vec<String>> {
            let formula = parse_display_filter(filter)?;
            let mut needed = HashSet::new();
            formula_protocols(&formula, &mut needed);
            if needed.is_empty() {
                return None;
            }
            if !filter_definitely_false(&formula, &present) {
                return None;
            }
            let mut out = Vec::new();
            filter_missing_protocols(&formula, &present, &mut out);
            Some(out)
        };
        assert_eq!(missing("http"), Some(vec!["http".to_string()]));
        assert_eq!(missing("http.request.method == POST"), Some(vec!["http".to_string()]));
        assert_eq!(missing("http && dns"), Some(vec!["http".to_string()]));
        assert_eq!(missing("http || tls"), Some(vec!["http".to_string(), "tls".to_string()]));
        assert_eq!(missing("!http"), None);
        assert_eq!(missing("frame.number == 1"), None);
        assert_eq!(missing("tcp.port == 80"), Some(vec!["tcp".to_string()]));
        assert_eq!(missing("http.response && tls.handshake"), Some(vec!["http".to_string(), "tls".to_string()]));
        assert_eq!(missing("quic"), Some(vec!["quic".to_string()]));
        assert_eq!(missing("(http || dns) && tcp"), Some(vec!["http".to_string(), "tcp".to_string()]));
    }

    #[test]
    fn protocol_hierarchy_parsing() {
        let text = "===================================================================\nProtocol Hierarchy Statistics\nFilter: \n\neth              frames:8 bytes:600\n  ip             frames:5 bytes:500\n    udp          frames:3 bytes:300\n      dns        frames:3 bytes:300\n    icmp         frames:2 bytes:200\n  arp            frames:3 bytes:100\n";
        let protocols = parse_protocol_hierarchy(text).unwrap();
        for name in ["eth", "ip", "udp", "dns", "icmp", "arp"] {
            assert!(protocols.contains(name), "{name}");
        }
        assert!(parse_protocol_hierarchy("nothing here").is_none());
        assert_eq!(protocol_label(&["http".into(), "tls".into()]), "HTTP/TLS");
        assert_eq!(protocol_label(&[]), "所需");
    }

    #[test]
    fn memory_cache_lru_and_protocols() {
        let cache = TSharkMemoryCache::new(1_000_000, 2);
        let rows = vec![vec!["a".to_string()]];
        assert!(cache.put("k1", &rows, 0, false));
        assert!(cache.put("k2", &rows, 0, false));
        assert!(cache.get("k1").is_some());
        assert!(cache.put("k3", &rows, 0, false));
        assert!(cache.get("k2").is_none());
        assert!(cache.get("k1").is_some());
        let stats = cache.stats();
        assert_eq!(stats["entries"], 2);
        assert_eq!(stats["evictions"], 1);
        cache.put_protocols("p", Some(["dns".to_string()].into_iter().collect()));
        assert!(cache.get_protocols("p").unwrap().unwrap().contains("dns"));
        cache.put_protocols("q", None);
        assert_eq!(cache.get_protocols("q"), Some(None));
        assert_eq!(cache.get_protocols("missing"), None);
        cache.clear();
        assert_eq!(cache.stats()["entries"], 0);
    }

    #[test]
    fn parse_cache_file_matches_in_memory_parse_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.tsv");
        let bytes: Vec<u8> = [
            b"\"1\"\t\"alpha\"\t\"x\"\n".as_slice(),
            b"\"2\"\t\t\"\"\r\n".as_slice(),
            b"\n".as_slice(),
            b"\"3\"\t\"bad\xffbyte\"\t\"\"\"quoted\"\"\"\n".as_slice(),
            b"\"4\"\t\"truncate-me\"\t\"z\"".as_slice(),
        ]
        .concat();
        fs::write(&path, &bytes).unwrap();
        let fields: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        let queried = fields.clone();
        let dropped: Vec<String> = Vec::new();
        let dropped_fields = vec!["b".to_string()];
        let text = String::from_utf8_lossy(&bytes).into_owned();
        for (fields, queried, dropped) in [
            (&fields, &queried, &dropped),
            (&fields, &dropped_fields, &dropped_fields),
        ] {
            for (max_field_bytes, max_rows) in [(0usize, 0usize), (4, 0), (0, 2), (4, 2)] {
                let expected = TShark::parse_rows(
                    &text,
                    fields,
                    queried,
                    dropped,
                    max_field_bytes,
                    max_rows,
                );
                let actual = TShark::parse_cache_file(
                    &path,
                    fields,
                    queried,
                    dropped,
                    max_field_bytes,
                    max_rows,
                )
                .unwrap();
                assert_eq!(
                    actual, expected,
                    "max_field_bytes={max_field_bytes} max_rows={max_rows}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn fields_disk_cache_roundtrips_streaming_parse() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "if [ \"$1\" = \"-G\" ]; then\n  printf 'F\\tstring\\tframe.number\\nF\\tstring\\thttp.host\\n'\n  exit 0\nfi\nprintf 'x\\n' >> '{}'\nprintf '\"1\"\\t\"a.example\"\\n\"2\"\\t\"b.example\"\\n'\n",
                calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let fields: Vec<String> = ["frame.number", "http.host"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let pcap_text = pcap.to_string_lossy().to_string();
        let mut first = test_tshark(&tool, &cache_root);
        first.protocol_prefilter = false;
        let rows = first.fields(&pcap_text, &fields, "http", None, None, false);
        assert_eq!(
            rows,
            vec![
                vec!["1".to_string(), "a.example".to_string()],
                vec!["2".to_string(), "b.example".to_string()],
            ]
        );
        assert_eq!(fs::read_to_string(&calls).unwrap().lines().count(), 1);
        let mut second = test_tshark(&tool, &cache_root);
        second.protocol_prefilter = false;
        let again = second.fields(&pcap_text, &fields, "http", None, None, false);
        assert_eq!(again, rows);
        assert_eq!(
            fs::read_to_string(&calls).unwrap().lines().count(),
            1,
            "second call should hit the disk cache"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fields_skip_field_listing_when_all_fields_are_valid() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "if [ \"$1\" = \"-G\" ]; then\n  echo G >> '{}'\n  printf 'F\\tstring\\tframe.number\\nF\\tstring\\thttp.host\\n'\n  exit 0\nfi\necho Q >> '{}'\nprintf '\"1\"\\t\"a.example\"\\n'\n",
                calls.display(),
                calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let fields: Vec<String> = ["frame.number", "http.host"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let pcap_text = pcap.to_string_lossy().to_string();
        let mut first = test_tshark(&tool, &cache_root);
        first.protocol_prefilter = false;
        let rows = first.fields(&pcap_text, &fields, "http", None, None, false);
        assert_eq!(rows, vec![vec!["1".to_string(), "a.example".to_string()]]);
        assert_eq!(fs::read_to_string(&calls).unwrap(), "Q\n");

        let mut second = test_tshark(&tool, &cache_root);
        second.protocol_prefilter = false;
        let again = second.fields(&pcap_text, &fields, "http", None, None, false);
        assert_eq!(again, rows);
        assert_eq!(
            fs::read_to_string(&calls).unwrap(),
            "Q\n",
            "warm disk cache must not list fields or rerun tshark"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fields_unknown_names_are_dropped_without_field_listing() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "if [ \"$1\" = \"-G\" ]; then\n  echo G >> '{calls}'\n  printf 'F\\tstring\\tframe.number\\nF\\tstring\\thttp.host\\n'\n  exit 0\nfi\necho \"Q $*\" >> '{calls}'\ncase \" $* \" in\n  *\" -e bogus.field \"*) printf \"tshark: Some fields aren't valid:\\n\\tbogus.field\\n\" >&2; exit 1 ;;\nesac\nprintf '\"1\"\\t\"a.example\"\\n'\n",
                calls = calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let fields: Vec<String> = ["frame.number", "bogus.field", "http.host"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let pcap_text = pcap.to_string_lossy().to_string();
        let mut first = test_tshark(&tool, &cache_root);
        first.protocol_prefilter = false;
        let rows = first.fields(&pcap_text, &fields, "http", None, None, false);
        assert_eq!(
            rows,
            vec![vec![
                "1".to_string(),
                String::new(),
                "a.example".to_string()
            ]]
        );
        let log = fs::read_to_string(&calls).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 2, "{log}");
        assert!(lines[0].contains("-e bogus.field"), "{log}");
        assert!(lines[1].contains("-e frame.number"), "{log}");
        assert!(lines[1].contains("-e http.host"), "{log}");
        assert!(!lines[1].contains("bogus.field"), "{log}");
        assert!(!lines.iter().any(|line| *line == "G"), "{log}");
        let cached_invalid = fs::read_to_string(first.invalid_fields_cache_path()).unwrap();
        assert_eq!(cached_invalid.trim(), "bogus.field");

        let mut second = test_tshark(&tool, &cache_root);
        second.protocol_prefilter = false;
        let again = second.fields(&pcap_text, &fields, "http", None, None, false);
        assert_eq!(again, rows);
        assert_eq!(
            fs::read_to_string(&calls).unwrap().lines().count(),
            2,
            "cached invalid fields plus disk cache should avoid tshark"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fields_loaded_invalid_cache_skips_failed_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "echo \"Q $*\" >> '{}'\nprintf '\"1\"\\t\"a.example\"\\n'\n",
                calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let fields: Vec<String> = ["frame.number", "bogus.field", "http.host"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let pcap_text = pcap.to_string_lossy().to_string();
        let mut tshark = test_tshark(&tool, &cache_root);
        tshark.protocol_prefilter = false;
        fs::create_dir_all(&cache_root).unwrap();
        fs::write(tshark.invalid_fields_cache_path(), "bogus.field\n").unwrap();
        let rows = tshark.fields(&pcap_text, &fields, "http", None, None, false);
        assert_eq!(
            rows,
            vec![vec![
                "1".to_string(),
                String::new(),
                "a.example".to_string()
            ]]
        );
        let log = fs::read_to_string(&calls).unwrap();
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(!log.contains("bogus.field"), "{log}");
    }

    #[cfg(unix)]
    #[test]
    fn fields_failure_without_unknown_names_is_not_retried() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "if [ \"$1\" = \"-G\" ]; then\n  echo G >> '{}'\n  printf 'F\\tstring\\tframe.number\\n'\n  exit 0\nfi\necho Q >> '{}'\necho 'tshark: bad display filter' >&2\nexit 1\n",
                calls.display(),
                calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let fields: Vec<String> = vec!["frame.number".to_string()];
        let pcap_text = pcap.to_string_lossy().to_string();
        let mut tshark = test_tshark(&tool, &cache_root);
        tshark.protocol_prefilter = false;
        let rows = tshark.fields(&pcap_text, &fields, "bad filter", None, None, false);
        assert!(rows.is_empty());
        assert_eq!(fs::read_to_string(&calls).unwrap(), "Q\nG\n");
    }

    fn query_meta(fields: &[&str], filter: &str) -> QueryMeta {
        QueryMeta {
            pcap_identity: ("cap.pcap".to_string(), 10, 20),
            tshark_path: "tshark".to_string(),
            fields: fields.iter().map(|item| item.to_string()).collect(),
            display_filter: filter.to_string(),
            extra: Vec::new(),
            two_pass: false,
            max_field_bytes: 1024,
            max_rows: 100,
        }
    }

    #[test]
    fn memory_cache_projects_superset_queries() {
        let cache = TSharkMemoryCache::new(1_000_000, 4);
        let meta = query_meta(
            &["frame.number", "http.host", "http.request.uri"],
            "http.request",
        );
        let rows = vec![
            vec!["1".to_string(), "a.example".to_string(), "/x".to_string()],
            vec!["2".to_string(), "b.example".to_string(), "/y".to_string()],
        ];
        assert!(cache.put_query("exact", &rows, 0, false, meta.clone()));
        let exact = cache.lookup_query("exact", &meta).unwrap();
        assert_eq!(exact.rows, rows);
        let projected_meta = query_meta(&["http.request.uri", "frame.number"], "http.request");
        let projected = cache.lookup_query("other-key", &projected_meta).unwrap();
        assert_eq!(
            projected.rows,
            vec![
                vec!["/x".to_string(), "1".to_string()],
                vec!["/y".to_string(), "2".to_string()],
            ]
        );
        assert_eq!(projected.truncated, 0);
        assert!(!projected.capped);
        let missing = query_meta(&["http.cookie"], "http.request");
        assert!(cache.lookup_query("other-key", &missing).is_none());
        let other_filter = query_meta(&["frame.number"], "http");
        assert!(cache.lookup_query("other-key", &other_filter).is_none());
        let other_cap = QueryMeta {
            max_rows: 5,
            ..query_meta(&["frame.number"], "http.request")
        };
        assert!(cache.lookup_query("other-key", &other_cap).is_none());
    }

    #[test]
    fn memory_cache_skips_projection_for_truncated_or_capped_entries() {
        let cache = TSharkMemoryCache::new(1_000_000, 4);
        let meta = query_meta(&["frame.number", "http.host"], "http.request");
        let rows = vec![vec!["1".to_string(), "a".to_string()]];
        assert!(cache.put_query("truncated", &rows, 1, false, meta.clone()));
        let requested = query_meta(&["frame.number"], "http.request");
        assert!(cache.lookup_query("other-key", &requested).is_none());
        let cache = TSharkMemoryCache::new(1_000_000, 4);
        assert!(cache.put_query("capped", &rows, 0, true, meta));
        assert!(cache.lookup_query("other-key", &requested).is_none());
    }

    #[test]
    fn memory_cache_gate_serializes_same_key() {
        let cache = TSharkMemoryCache::new(1024, 4);
        let gate = cache.gate("fields\nk");
        let same = cache.gate("fields\nk");
        assert!(Arc::ptr_eq(&gate, &same));
        let guard = gate.lock();
        assert!(same.try_lock().is_none());
        drop(guard);
        assert!(same.try_lock().is_some());
        let other = cache.gate("fields\nother");
        assert!(!Arc::ptr_eq(&gate, &other));
    }

    #[test]
    fn prune_cache_evicts_by_ttl_and_size() {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        for (name, size, age_secs) in [("old.tsv", 100u64, 1000u64), ("new.tsv", 100, 10), ("keep.txt", 100, 1000)] {
            let path = dir.path().join(name);
            fs::write(&path, vec![b'x'; size as usize]).unwrap();
            let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
            let _ = file.set_modified(now - Duration::from_secs(age_secs));
        }
        let (removed, freed) = prune_cache(dir.path(), 0, 100.0, None);
        assert_eq!(removed, 1);
        assert_eq!(freed, 100);
        assert!(!dir.path().join("old.tsv").exists());
        assert!(dir.path().join("keep.txt").exists());
        let (removed, _) = prune_cache(dir.path(), 50, 0.0, None);
        assert_eq!(removed, 1);
        assert!(!dir.path().join("new.tsv").exists());
    }

    #[test]
    fn decode_field_unescapes_quotes() {
        assert_eq!(decode_field("\"a\"\"b\""), "a\"b");
        assert_eq!(decode_field("\"plain\""), "plain");
        assert_eq!(decode_field("plain"), "plain");
    }

    #[test]
    fn echo_command_line_matches_original_format() {
        let cmd = vec![
            "tshark".to_string(),
            "-r".to_string(),
            "cap with space.pcap".to_string(),
        ];
        let mut buffer = Vec::new();
        assert_eq!(
            crate::output::write_line(&mut buffer, &echo_command_line(&cmd)),
            crate::output::WriteOutcome::Ok
        );
        assert_eq!(
            String::from_utf8(buffer).unwrap(),
            "执行: tshark -r cap with space.pcap\n"
        );
    }

    #[test]
    fn find_tool_resolves_tshark() {
        // tshark is installed on the test machine; skip gracefully otherwise.
        if let Some(path) = find_tool("tshark", "") {
            assert!(Path::new(&path).exists());
            let version = tool_version(&path, 10);
            assert!(!version.is_empty());
        }
    }

    #[test]
    fn cache_path_in_tracks_capture_and_tool_identity() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        let tool = dir.path().join("tshark");
        fs::write(&pcap, b"one").unwrap();
        fs::write(&tool, b"tool-v1").unwrap();
        let cache = dir.path().join("cache");
        let tool_text = tool.to_string_lossy().to_string();
        let args: Vec<String> = vec![
            tool_text.clone(),
            "-r".into(),
            pcap.to_string_lossy().to_string(),
            "-q".into(),
            "-z".into(),
            "conv,tcp".into(),
        ];
        let first = TShark::cache_path_in(&cache, &tool_text, &args).unwrap();
        assert_eq!(
            first,
            TShark::cache_path_in(&cache, &tool_text, &args).unwrap()
        );
        assert_eq!(first.extension().and_then(|ext| ext.to_str()), Some("tsv"));

        let file = fs::OpenOptions::new().write(true).open(&pcap).unwrap();
        let _ = file.set_modified(SystemTime::now() - Duration::from_secs(60));
        let capture_changed = TShark::cache_path_in(&cache, &tool_text, &args).unwrap();
        assert_ne!(first, capture_changed);

        fs::write(&tool, b"tool-v2").unwrap();
        let tool_changed = TShark::cache_path_in(&cache, &tool_text, &args).unwrap();
        assert_ne!(capture_changed, tool_changed);

        let no_capture = vec!["tshark".to_string(), "--version".to_string()];
        assert!(TShark::cache_path_in(&cache, "tshark", &no_capture).is_none());
    }

    #[test]
    fn prune_cache_handles_object_archives() {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        for name in ["old.tsv", "old.objects"] {
            let path = dir.path().join(name);
            fs::write(&path, b"payload").unwrap();
            let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
            let _ = file.set_modified(now - Duration::from_secs(1000));
        }
        let keep = dir.path().join("keep.txt");
        fs::write(&keep, b"keep").unwrap();
        let (removed, freed) = prune_cache(dir.path(), 0, 100.0, None);
        assert_eq!(removed, 2);
        assert_eq!(freed, 14);
        assert!(keep.exists());
        assert!(!dir.path().join("old.tsv").exists());
        assert!(!dir.path().join("old.objects").exists());
    }

    #[cfg(unix)]
    fn write_stub_script(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }

    #[cfg(unix)]
    fn test_tshark(tool: &Path, cache_root: &Path) -> TShark {
        let mut tshark = TShark::new(tool.to_string_lossy().to_string());
        tshark.cache_root = Some(cache_root.to_path_buf());
        tshark
    }

    #[cfg(unix)]
    struct TestLogSink {
        lines: Mutex<Vec<(String, String)>>,
    }

    #[cfg(unix)]
    impl LogSink for TestLogSink {
        fn log(&self, text: &str, level: &str) {
            self.lines
                .lock()
                .push((level.to_string(), text.to_string()));
        }
    }

    #[cfg(unix)]
    #[test]
    fn fields_with_protocol_check_discards_missing_protocol_query_output() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -z io,phs \"*) sleep 0.05; printf 'eth frames:1 bytes:10\\n  ip frames:1 bytes:10\\n  tcp frames:1 bytes:10\\n'; exit 0 ;;\nesac\nprintf '\"1\"\\t\"abcdefghijklmnop\"\\n'\n",
                calls = calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let fields: Vec<String> = ["frame.number", "http.host"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let pcap_text = pcap.to_string_lossy().to_string();
        let logs = Arc::new(TestLogSink {
            lines: Mutex::new(Vec::new()),
        });
        let mut tshark = test_tshark(&tool, &cache_root);
        tshark.max_field_bytes = 8;
        tshark.log_sink = Some(logs.clone());
        let checked = tshark.fields_with_protocol_check(
            &pcap_text,
            &fields,
            "http",
            "http",
            None,
            None,
            false,
        );
        assert!(checked.rows.is_empty());
        assert_eq!(checked.missing, vec!["http".to_string()]);
        assert!(!checked.source_missing);
        assert!(
            logs.lines.lock().is_empty(),
            "query logs must be dropped when protocols are missing"
        );
        assert_eq!(tshark.memory_cache.stats()["entries"], 0);
        let files: Vec<String> = fs::read_dir(&cache_root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            files.iter().all(|name| !name.ends_with(".tmp")),
            "temporary cache files must be removed: {files:?}"
        );
        assert_eq!(
            files.iter().filter(|name| name.ends_with(".tsv")).count(),
            1,
            "only the protocol probe cache may be written: {files:?}"
        );
        let text = fs::read_to_string(&calls).unwrap();
        assert_eq!(text.lines().count(), 2, "probe and query both ran: {text}");
    }

    #[cfg(unix)]
    #[test]
    fn fields_with_protocol_check_replays_query_logs_when_protocol_present() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -z io,phs \"*) printf 'eth frames:1 bytes:10\\n  ip frames:1 bytes:10\\n  tcp frames:1 bytes:10\\n    http frames:1 bytes:10\\n'; exit 0 ;;\nesac\nprintf '\"1\"\\t\"abcdefghijklmnop\"\\n'\n",
                calls = calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let fields: Vec<String> = ["frame.number", "http.host"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let pcap_text = pcap.to_string_lossy().to_string();
        let logs = Arc::new(TestLogSink {
            lines: Mutex::new(Vec::new()),
        });
        let mut tshark = test_tshark(&tool, &cache_root);
        tshark.max_field_bytes = 8;
        tshark.log_sink = Some(logs.clone());
        let checked = tshark.fields_with_protocol_check(
            &pcap_text,
            &fields,
            "http",
            "http",
            None,
            None,
            false,
        );
        assert!(checked.missing.is_empty());
        assert_eq!(checked.rows.len(), 1);
        assert!(checked.rows[0][1].starts_with("abcdefgh"));
        let lines = logs.lines.lock().clone();
        assert!(
            lines
                .iter()
                .any(|(level, text)| level == "warn" && text.contains("tshark 字段长度超过")),
            "query log must be replayed: {lines:?}"
        );
        assert_eq!(fs::read_to_string(&calls).unwrap().lines().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn fields_with_protocol_check_reports_source_filter_missing() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -z io,phs \"*) sleep 0.05; printf 'eth frames:1 bytes:10\\n  ip frames:1 bytes:10\\n  tcp frames:1 bytes:10\\n    http2 frames:1 bytes:10\\n'; exit 0 ;;\nesac\nprintf '\"1\"\\t\"a.example\"\\n'\n",
                calls = calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let fields: Vec<String> = ["frame.number", "http.host"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let pcap_text = pcap.to_string_lossy().to_string();
        let logs = Arc::new(TestLogSink {
            lines: Mutex::new(Vec::new()),
        });
        let mut tshark = test_tshark(&tool, &cache_root);
        tshark.log_sink = Some(logs.clone());
        let checked = tshark.fields_with_protocol_check(
            &pcap_text,
            &fields,
            "http",
            "http.request",
            None,
            None,
            false,
        );
        assert!(checked.rows.is_empty());
        assert_eq!(checked.missing, vec!["http".to_string()]);
        assert!(checked.source_missing);
        assert_eq!(fs::read_to_string(&calls).unwrap().lines().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn legacy_removed_fields_are_dropped_before_first_query() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -e ntlmssp.ntlmauthenticate \"*) printf 'tshark: Some fields invalid:\\n\\tntlmssp.ntlmauthenticate\\n' >&2; exit 1 ;;\nesac\nprintf '\"1\"\\t\"a.example\"\\n'\n",
                calls = calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let fields: Vec<String> = ["frame.number", "ntlmssp.ntlmauthenticate", "http.host"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let pcap_text = pcap.to_string_lossy().to_string();
        let logs = Arc::new(TestLogSink {
            lines: Mutex::new(Vec::new()),
        });
        let mut tshark = test_tshark(&tool, &cache_root);
        tshark.protocol_prefilter = false;
        tshark.log_sink = Some(logs.clone());
        let rows = tshark.fields(&pcap_text, &fields, "http", None, None, false);
        assert_eq!(
            rows,
            vec![vec![
                "1".to_string(),
                String::new(),
                "a.example".to_string()
            ]]
        );
        let call_text = fs::read_to_string(&calls).unwrap();
        assert_eq!(call_text.lines().count(), 1, "{call_text}");
        assert!(!call_text.contains("ntlmssp.ntlmauthenticate"), "{call_text}");
        let cached_invalid = fs::read_to_string(tshark.invalid_fields_cache_path()).unwrap();
        assert_eq!(cached_invalid.trim(), "ntlmssp.ntlmauthenticate");
        let lines = logs.lines.lock().clone();
        assert!(
            lines.iter().any(|(level, text)| {
                level == "debug"
                    && text
                        == "tshark 不支持字段，已忽略: ntlmssp.ntlmauthenticate"
            }),
            "{lines:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn legacy_removed_fields_combine_with_stderr_rejections() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -e ntlmssp.ntlmchallenge \"*) printf 'tshark: Some fields invalid:\\n\\tntlmssp.ntlmchallenge\\n' >&2; exit 1 ;;\n  *\" -e bogus.field \"*) printf 'tshark: Some fields invalid:\\n\\tbogus.field\\n' >&2; exit 1 ;;\nesac\nprintf '\"1\"\\t\"a.example\"\\n'\n",
                calls = calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let fields: Vec<String> = [
            "frame.number",
            "ntlmssp.ntlmchallenge",
            "bogus.field",
            "http.host",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let pcap_text = pcap.to_string_lossy().to_string();
        let logs = Arc::new(TestLogSink {
            lines: Mutex::new(Vec::new()),
        });
        let mut tshark = test_tshark(&tool, &cache_root);
        tshark.protocol_prefilter = false;
        tshark.log_sink = Some(logs.clone());
        let rows = tshark.fields(&pcap_text, &fields, "http", None, None, false);
        assert_eq!(
            rows,
            vec![vec![
                "1".to_string(),
                String::new(),
                String::new(),
                "a.example".to_string()
            ]]
        );
        let call_text = fs::read_to_string(&calls).unwrap();
        assert_eq!(call_text.lines().count(), 2, "{call_text}");
        assert!(!call_text.contains("ntlmssp.ntlmchallenge"), "{call_text}");
        let cached_invalid = fs::read_to_string(tshark.invalid_fields_cache_path()).unwrap();
        assert_eq!(
            cached_invalid.lines().collect::<Vec<_>>(),
            vec!["bogus.field", "ntlmssp.ntlmchallenge"]
        );
        let lines = logs.lines.lock().clone();
        assert!(
            lines.iter().any(|(level, text)| {
                level == "debug"
                    && text
                        == "tshark 不支持字段，已忽略: ntlmssp.ntlmchallenge, bogus.field"
            }),
            "{lines:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn export_objects_with_protocol_check_overlaps_probe() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -z io,phs \"*) printf 'eth frames:1 bytes:10\\n  ip frames:1 bytes:10\\n  tcp frames:1 bytes:10\\n    http frames:1 bytes:10\\n'; exit 0 ;;\nesac\nout=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"--export-objects\" ]; then out=\"${{a#http,}}\"; fi\n  prev=\"$a\"\ndone\nif [ -n \"$out\" ]; then mkdir -p \"$out\"; printf 'hello' > \"$out/a.txt\"; fi\nexit 0\n",
                calls = calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let pcap_text = pcap.to_string_lossy().to_string();
        let outdir = dir.path().join("out");
        let tshark = test_tshark(&tool, &cache_root);
        let (code, _out, missing) =
            tshark.export_objects_with_protocol_check(&pcap_text, "http", &outdir, None);
        assert_eq!(code, 0);
        assert!(!missing);
        assert_eq!(fs::read_to_string(outdir.join("a.txt")).unwrap(), "hello");
        let call_text = fs::read_to_string(&calls).unwrap();
        assert_eq!(call_text.lines().count(), 2, "{call_text}");
        let (code, _out, missing) =
            tshark.export_objects_with_protocol_check(&pcap_text, "http", &outdir, None);
        assert_eq!(code, 0);
        assert!(!missing);
        assert_eq!(fs::read_to_string(&calls).unwrap().lines().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn export_objects_with_protocol_check_resets_dir_when_protocol_missing() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -z io,phs \"*) sleep 0.05; printf 'eth frames:1 bytes:10\\n  ip frames:1 bytes:10\\n  tcp frames:1 bytes:10\\n'; exit 0 ;;\nesac\nout=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"--export-objects\" ]; then out=\"${{a#http,}}\"; fi\n  prev=\"$a\"\ndone\nif [ -n \"$out\" ]; then mkdir -p \"$out\"; printf 'hello' > \"$out/a.txt\"; fi\nexit 0\n",
                calls = calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let pcap_text = pcap.to_string_lossy().to_string();
        let outdir = dir.path().join("out");
        let tshark = test_tshark(&tool, &cache_root);
        let (code, _out, missing) =
            tshark.export_objects_with_protocol_check(&pcap_text, "http", &outdir, None);
        assert_eq!(code, 0);
        assert!(missing);
        assert!(outdir.is_dir());
        assert_eq!(fs::read_dir(&outdir).unwrap().count(), 0);
        let files: Vec<String> = fs::read_dir(&cache_root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            files.iter().all(|name| !name.ends_with(".objects") && !name.ends_with(".tmp")),
            "missing protocol must not write export archive cache: {files:?}"
        );
        let call_text = fs::read_to_string(&calls).unwrap();
        assert_eq!(call_text.lines().count(), 2, "{call_text}");
    }

    #[cfg(unix)]
    #[test]
    fn fields_cache_path_uses_tool_metadata_without_running_version() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("invoked");
        let tool = dir.path().join("tshark");
        write_stub_script(
            &tool,
            &format!("echo invoked > '{}'\nexit 0\n", marker.display()),
        );
        let tshark = test_tshark(&tool, &dir.path().join("cache"));
        let path = tshark.fields_cache_path();
        assert!(path
            .file_name()
            .and_then(|name| name.to_str())
            .map(|name| name.starts_with("fields_") && name.ends_with(".fields"))
            .unwrap_or(false));
        assert!(!marker.exists(), "fields_cache_path must not spawn tshark");
    }

    #[cfg(unix)]
    #[test]
    fn protocols_disk_cache_reuses_and_invalidates() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            "echo call >> \"$(dirname \"$0\")/calls.log\"\ncat <<'EOF'\neth              frames:1 bytes:10\n  ip             frames:1 bytes:10\n  udp            frames:1 bytes:10\n    dns          frames:1 bytes:10\nEOF\n",
        );
        let cache_root = dir.path().join("cache");
        let pcap_text = pcap.to_string_lossy().to_string();
        let call_count = || {
            fs::read_to_string(&calls)
                .map(|text| text.lines().count())
                .unwrap_or(0)
        };

        let first = test_tshark(&tool, &cache_root);
        assert!(first
            .protocols(&pcap_text, None)
            .unwrap()
            .contains("dns"));
        assert_eq!(call_count(), 1);

        let second = test_tshark(&tool, &cache_root);
        assert!(second
            .protocols(&pcap_text, None)
            .unwrap()
            .contains("dns"));
        assert_eq!(call_count(), 1, "fresh process should reuse disk cache");

        let file = fs::OpenOptions::new().write(true).open(&pcap).unwrap();
        let _ = file.set_modified(SystemTime::now() - Duration::from_secs(60));
        let third = test_tshark(&tool, &cache_root);
        assert!(third
            .protocols(&pcap_text, None)
            .unwrap()
            .contains("dns"));
        assert_eq!(call_count(), 2, "capture change must invalidate cache");
    }

    #[cfg(unix)]
    #[test]
    fn conversation_output_disk_cache_reuses_and_invalidates() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            "echo call >> \"$(dirname \"$0\")/calls.log\"\nprintf 'TCP Conversations\n10.0.0.1:1 <-> 10.0.0.2:2\n'\n",
        );
        let cache_root = dir.path().join("cache");
        let pcap_text = pcap.to_string_lossy().to_string();
        let call_count = || {
            fs::read_to_string(&calls)
                .map(|text| text.lines().count())
                .unwrap_or(0)
        };

        let first = test_tshark(&tool, &cache_root);
        assert!(first
            .conversation_output(&pcap_text, "tcp", None)
            .contains("Conversations"));
        assert_eq!(call_count(), 1);

        let second = test_tshark(&tool, &cache_root);
        assert!(second
            .conversation_output(&pcap_text, "tcp", None)
            .contains("Conversations"));
        assert_eq!(call_count(), 1);

        let file = fs::OpenOptions::new().write(true).open(&pcap).unwrap();
        let _ = file.set_modified(SystemTime::now() - Duration::from_secs(60));
        let third = test_tshark(&tool, &cache_root);
        assert!(third
            .conversation_output(&pcap_text, "tcp", None)
            .contains("Conversations"));
        assert_eq!(call_count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn export_objects_disk_cache_restores_and_invalidates() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            "echo call >> \"$(dirname \"$0\")/calls.log\"\nd=\"\"\nfor arg in \"$@\"; do\n  case \"$arg\" in\n    http,*) d=\"${arg#http,}\" ;;\n  esac\ndone\nif [ -n \"$d\" ]; then\n  mkdir -p \"$d/sub\"\n  printf 'hello' > \"$d/a.txt\"\n  printf 'world' > \"$d/sub/b.bin\"\nfi\nexit 0\n",
        );
        let cache_root = dir.path().join("cache");
        let pcap_text = pcap.to_string_lossy().to_string();
        let call_count = || {
            fs::read_to_string(&calls)
                .map(|text| text.lines().count())
                .unwrap_or(0)
        };

        let mut first = test_tshark(&tool, &cache_root);
        first.protocol_prefilter = false;
        let out1 = dir.path().join("out1");
        assert_eq!(first.export_objects(&pcap_text, "http", &out1, None).0, 0);
        assert_eq!(fs::read(out1.join("a.txt")).unwrap(), b"hello");
        assert_eq!(fs::read(out1.join("sub/b.bin")).unwrap(), b"world");
        assert_eq!(call_count(), 1);

        let mut second = test_tshark(&tool, &cache_root);
        second.protocol_prefilter = false;
        let out2 = dir.path().join("out2");
        assert_eq!(second.export_objects(&pcap_text, "http", &out2, None).0, 0);
        assert_eq!(fs::read(out2.join("a.txt")).unwrap(), b"hello");
        assert_eq!(fs::read(out2.join("sub/b.bin")).unwrap(), b"world");
        assert_eq!(call_count(), 1, "restored objects should not rerun tshark");

        let file = fs::OpenOptions::new().write(true).open(&pcap).unwrap();
        let _ = file.set_modified(SystemTime::now() - Duration::from_secs(60));
        let mut third = test_tshark(&tool, &cache_root);
        third.protocol_prefilter = false;
        let out3 = dir.path().join("out3");
        assert_eq!(third.export_objects(&pcap_text, "http", &out3, None).0, 0);
        assert_eq!(fs::read(out3.join("a.txt")).unwrap(), b"hello");
        assert_eq!(call_count(), 2);
    }

    #[test]
    fn probe_overlap_claims_are_bounded_and_released() {
        let cache = TSharkMemoryCache::new(0, 0);
        let key = "cap";
        assert!(cache.try_claim_probe_overlap(key));
        assert!(cache.try_claim_probe_overlap(key));
        assert!(!cache.try_claim_probe_overlap(key));
        cache.release_probe_overlap(key);
        assert!(cache.try_claim_probe_overlap(key));
        cache.release_probe_overlap(key);
        cache.release_probe_overlap(key);
        assert!(cache.try_claim_probe_overlap(key));
        assert!(cache.try_claim_probe_overlap(key));
        assert!(!cache.try_claim_probe_overlap(key));
    }

    #[test]
    fn probe_overlap_claim_guard_releases_on_drop() {
        let cache = TSharkMemoryCache::new(0, 0);
        let key = "cap";
        assert!(cache.try_claim_probe_overlap(key));
        assert!(cache.try_claim_probe_overlap(key));
        let first = ProbeOverlapClaim {
            cache: &cache,
            key: key.to_string(),
        };
        let second = ProbeOverlapClaim {
            cache: &cache,
            key: key.to_string(),
        };
        assert!(!cache.try_claim_probe_overlap(key));
        drop(first);
        assert!(cache.try_claim_probe_overlap(key));
        assert!(!cache.try_claim_probe_overlap(key));
        drop(second);
        assert!(cache.try_claim_probe_overlap(key));
    }

    #[cfg(unix)]
    #[test]
    fn run_stdout_lines_combined_cancel_and_early_abort() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("spawned");
        let tool = dir.path().join("tool");
        write_stub_script(
            &tool,
            &format!("touch '{}'\nexit 0\n", marker.display()),
        );
        let abort = CancelToken::new();
        abort.set();
        let cmd = vec![tool.to_string_lossy().to_string()];
        let early = run_stdout_lines(&cmd, 5, CancelSignal::new(None, Some(&abort)), |_| {});
        assert!(early.cancelled);
        assert!(!marker.exists(), "pre-set abort must not spawn the child");

        for use_abort in [false, true] {
            let job = CancelToken::new();
            let abort = CancelToken::new();
            let signal = if use_abort {
                CancelSignal::new(Some(&job), Some(&abort))
            } else {
                CancelSignal::new(Some(&job), None)
            };
            let trigger = if use_abort {
                abort.clone()
            } else {
                job.clone()
            };
            let setter = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                trigger.set();
            });
            let started = Instant::now();
            let cmd = vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "exec sleep 5".to_string(),
            ];
            let result = run_stdout_lines(&cmd, 10, signal, |_| {});
            let elapsed = started.elapsed();
            setter.join().unwrap();
            assert!(result.cancelled, "use_abort={use_abort}");
            assert!(
                elapsed < Duration::from_secs(2),
                "cancel signal must stop the child promptly (use_abort={use_abort}, {elapsed:?})"
            );
        }
    }

    #[cfg(unix)]
    fn valid_empty_pcap() -> Vec<u8> {
        vec![
            0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        ]
    }

    #[cfg(unix)]
    #[test]
    fn fields_with_protocol_check_aborts_slow_query_when_protocol_missing() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -z io,phs \"*) sleep 0.1; printf 'eth frames:1 bytes:10\\n  ip frames:1 bytes:10\\n  tcp frames:1 bytes:10\\n'; exit 0 ;;\nesac\nexec sleep 5\n",
                calls = calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let fields: Vec<String> = ["frame.number", "http.host"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let pcap_text = pcap.to_string_lossy().to_string();
        let logs = Arc::new(TestLogSink {
            lines: Mutex::new(Vec::new()),
        });
        let mut tshark = test_tshark(&tool, &cache_root);
        tshark.log_sink = Some(logs.clone());
        let started = Instant::now();
        let checked = tshark.fields_with_protocol_check(
            &pcap_text,
            &fields,
            "http",
            "http",
            None,
            None,
            false,
        );
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(2), "abort took {elapsed:?}");
        assert!(checked.rows.is_empty());
        assert_eq!(checked.missing, vec!["http".to_string()]);
        assert!(logs.lines.lock().is_empty());
        assert_eq!(tshark.memory_cache.stats()["entries"], 0);
        let files: Vec<String> = fs::read_dir(&cache_root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            files.iter().all(|name| !name.ends_with(".tmp")),
            "temporary cache files must be cleaned: {files:?}"
        );
        assert_eq!(
            files.iter().filter(|name| name.ends_with(".tsv")).count(),
            1,
            "aborted query must not write a cache file: {files:?}"
        );
        let text = fs::read_to_string(&calls).unwrap();
        assert_eq!(text.lines().count(), 2, "probe and query both started: {text}");
    }

    #[cfg(unix)]
    #[test]
    fn export_objects_with_protocol_check_aborts_slow_export() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -z io,phs \"*) sleep 0.1; printf 'eth frames:1 bytes:10\\n  ip frames:1 bytes:10\\n  tcp frames:1 bytes:10\\n'; exit 0 ;;\nesac\nexec sleep 5\n",
                calls = calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let pcap_text = pcap.to_string_lossy().to_string();
        let outdir = dir.path().join("out");
        let logs = Arc::new(TestLogSink {
            lines: Mutex::new(Vec::new()),
        });
        let mut tshark = test_tshark(&tool, &cache_root);
        tshark.log_sink = Some(logs.clone());
        let started = Instant::now();
        let (code, _out, missing) =
            tshark.export_objects_with_protocol_check(&pcap_text, "http", &outdir, None);
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(2), "abort took {elapsed:?}");
        assert_eq!(code, 0);
        assert!(missing);
        assert!(outdir.is_dir());
        assert_eq!(fs::read_dir(&outdir).unwrap().count(), 0);
        assert!(logs.lines.lock().is_empty());
        let files: Vec<String> = fs::read_dir(&cache_root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            files
                .iter()
                .all(|name| !name.ends_with(".objects") && !name.ends_with(".tmp")),
            "aborted export must not write cache files: {files:?}"
        );
        let text = fs::read_to_string(&calls).unwrap();
        assert_eq!(text.lines().count(), 2, "probe and export both started: {text}");
    }

    #[cfg(unix)]
    #[test]
    fn overlap_skips_speculative_query_without_web_markers() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, valid_empty_pcap()).unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -z io,phs \"*) printf 'eth frames:1 bytes:10\\n  ip frames:1 bytes:10\\n  tcp frames:1 bytes:10\\n'; exit 0 ;;\nesac\nprintf '\"1\"\\t\"a.example\"\\n'\n",
                calls = calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let fields: Vec<String> = ["frame.number", "http.host"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let pcap_text = pcap.to_string_lossy().to_string();
        let logs = Arc::new(TestLogSink {
            lines: Mutex::new(Vec::new()),
        });
        let mut tshark = test_tshark(&tool, &cache_root);
        tshark.log_sink = Some(logs.clone());
        let checked = tshark.fields_with_protocol_check(
            &pcap_text,
            &fields,
            "http",
            "http",
            None,
            None,
            false,
        );
        assert!(checked.rows.is_empty());
        assert_eq!(checked.missing, vec!["http".to_string()]);
        assert!(logs.lines.lock().is_empty());
        assert_eq!(tshark.memory_cache.stats()["entries"], 0);
        let text = fs::read_to_string(&calls).unwrap();
        assert_eq!(
            text.lines().count(),
            1,
            "markerless capture must wait for the probe: {text}"
        );
        assert!(text.contains("-z io,phs"), "{text}");
    }

    #[cfg(unix)]
    #[test]
    fn overlap_runs_speculative_query_when_web_markers_present() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        let mut bytes = valid_empty_pcap();
        bytes.extend_from_slice(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        fs::write(&pcap, bytes).unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -z io,phs \"*) sleep 0.05; printf 'eth frames:1 bytes:10\\n  ip frames:1 bytes:10\\n  tcp frames:1 bytes:10\\n'; exit 0 ;;\nesac\nprintf '\"1\"\\t\"a.example\"\\n'\n",
                calls = calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let fields: Vec<String> = ["frame.number", "http.host"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let pcap_text = pcap.to_string_lossy().to_string();
        let logs = Arc::new(TestLogSink {
            lines: Mutex::new(Vec::new()),
        });
        let mut tshark = test_tshark(&tool, &cache_root);
        tshark.log_sink = Some(logs.clone());
        let checked = tshark.fields_with_protocol_check(
            &pcap_text,
            &fields,
            "http",
            "http",
            None,
            None,
            false,
        );
        assert!(checked.rows.is_empty());
        assert_eq!(checked.missing, vec!["http".to_string()]);
        assert!(logs.lines.lock().is_empty());
        assert_eq!(tshark.memory_cache.stats()["entries"], 0);
        let files: Vec<String> = fs::read_dir(&cache_root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            files.iter().all(|name| !name.ends_with(".tmp")),
            "temporary cache files must be cleaned: {files:?}"
        );
        assert_eq!(
            files.iter().filter(|name| name.ends_with(".tsv")).count(),
            1,
            "aborted query must not write a cache file: {files:?}"
        );
        let text = fs::read_to_string(&calls).unwrap();
        assert_eq!(text.lines().count(), 2, "probe and query both ran: {text}");
    }

    #[cfg(unix)]
    #[test]
    fn overlap_keeps_non_web_filters_even_without_markers() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, valid_empty_pcap()).unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -z io,phs \"*) sleep 0.05; printf 'eth frames:1 bytes:10\\n  ip frames:1 bytes:10\\n  udp frames:1 bytes:10\\n'; exit 0 ;;\nesac\nprintf '\"1\"\\t\"a.example\"\\n'\n",
                calls = calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let fields: Vec<String> = ["frame.number", "dns.qry.name"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let pcap_text = pcap.to_string_lossy().to_string();
        let logs = Arc::new(TestLogSink {
            lines: Mutex::new(Vec::new()),
        });
        let mut tshark = test_tshark(&tool, &cache_root);
        tshark.log_sink = Some(logs.clone());
        let checked = tshark.fields_with_protocol_check(
            &pcap_text,
            &fields,
            "dns",
            "dns",
            None,
            None,
            false,
        );
        assert!(checked.rows.is_empty());
        assert_eq!(checked.missing, vec!["dns".to_string()]);
        assert!(logs.lines.lock().is_empty());
        assert_eq!(tshark.memory_cache.stats()["entries"], 0);
        let text = fs::read_to_string(&calls).unwrap();
        assert_eq!(text.lines().count(), 2, "probe and query both ran: {text}");
    }

    #[cfg(unix)]
    #[test]
    fn export_objects_overlap_skips_without_web_markers() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, valid_empty_pcap()).unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_stub_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -z io,phs \"*) printf 'eth frames:1 bytes:10\\n  ip frames:1 bytes:10\\n  tcp frames:1 bytes:10\\n'; exit 0 ;;\nesac\nout=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"--export-objects\" ]; then out=\"${{a#http,}}\"; fi\n  prev=\"$a\"\ndone\nif [ -n \"$out\" ]; then mkdir -p \"$out\"; printf 'hello' > \"$out/a.txt\"; fi\nexit 0\n",
                calls = calls.display()
            ),
        );
        let cache_root = dir.path().join("cache");
        let pcap_text = pcap.to_string_lossy().to_string();
        let outdir = dir.path().join("out");
        let tshark = test_tshark(&tool, &cache_root);
        let (code, _out, missing) =
            tshark.export_objects_with_protocol_check(&pcap_text, "http", &outdir, None);
        assert_eq!(code, 0);
        assert!(missing);
        let text = fs::read_to_string(&calls).unwrap();
        assert_eq!(
            text.lines().count(),
            1,
            "markerless capture must wait for the probe: {text}"
        );
        assert!(text.contains("-z io,phs"), "{text}");
        assert!(!outdir.exists() || fs::read_dir(&outdir).unwrap().count() == 0);
        let files: Vec<String> = fs::read_dir(&cache_root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            files.iter().all(|name| !name.ends_with(".objects")),
            "missing protocol must not write export archive cache: {files:?}"
        );
    }
}
