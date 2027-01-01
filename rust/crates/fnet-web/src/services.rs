//! Non-job WebUI services: packet navigation, statistics, log stats, text
//! decoding, topology, replay scripts and file-menu helpers.
//!
//! Mirrors the parts of ``fnet/services.py`` the WebUI and MCP server use.
//! External work goes through ``tshark``/``ToolBox``; anything missing
//! degrades to a Chinese ``{"ok": false, "text": ...}`` payload.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::UNIX_EPOCH;

use fnet_core::logger::{JobLog, LogRecord};
use fnet_core::tshark::{self, TShark, ToolBox};
use fnet_core::{flag, logfile, paths};
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{json, Map, Value};

const FRAME_CACHE_MAX_ENTRIES: usize = 64;
const FRAME_CACHE_MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq, Hash)]
struct FrameCacheKey {
    pcap: String,
    len: u64,
    modified: u128,
    frame: u64,
    context: usize,
}

struct FrameCacheEntry {
    value: Value,
    bytes: usize,
}

#[derive(Default)]
struct FrameCache {
    entries: HashMap<FrameCacheKey, FrameCacheEntry>,
    order: VecDeque<FrameCacheKey>,
    bytes: usize,
}

impl FrameCache {
    fn get(&self, key: &FrameCacheKey) -> Option<Value> {
        self.entries.get(key).map(|entry| entry.value.clone())
    }

    fn insert(&mut self, key: FrameCacheKey, value: Value, bytes: usize) {
        if bytes > FRAME_CACHE_MAX_BYTES {
            return;
        }
        if let Some(old) = self.entries.remove(&key) {
            self.bytes = self.bytes.saturating_sub(old.bytes);
            self.order.retain(|item| item != &key);
        }
        while self.entries.len() >= FRAME_CACHE_MAX_ENTRIES
            || self.bytes + bytes > FRAME_CACHE_MAX_BYTES
        {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(removed.bytes);
            }
        }
        self.order.push_back(key.clone());
        self.bytes += bytes;
        self.entries.insert(
            key.clone(),
            FrameCacheEntry { value, bytes },
        );
    }
}

fn frame_cache() -> &'static Mutex<FrameCache> {
    static CACHE: OnceLock<Mutex<FrameCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(FrameCache::default()))
}

fn frame_cache_key(pcap: &str, frame: u64, context: usize) -> FrameCacheKey {
    let meta = fs::metadata(pcap).ok();
    let len = meta.as_ref().map(|item| item.len()).unwrap_or(0);
    let modified = meta
        .as_ref()
        .and_then(|item| item.modified().ok())
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    FrameCacheKey {
        pcap: pcap.to_string(),
        len,
        modified,
        frame,
        context,
    }
}

fn result(ok: bool, text: impl Into<String>, extra: Map<String, Value>) -> Value {
    let mut map = Map::new();
    map.insert("ok".into(), Value::Bool(ok));
    map.insert("text".into(), Value::String(text.into()));
    for (key, value) in extra {
        map.insert(key, value);
    }
    Value::Object(map)
}

fn tshark_or_error(toolbox: &ToolBox) -> Result<TShark, Value> {
    match toolbox.tshark() {
        Some(tshark) => Ok(tshark),
        None => Err(result(
            false,
            "未找到 tshark，请先安装 Wireshark/tshark",
            Map::new(),
        )),
    }
}

fn fields_strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

fn pad_row(row: &[String], width: usize) -> Vec<String> {
    let mut out = row.to_vec();
    while out.len() < width {
        out.push(String::new());
    }
    out
}

fn value_to_text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(other) => other.to_string(),
    }
}

fn value_to_f64(value: Option<&Value>) -> Option<f64> {
    match value {
        Some(Value::Number(number)) => number.as_f64(),
        Some(Value::String(text)) => text.trim().parse::<f64>().ok(),
        _ => None,
    }
}

fn value_to_i64(value: Option<&Value>) -> Option<i64> {
    match value {
        Some(Value::Number(number)) => number.as_i64(),
        Some(Value::String(text)) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// File menu
// ---------------------------------------------------------------------------

fn walk_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn safe_outdir(name: &str) -> std::path::PathBuf {
    let path = paths::cache_dir().join(name);
    let _ = fs::create_dir_all(&path);
    path
}

pub fn export_all_objects(pcap: &str, toolbox: &ToolBox) -> Value {
    let tshark = match tshark_or_error(toolbox) {
        Ok(tshark) => tshark,
        Err(payload) => return payload,
    };
    let outdir = safe_outdir("objects");
    let mut lines = Vec::new();
    let mut total = 0usize;
    for protocol in ["http", "smb", "ftp", "tftp", "imf", "dicom"] {
        let target = outdir.join(protocol);
        let (code, out) = tshark.export_objects(pcap, protocol, &target, None);
        let mut files = Vec::new();
        walk_files(&target, &mut files);
        total += files.len();
        let status = if code == 0 {
            "OK".to_string()
        } else {
            format!("跳过({code})")
        };
        lines.push(format!(
            "{protocol:6} {status:12} {:4} 个文件 -> {}",
            files.len(),
            target.display()
        ));
        if code != 0 && !out.trim().is_empty() {
            if let Some(last) = out.trim().lines().last() {
                let clipped: String = last.chars().take(200).collect();
                lines.push(format!("  {clipped}"));
            }
        }
    }
    let mut extra = Map::new();
    extra.insert("output_dir".into(), Value::String(outdir.to_string_lossy().to_string()));
    extra.insert("count".into(), json!(total));
    result(true, lines.join("\n"), extra)
}

pub fn carve_files(pcap: &str, toolbox: &ToolBox) -> Value {
    let outdir = safe_outdir("carved");
    if toolbox.path("foremost").is_some() {
        let args = vec![
            "-i".to_string(),
            pcap.to_string(),
            "-o".to_string(),
            outdir.to_string_lossy().to_string(),
        ];
        let (code, out) = toolbox.run_tool("foremost", &args, 600, None);
        if code == 0 {
            let mut extra = Map::new();
            extra.insert(
                "output_dir".into(),
                Value::String(outdir.to_string_lossy().to_string()),
            );
            let text = if out.trim().is_empty() {
                format!("文件已分离到 {}", outdir.display())
            } else {
                out
            };
            return result(true, text, extra);
        }
    }
    if toolbox.path("binwalk").is_some() {
        let args = vec![
            "-e".to_string(),
            "--directory".to_string(),
            outdir.to_string_lossy().to_string(),
            pcap.to_string(),
        ];
        let (code, out) = toolbox.run_tool("binwalk", &args, 600, None);
        if code == 0 {
            let mut extra = Map::new();
            extra.insert(
                "output_dir".into(),
                Value::String(outdir.to_string_lossy().to_string()),
            );
            let text = if out.trim().is_empty() {
                format!("文件已分离到 {}", outdir.display())
            } else {
                out
            };
            return result(true, text, extra);
        }
    }
    let mut data = export_all_objects(pcap, toolbox);
    if let Some(object) = data.as_object_mut() {
        let text = object
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        object.insert(
            "text".into(),
            Value::String(format!(
                "未找到 foremost/binwalk，已使用 tshark 导出对象\n{text}"
            )),
        );
    }
    data
}

pub fn repair_pcap(pcap: &str, toolbox: &ToolBox) -> Value {
    if toolbox.path("pcapfix").is_none() {
        return result(
            false,
            "未找到 pcapfix（Debian/Ubuntu: apt install pcapfix）",
            Map::new(),
        );
    }
    let outdir = safe_outdir("repaired");
    let stem = Path::new(pcap)
        .file_stem()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "capture".to_string());
    let outfile = outdir.join(format!("{stem}_fixed.pcap"));
    let args = vec![
        "-o".to_string(),
        outfile.to_string_lossy().to_string(),
        pcap.to_string(),
    ];
    let (code, out) = toolbox.run_tool("pcapfix", &args, 600, None);
    if code == 0 && outfile.exists() {
        let mut extra = Map::new();
        extra.insert(
            "output".into(),
            Value::String(outfile.to_string_lossy().to_string()),
        );
        let text = if out.trim().is_empty() {
            format!("修复完成: {}", outfile.display())
        } else {
            out
        };
        return result(true, text, extra);
    }
    let text = if out.trim().is_empty() {
        format!("pcapfix 退出码 {code}")
    } else {
        out
    };
    result(false, text, Map::new())
}

pub fn etl_to_pcapng(source: &str, toolbox: &ToolBox) -> Value {
    if toolbox.path("etl2pcapng").is_none() {
        return result(
            false,
            "未找到 etl2pcapng（https://github.com/nettrace/etl2pcapng）",
            Map::new(),
        );
    }
    let outdir = safe_outdir("converted");
    let stem = Path::new(source)
        .file_stem()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "capture".to_string());
    let outfile = outdir.join(format!("{stem}.pcapng"));
    let args = vec![
        source.to_string(),
        outfile.to_string_lossy().to_string(),
    ];
    let (code, out) = toolbox.run_tool("etl2pcapng", &args, 600, None);
    if code == 0 && outfile.exists() {
        let mut extra = Map::new();
        extra.insert(
            "output".into(),
            Value::String(outfile.to_string_lossy().to_string()),
        );
        let text = if out.trim().is_empty() {
            format!("转换完成: {}", outfile.display())
        } else {
            out
        };
        return result(true, text, extra);
    }
    let text = if out.trim().is_empty() {
        format!("etl2pcapng 退出码 {code}")
    } else {
        out
    };
    result(false, text, Map::new())
}

/// Run an external command capturing stdout as raw bytes (stderr kept separate).
pub fn run_raw(cmd: &[String], stdin: Option<&[u8]>, timeout: u64) -> (i32, Vec<u8>, String) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    if cmd.is_empty() {
        return (127, Vec::new(), "找不到可执行文件".into());
    }
    let mut command = Command::new(&cmd[0]);
    command.args(&cmd[1..]);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => return (127, Vec::new(), err.to_string()),
    };
    if let Some(data) = stdin {
        if let Some(mut handle) = child.stdin.take() {
            let payload = data.to_vec();
            std::thread::spawn(move || {
                let _ = handle.write_all(&payload);
            });
        }
    }
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = std::io::Read::read_to_end(&mut pipe, &mut buffer);
        }
        buffer
    });
    let err_handle = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = std::io::Read::read_to_end(&mut pipe, &mut buffer);
        }
        buffer
    });
    let started = std::time::Instant::now();
    let mut timed_out = false;
    let status = loop {
        if timeout > 0 && started.elapsed() >= std::time::Duration::from_secs(timeout) {
            timed_out = true;
            let _ = child.kill();
            break child.wait().ok();
        }
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(_) => break None,
        }
    };
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    let stderr_text = String::from_utf8_lossy(&stderr).to_string();
    if timed_out {
        return (124, stdout, format!("{stderr_text}\n[命令执行超时]"));
    }
    let code = status.and_then(|status| status.code()).unwrap_or(1);
    (code, stdout, stderr_text)
}

pub fn open_external(program: &str, args: &[String]) -> bool {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}

pub fn open_path(target: &Path) -> bool {
    let text = target.to_string_lossy().to_string();
    if cfg!(target_os = "macos") {
        open_external("open", &[text])
    } else if cfg!(target_os = "windows") {
        open_external("cmd", &["/C".into(), "start".into(), String::new(), text])
    } else {
        open_external("xdg-open", &[text])
    }
}

pub fn open_url(url: &str) -> bool {
    if cfg!(target_os = "macos") {
        open_external("open", &[url.to_string()])
    } else if cfg!(target_os = "windows") {
        open_external("cmd", &["/C".into(), "start".into(), String::new(), url.to_string()])
    } else {
        open_external("xdg-open", &[url.to_string()])
    }
}

// ---------------------------------------------------------------------------
// Packet navigation
// ---------------------------------------------------------------------------

pub const FRAME_FIELDS: &[&str] = &[
    "frame.number",
    "frame.time_relative",
    "frame.len",
    "_ws.col.protocol",
    "_ws.col.info",
];
pub const MAX_PACKET_DETAIL: usize = 60_000;

pub fn clamp_frame_value(value: Option<&Value>) -> Option<u64> {
    let text = value_to_text(value);
    if text.is_empty() {
        return None;
    }
    let number: i64 = text.parse().ok()?;
    if (1..=1_000_000_000).contains(&number) {
        Some(number as u64)
    } else {
        None
    }
}

pub fn clamp_frame_str(value: &str) -> Option<u64> {
    let number: i64 = value.trim().parse().ok()?;
    if (1..=1_000_000_000).contains(&number) {
        Some(number as u64)
    } else {
        None
    }
}

pub fn clamp_context_value(value: Option<&Value>, default: usize, maximum: usize) -> usize {
    let number = match value_to_i64(value) {
        Some(number) => number,
        None => return default,
    };
    number.clamp(0, maximum as i64) as usize
}

pub fn clamp_context_str(value: &str, default: usize, maximum: usize) -> usize {
    match value.trim().parse::<i64>() {
        Ok(number) => number.clamp(0, maximum as i64) as usize,
        Err(_) => default,
    }
}

pub fn frame_range(frame: u64, context: usize) -> (u64, u64) {
    (frame.saturating_sub(context as u64).max(1), frame + context as u64)
}

fn frame_rows(tshark: &TShark, pcap: &str, lo: u64, hi: u64) -> Vec<Value> {
    let fields = fields_strings(FRAME_FIELDS);
    let filter = format!("frame.number >= {lo} && frame.number <= {hi}");
    let rows = tshark.fields(pcap, &fields, &filter, None, None, false);
    rows.iter()
        .map(|row| {
            let row = pad_row(row, FRAME_FIELDS.len());
            json!({
                "frame": row[0],
                "time": row[1],
                "length": row[2],
                "protocol": row[3],
                "info": row[4],
            })
        })
        .collect()
}

pub fn frame_detail(
    pcap: &str,
    frame: Option<&Value>,
    toolbox: &ToolBox,
    context: Option<&Value>,
) -> Value {
    let Some(number) = clamp_frame_value(frame) else {
        return result(false, "帧号无效", Map::new());
    };
    let context = clamp_context_value(context, 2, 20);
    let cache_key = frame_cache_key(pcap, number, context);
    if let Some(hit) = frame_cache().lock().get(&cache_key) {
        return hit;
    }
    let tshark = match tshark_or_error(toolbox) {
        Ok(tshark) => tshark,
        Err(payload) => return payload,
    };
    let (lo, hi) = frame_range(number, context);
    let neighbors = frame_rows(&tshark, pcap, lo, hi);
    let packet = neighbors
        .iter()
        .find(|item| item.get("frame").and_then(Value::as_str) == Some(&number.to_string()))
        .cloned();
    let Some(packet) = packet else {
        return result(false, format!("抓包中没有帧 {number}"), Map::new());
    };
    let (code, detail) = tshark::run(
        &[
            tshark.path.clone(),
            "-r".into(),
            pcap.to_string(),
            "-Y".into(),
            format!("frame.number == {number}"),
            "-V".into(),
        ],
        120,
        None,
        None,
        false,
        None,
    );
    let mut detail = detail.trim().to_string();
    if code != 0 && detail.is_empty() {
        detail = format!("tshark 退出码 {code}");
    }
    if detail.chars().count() > MAX_PACKET_DETAIL {
        detail = detail.chars().take(MAX_PACKET_DETAIL).collect::<String>()
            + "\n… （解码输出过长，已截断）";
    }
    let protocol = packet
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("");
    let info = packet.get("info").and_then(Value::as_str).unwrap_or("");
    let mut extra = Map::new();
    extra.insert("packet".into(), packet.clone());
    let neighbor_count = neighbors.len();
    extra.insert("neighbors".into(), Value::Array(neighbors));
    extra.insert("detail".into(), Value::String(detail));
    extra.insert("range".into(), json!([lo, hi]));
    extra.insert("frame".into(), json!(number));
    extra.insert(
        "tools".into(),
        json!({"wireshark": toolbox.path("wireshark").is_some()}),
    );
    let payload = result(true, format!("帧 {number}: {protocol} {info}"), extra);
    let bytes = payload
        .get("detail")
        .and_then(Value::as_str)
        .map(str::len)
        .unwrap_or(0)
        + neighbor_count * 128
        + 512;
    frame_cache().lock().insert(cache_key, payload.clone(), bytes);
    payload
}

pub fn extract_frames(
    pcap: &str,
    frame: Option<&Value>,
    toolbox: &ToolBox,
    output: &Path,
    context: Option<&Value>,
) -> Value {
    let Some(number) = clamp_frame_value(frame) else {
        return result(false, "帧号无效", Map::new());
    };
    let context = clamp_context_value(context, 2, 20);
    let tshark = match tshark_or_error(toolbox) {
        Ok(tshark) => tshark,
        Err(payload) => return payload,
    };
    let (lo, hi) = frame_range(number, context);
    if let Some(parent) = output.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let (code, text) = tshark::run(
        &[
            tshark.path.clone(),
            "-r".into(),
            pcap.to_string(),
            "-Y".into(),
            format!("frame.number >= {lo} && frame.number <= {hi}"),
            "-w".into(),
            output.to_string_lossy().to_string(),
        ],
        120,
        None,
        None,
        false,
        None,
    );
    let ok = code == 0
        && output.is_file()
        && fs::metadata(output).map(|meta| meta.len() > 0).unwrap_or(false);
    if !ok {
        let message = if text.trim().is_empty() {
            format!("tshark 导出片段失败（退出码 {code}）")
        } else {
            text.trim().to_string()
        };
        return result(false, message, Map::new());
    }
    let size = fs::metadata(output).map(|meta| meta.len()).unwrap_or(0);
    let name = output
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut extra = Map::new();
    extra.insert(
        "path".into(),
        Value::String(output.to_string_lossy().to_string()),
    );
    extra.insert("range".into(), json!([lo, hi]));
    extra.insert("size".into(), json!(size));
    result(true, format!("已导出帧 {lo}-{hi} 到 {name}"), extra)
}

pub fn open_wireshark(pcap: &str, frame: Option<&Value>, toolbox: &ToolBox) -> Value {
    let Some(number) = clamp_frame_value(frame) else {
        return result(false, "帧号无效", Map::new());
    };
    if !Path::new(pcap).is_file() {
        return result(false, format!("抓包文件不存在: {pcap}"), Map::new());
    }
    let Some(path) = toolbox.path("wireshark") else {
        return result(
            false,
            "未找到 Wireshark，请在设置中指定路径或安装 wireshark",
            Map::new(),
        );
    };
    let args = vec![
        "-r".to_string(),
        pcap.to_string(),
        "-Y".to_string(),
        format!("frame.number == {number}"),
    ];
    if open_external(&path, &args) {
        result(true, format!("已在 Wireshark 中打开帧 {number}"), Map::new())
    } else {
        result(false, "无法启动 Wireshark", Map::new())
    }
}

// ---------------------------------------------------------------------------
// Follow stream
// ---------------------------------------------------------------------------

pub const MAX_FOLLOW_BYTES: usize = 4 * 1024 * 1024;
const FOLLOW_TIMEOUT_SECS: u64 = 120;
const FOLLOW_FIELD_TIMEOUT_SECS: u64 = 60;
const FOLLOW_FIELD_LIMIT: usize = 64 * 1024;
const FOLLOW_STDERR_LIMIT: usize = 64 * 1024;

struct BoundedRun {
    code: i32,
    stdout: Vec<u8>,
    stderr: String,
    timed_out: bool,
    truncated: bool,
}

/// Run an external command with a bounded stdout capture and timeout.
///
/// The child is killed as soon as stdout exceeds ``limit`` bytes so very large
/// streams never accumulate in memory.  stderr is drained concurrently (only
/// its first ``FOLLOW_STDERR_LIMIT`` bytes are kept) to avoid pipe deadlocks.
fn run_bounded(cmd: &[String], timeout: u64, limit: usize) -> BoundedRun {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    if cmd.is_empty() {
        return BoundedRun {
            code: 127,
            stdout: Vec::new(),
            stderr: "找不到可执行文件".into(),
            timed_out: false,
            truncated: false,
        };
    }
    let mut command = Command::new(&cmd[0]);
    command.args(&cmd[1..]);
    command.stdin(Stdio::null());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            return BoundedRun {
                code: 127,
                stdout: Vec::new(),
                stderr: err.to_string(),
                timed_out: false,
                truncated: false,
            }
        }
    };
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let overflow = Arc::new(AtomicBool::new(false));
    let overflow_flag = overflow.clone();
    let cap = limit.saturating_add(1);
    let stdout_handle = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let mut chunk = [0u8; 64 * 1024];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(count) => {
                        let remaining = cap.saturating_sub(buffer.len());
                        if remaining > 0 {
                            let take = count.min(remaining);
                            buffer.extend_from_slice(&chunk[..take]);
                        }
                        if buffer.len() >= cap {
                            overflow_flag.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        buffer
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut text = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let mut chunk = [0u8; 16 * 1024];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(count) => {
                        if text.len() < FOLLOW_STDERR_LIMIT {
                            let remaining = FOLLOW_STDERR_LIMIT - text.len();
                            let take = count.min(remaining);
                            text.extend_from_slice(&chunk[..take]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        text
    });
    let started = std::time::Instant::now();
    let mut timed_out = false;
    let mut truncated = false;
    let status = loop {
        if timeout > 0 && started.elapsed() >= std::time::Duration::from_secs(timeout) {
            timed_out = true;
            let _ = child.kill();
            break child.wait().ok();
        }
        if overflow.load(Ordering::SeqCst) {
            truncated = true;
            let _ = child.kill();
            break child.wait().ok();
        }
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(_) => break None,
        }
    };
    let mut stdout = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();
    if stdout.len() > limit {
        stdout.truncate(limit);
        truncated = true;
    }
    let code = if timed_out {
        124
    } else {
        status.and_then(|status| status.code()).unwrap_or(1)
    };
    BoundedRun {
        code,
        stdout,
        stderr: String::from_utf8_lossy(&stderr_bytes).to_string(),
        timed_out,
        truncated,
    }
}

fn stderr_tail(text: &str) -> String {
    let line = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("Running as user "))
        .last()
        .unwrap_or("");
    line.chars().take(240).collect()
}

/// Follow the TCP/UDP stream a frame belongs to via ``tshark -z follow``.
///
/// ``format`` is ``ascii`` or ``raw`` (tshark's hex-encoded raw follow output).
/// Output is capped at ``MAX_FOLLOW_BYTES`` UTF-8 bytes and ``truncated`` is
/// set when the cap was hit.
pub fn follow_stream(pcap: &str, frame: u64, toolbox: &ToolBox, format: &str) -> Value {
    follow_stream_limited(
        pcap,
        frame,
        toolbox,
        format,
        MAX_FOLLOW_BYTES,
        FOLLOW_TIMEOUT_SECS,
    )
}

fn follow_stream_limited(
    pcap: &str,
    frame: u64,
    toolbox: &ToolBox,
    format: &str,
    limit: usize,
    timeout: u64,
) -> Value {
    if !(1..=1_000_000_000).contains(&frame) {
        return result(false, "帧号无效", Map::new());
    }
    let format = format.trim().to_lowercase();
    if format != "ascii" && format != "raw" {
        return result(false, "format 仅支持 ascii 或 raw", Map::new());
    }
    let tshark = match tshark_or_error(toolbox) {
        Ok(tshark) => tshark,
        Err(payload) => return payload,
    };
    if !Path::new(pcap).is_file() {
        return result(false, format!("抓包文件不存在: {pcap}"), Map::new());
    }
    let lookup_cmd = vec![
        tshark.path.clone(),
        "-r".into(),
        pcap.to_string(),
        "-Y".into(),
        format!("frame.number == {frame}"),
        "-T".into(),
        "fields".into(),
        "-e".into(),
        "tcp.stream".into(),
        "-e".into(),
        "udp.stream".into(),
    ];
    let lookup = run_bounded(&lookup_cmd, FOLLOW_FIELD_TIMEOUT_SECS, FOLLOW_FIELD_LIMIT);
    if lookup.timed_out {
        return result(false, "定位帧所属流超时", Map::new());
    }
    if lookup.code != 0 {
        let detail = stderr_tail(&lookup.stderr);
        let text = if detail.is_empty() {
            format!("无法读取抓包（tshark 退出码 {}）", lookup.code)
        } else {
            format!("无法读取抓包（tshark 退出码 {}）：{detail}", lookup.code)
        };
        return result(false, text, Map::new());
    }
    if lookup.stdout.is_empty() {
        let mut extra = Map::new();
        extra.insert("reason".into(), Value::String("frame_not_found".into()));
        return result(false, format!("抓包中没有帧 {frame}"), extra);
    }
    let lookup_text = String::from_utf8_lossy(&lookup.stdout);
    let first_line = lookup_text.lines().next().unwrap_or("");
    let mut columns = first_line.split('\t');
    let tcp_stream = columns.next().unwrap_or("").trim().to_string();
    let udp_stream = columns.next().unwrap_or("").trim().to_string();
    let (protocol, stream) = if !tcp_stream.is_empty() {
        match tcp_stream.parse::<u64>() {
            Ok(id) => ("tcp", id),
            Err(_) => {
                return result(false, format!("无法解析帧 {frame} 所属的 TCP 流"), Map::new())
            }
        }
    } else if !udp_stream.is_empty() {
        match udp_stream.parse::<u64>() {
            Ok(id) => ("udp", id),
            Err(_) => {
                return result(false, format!("无法解析帧 {frame} 所属的 UDP 流"), Map::new())
            }
        }
    } else {
        return result(
            false,
            format!("帧 {frame} 不是 TCP/UDP 流量，无法跟随流"),
            Map::new(),
        );
    };
    let follow_cmd = vec![
        tshark.path.clone(),
        "-r".into(),
        pcap.to_string(),
        "-q".into(),
        "-z".into(),
        format!("follow,{protocol},{format},{stream}"),
    ];
    let follow = run_bounded(&follow_cmd, timeout, limit);
    if follow.timed_out {
        return result(false, format!("读取流超时（超过 {timeout} 秒）"), Map::new());
    }
    if follow.code != 0 && !follow.truncated {
        let detail = stderr_tail(&follow.stderr);
        let text = if detail.is_empty() {
            format!("读取流失败（tshark 退出码 {}）", follow.code)
        } else {
            format!("读取流失败（tshark 退出码 {}）：{detail}", follow.code)
        };
        return result(false, text, Map::new());
    }
    if follow.stdout.is_empty() {
        return result(
            false,
            format!("没有读取到 {protocol}.stream {stream} 的流内容"),
            Map::new(),
        );
    }
    let mut text = String::from_utf8_lossy(&follow.stdout).to_string();
    if follow.truncated {
        while text.len() > limit {
            if text.pop().is_none() {
                break;
            }
        }
    }
    let bytes = text.len();
    let mut extra = Map::new();
    extra.insert("protocol".into(), Value::String(protocol.into()));
    extra.insert("stream".into(), json!(stream));
    extra.insert(
        "encoding".into(),
        Value::String(if format == "raw" { "hex".into() } else { "utf-8".into() }),
    );
    extra.insert("format".into(), Value::String(format));
    extra.insert("truncated".into(), Value::Bool(follow.truncated));
    extra.insert("bytes".into(), json!(bytes));
    extra.insert("limit".into(), json!(limit));
    result(true, text, extra)
}

// ---------------------------------------------------------------------------
// Statistics (capture side)
// ---------------------------------------------------------------------------

pub fn bucket_timeline(rows: &[Vec<String>], buckets: i64) -> (Vec<Value>, f64, f64) {
    let mut samples: Vec<(f64, i64)> = Vec::new();
    for row in rows {
        let row = pad_row(row, 2);
        let Ok(stamp) = row[0].trim().parse::<f64>() else {
            continue;
        };
        let length = row[1].trim().parse::<f64>().map(|v| v as i64).unwrap_or(0);
        samples.push((stamp, length.max(0)));
    }
    if samples.is_empty() {
        return (Vec::new(), 0.0, 0.0);
    }
    let count = buckets.clamp(1, 240) as usize;
    let low = samples
        .iter()
        .map(|(stamp, _)| *stamp)
        .fold(f64::INFINITY, f64::min);
    let high = samples
        .iter()
        .map(|(stamp, _)| *stamp)
        .fold(f64::NEG_INFINITY, f64::max);
    let width = ((high - low) / count as f64).max(1e-6);
    let mut frames = vec![0i64; count];
    let mut bytes = vec![0i64; count];
    for (stamp, length) in &samples {
        let mut index = ((stamp - low) / width) as i64;
        if index < 0 {
            index = 0;
        }
        let index = (index as usize).min(count - 1);
        frames[index] += 1;
        bytes[index] += length;
    }
    let points: Vec<Value> = (0..count)
        .map(|index| {
            json!({
                "time": low + index as f64 * width,
                "frames": frames[index],
                "bytes": bytes[index],
            })
        })
        .collect();
    (points, low, high)
}

pub fn port_scan(pcap: &str, toolbox: &ToolBox) -> Value {
    let tshark = match tshark_or_error(toolbox) {
        Ok(tshark) => tshark,
        Err(payload) => return payload,
    };
    let fields = fields_strings(&["ip.dst", "tcp.dstport", "tcp.flags.syn", "tcp.flags.ack"]);
    let rows = tshark.fields(
        pcap,
        &fields,
        "tcp.flags.syn == 1 && tcp.flags.ack == 0",
        None,
        None,
        false,
    );
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();
    for row in &rows {
        let row = pad_row(row, 4);
        if !row[0].is_empty() && !row[1].is_empty() {
            *seen.entry((row[0].clone(), row[1].clone())).or_insert(0) += 1;
        }
    }
    if seen.is_empty() {
        return result(false, "没有发现 TCP SYN 扫描流量", Map::new());
    }
    let mut lines = vec![format!("{:<40} {:>6} {:>8}", "目标地址", "端口", "SYN 次数")];
    for ((host, port), count) in &seen {
        lines.push(format!("{host:<40} {port:>6} {count:>8}"));
    }
    let mut extra = Map::new();
    extra.insert("count".into(), json!(seen.len()));
    result(true, lines.join("\n"), extra)
}

pub fn http_uri_stats(pcap: &str, toolbox: &ToolBox) -> Value {
    let tshark = match tshark_or_error(toolbox) {
        Ok(tshark) => tshark,
        Err(payload) => return payload,
    };
    let rows = tshark.fields(pcap, &fields_strings(&["http.request.uri"]), "http.request", None, None, false);
    let mut counter: HashMap<String, usize> = HashMap::new();
    for row in &rows {
        if let Some(uri) = row.first() {
            if !uri.is_empty() {
                *counter.entry(uri.clone()).or_insert(0) += 1;
            }
        }
    }
    if counter.is_empty() {
        return result(false, "没有发现 HTTP 请求", Map::new());
    }
    let mut pairs: Vec<(String, usize)> = counter.into_iter().collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let lines: Vec<String> = pairs
        .iter()
        .take(500)
        .map(|(uri, count)| format!("{count:6}  {uri}"))
        .collect();
    let mut extra = Map::new();
    extra.insert("count".into(), json!(pairs.len()));
    result(true, lines.join("\n"), extra)
}

pub fn ip_conversations(pcap: &str, toolbox: &ToolBox) -> Value {
    let tshark = match tshark_or_error(toolbox) {
        Ok(tshark) => tshark,
        Err(payload) => return payload,
    };
    let (code, out) = tshark::run(
        &[
            tshark.path.clone(),
            "-r".into(),
            pcap.to_string(),
            "-q".into(),
            "-z".into(),
            "conv,ip".into(),
        ],
        120,
        None,
        None,
        false,
        None,
    );
    if code != 0 || out.trim().is_empty() {
        return result(false, if out.trim().is_empty() { "没有发现 IP 会话" } else { out.trim() }, Map::new());
    }
    result(true, out, Map::new())
}

pub fn protocol_hierarchy(pcap: &str, toolbox: &ToolBox) -> Value {
    let tshark = match tshark_or_error(toolbox) {
        Ok(tshark) => tshark,
        Err(payload) => return payload,
    };
    let (code, out) = tshark::run(
        &[
            tshark.path.clone(),
            "-r".into(),
            pcap.to_string(),
            "-q".into(),
            "-z".into(),
            "io,phs".into(),
        ],
        120,
        None,
        None,
        false,
        None,
    );
    if code != 0 {
        let text = if out.trim().is_empty() {
            "协议分层统计失败".to_string()
        } else {
            out
        };
        return result(false, text, Map::new());
    }
    result(true, out, Map::new())
}

pub const TOPOLOGY_FIELDS: &[&str] = &[
    "ip.src",
    "ip.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "frame.len",
    "_ws.col.protocol",
    "frame.number",
];

fn endpoint(ip: &str, port: &str) -> String {
    if !ip.is_empty() && !port.is_empty() {
        format!("{ip}:{port}")
    } else if !ip.is_empty() {
        ip.to_string()
    } else {
        "?".to_string()
    }
}

struct EdgeAcc {
    source: String,
    target: String,
    frames: usize,
    bytes: u64,
    protocols: Vec<(String, usize)>,
    first_frame: String,
    last_frame: String,
    frames_list: Vec<String>,
    order: usize,
}

struct NodeAcc {
    id: String,
    ip: String,
    port: String,
    frames: usize,
    bytes: u64,
    protocols: Vec<(String, usize)>,
    peers: std::collections::HashSet<String>,
    order: usize,
}

fn bump_count(counts: &mut Vec<(String, usize)>, name: &str) {
    if let Some(entry) = counts.iter_mut().find(|(key, _)| key == name) {
        entry.1 += 1;
    } else {
        counts.push((name.to_string(), 1));
    }
}

fn top_protocols(counts: &[(String, usize)], limit: usize) -> Vec<String> {
    let mut pairs: Vec<&(String, usize)> = counts.iter().collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1));
    pairs.into_iter().take(limit).map(|(name, _)| name.clone()).collect()
}

pub fn session_topology(pcap: &str, toolbox: &ToolBox) -> Value {
    let tshark = match tshark_or_error(toolbox) {
        Ok(tshark) => tshark,
        Err(payload) => return payload,
    };
    let fields = fields_strings(TOPOLOGY_FIELDS);
    let rows = tshark.fields(pcap, &fields, "ip", None, None, false);
    let mut edges: BTreeMap<(String, String), EdgeAcc> = BTreeMap::new();
    let mut nodes: BTreeMap<String, NodeAcc> = BTreeMap::new();
    let mut edge_order = 0usize;
    let mut node_order = 0usize;
    for raw in &rows {
        let row = pad_row(raw, TOPOLOGY_FIELDS.len());
        let src = row[0].clone();
        let dst = row[1].clone();
        if src.is_empty() || dst.is_empty() {
            continue;
        }
        let sport = if !row[2].is_empty() { row[2].clone() } else { row[4].clone() };
        let dport = if !row[3].is_empty() { row[3].clone() } else { row[5].clone() };
        let length = row[6].trim().parse::<f64>().map(|v| v as u64).unwrap_or(0);
        let protocol = row[7]
            .split(',')
            .last()
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .unwrap_or("IP")
            .to_string();
        let frame = row[8].clone();
        let left = endpoint(&src, &sport);
        let right = endpoint(&dst, &dport);
        let (first, second) = if left <= right {
            (left.clone(), right.clone())
        } else {
            (right.clone(), left.clone())
        };
        let key = (first, second);
        let edge = edges.entry(key).or_insert_with(|| {
            edge_order += 1;
            EdgeAcc {
                source: left.clone(),
                target: right.clone(),
                frames: 0,
                bytes: 0,
                protocols: Vec::new(),
                first_frame: frame.clone(),
                last_frame: frame.clone(),
                frames_list: Vec::new(),
                order: edge_order,
            }
        });
        edge.frames += 1;
        edge.bytes += length;
        bump_count(&mut edge.protocols, &protocol);
        edge.last_frame = frame.clone();
        if edge.frames_list.len() < 12 {
            edge.frames_list.push(frame.clone());
        }
        for (endpoint_id, ip, port, peer) in [
            (&left, &src, &sport, &right),
            (&right, &dst, &dport, &left),
        ] {
            let node = nodes.entry(endpoint_id.clone()).or_insert_with(|| {
                node_order += 1;
                NodeAcc {
                    id: endpoint_id.clone(),
                    ip: ip.clone(),
                    port: port.clone(),
                    frames: 0,
                    bytes: 0,
                    protocols: Vec::new(),
                    peers: std::collections::HashSet::new(),
                    order: node_order,
                }
            });
            node.frames += 1;
            node.bytes += length;
            bump_count(&mut node.protocols, &protocol);
            node.peers.insert(peer.clone());
        }
    }
    if edges.is_empty() {
        return result(false, "没有可用于拓扑的 IP 会话", Map::new());
    }
    let mut ranked: Vec<&NodeAcc> = nodes.values().collect();
    ranked.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| a.order.cmp(&b.order))
    });
    ranked.truncate(60);
    let kept: std::collections::HashSet<&str> =
        ranked.iter().map(|item| item.id.as_str()).collect();
    let mut selected: Vec<&EdgeAcc> = edges
        .iter()
        .filter(|((first, second), _)| kept.contains(first.as_str()) && kept.contains(second.as_str()))
        .map(|(_, edge)| edge)
        .collect();
    selected.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| a.order.cmp(&b.order))
    });
    selected.truncate(200);
    let total_bytes: u64 = edges.values().map(|edge| edge.bytes).sum();
    let node_items: Vec<Value> = ranked
        .iter()
        .map(|item| {
            json!({
                "id": item.id,
                "ip": item.ip,
                "port": item.port,
                "frames": item.frames,
                "bytes": item.bytes,
                "peers": item.peers.len(),
                "protocols": top_protocols(&item.protocols, 4),
            })
        })
        .collect();
    let edge_items: Vec<Value> = selected
        .iter()
        .map(|item| {
            let top = top_protocols(&item.protocols, 1);
            json!({
                "source": item.source,
                "target": item.target,
                "frames": item.frames,
                "bytes": item.bytes,
                "protocol": top.first().cloned().unwrap_or_else(|| "IP".into()),
                "protocols": top_protocols(&item.protocols, 4),
                "first_frame": item.first_frame,
                "last_frame": item.last_frame,
                "frames_list": item.frames_list,
            })
        })
        .collect();
    let text = format!(
        "{} 个节点 · {} 条会话 · {} 字节 · {} 帧",
        node_items.len(),
        edge_items.len(),
        total_bytes,
        rows.len()
    );
    let max_bytes = ranked.iter().map(|item| item.bytes).max().unwrap_or(0);
    let mut extra = Map::new();
    extra.insert("nodes".into(), Value::Array(node_items));
    extra.insert("edges".into(), Value::Array(edge_items));
    extra.insert("total_bytes".into(), json!(total_bytes));
    extra.insert("total_frames".into(), json!(rows.len()));
    extra.insert("max_bytes".into(), json!(max_bytes));
    result(true, text, extra)
}

pub fn protocol_detail(pcap: &str, toolbox: &ToolBox, protocol: &str, limit: i64) -> Value {
    let name = protocol.trim().to_string();
    let valid = Regex::new(r"^[A-Za-z0-9_.\-]{1,40}$")
        .map(|re| re.is_match(&name))
        .unwrap_or(false);
    if !valid {
        return result(false, "协议名称无效", Map::new());
    }
    let tshark = match tshark_or_error(toolbox) {
        Ok(tshark) => tshark,
        Err(payload) => return payload,
    };
    let known = [
        "http", "tls", "dns", "tcp", "udp", "quic", "smb2", "ldap", "websocket",
        "http2", "ftp", "smtp", "telnet", "icmp", "arp", "mqtt", "modbus",
        "s7comm", "goose", "gtp", "ssh", "rdp",
    ];
    let key = name.to_lowercase().replace('/', "");
    let display = if known.contains(&key.as_str()) {
        key.clone()
    } else {
        format!("frame.protocols contains \"{key}\"")
    };
    let count = limit.clamp(1, 1000) as usize;
    let fields = fields_strings(&[
        "frame.number",
        "frame.time_relative",
        "ip.src",
        "ip.dst",
        "_ws.col.protocol",
        "_ws.col.info",
        "frame.len",
    ]);
    let rows = tshark.fields(pcap, &fields, &display, None, None, false);
    let packets: Vec<Value> = rows
        .iter()
        .take(count)
        .map(|raw| {
            let row = pad_row(raw, 7);
            json!({
                "frame": row[0],
                "time": row[1],
                "src": row[2],
                "dst": row[3],
                "protocol": row[4],
                "info": row[5],
                "length": row[6],
            })
        })
        .collect();
    if packets.is_empty() {
        return result(false, format!("没有找到 {name} 数据包"), Map::new());
    }
    let mut extra = Map::new();
    extra.insert("protocol".into(), Value::String(name.clone()));
    extra.insert("packets".into(), Value::Array(packets.clone()));
    extra.insert("filter".into(), Value::String(display));
    result(true, format!("{name}: {} 个数据包", packets.len()), extra)
}

pub fn traffic_timeline(pcap: &str, toolbox: &ToolBox, buckets: i64) -> Value {
    let tshark = match tshark_or_error(toolbox) {
        Ok(tshark) => tshark,
        Err(payload) => return payload,
    };
    let rows = tshark.fields(
        pcap,
        &fields_strings(&["frame.time_relative", "frame.len"]),
        "",
        None,
        None,
        false,
    );
    let (points, low, high) = bucket_timeline(&rows, buckets);
    if points.is_empty() {
        return result(false, "没有可用于时间线的数据包", Map::new());
    }
    let total_frames: i64 = points
        .iter()
        .map(|point| point.get("frames").and_then(Value::as_i64).unwrap_or(0))
        .sum();
    let total_bytes: i64 = points
        .iter()
        .map(|point| point.get("bytes").and_then(Value::as_i64).unwrap_or(0))
        .sum();
    let duration = (high - low).max(0.0);
    let text = format!(
        "{total_frames} 帧 · {total_bytes} 字节 · 时间跨度 {duration:.3}s · {} 个时间桶",
        points.len()
    );
    let mut extra = Map::new();
    extra.insert("points".into(), Value::Array(points.clone()));
    extra.insert("duration".into(), json!(duration));
    extra.insert("total_frames".into(), json!(total_frames));
    extra.insert("total_bytes".into(), json!(total_bytes));
    extra.insert("start".into(), json!(low));
    extra.insert("end".into(), json!(high));
    extra.insert("buckets".into(), json!(points.len()));
    result(true, text, extra)
}

pub fn timeline_packets(
    pcap: &str,
    toolbox: &ToolBox,
    start: Option<&Value>,
    end: Option<&Value>,
    limit: i64,
) -> Value {
    let (Some(low), Some(high)) = (value_to_f64(start), value_to_f64(end)) else {
        return result(false, "时间范围无效", Map::new());
    };
    if !(0.0 <= low && low <= high && high < 1e9) {
        return result(false, "时间范围无效", Map::new());
    }
    let tshark = match tshark_or_error(toolbox) {
        Ok(tshark) => tshark,
        Err(payload) => return payload,
    };
    let count = limit.clamp(1, 1000) as usize;
    let display = format!("frame.time_relative >= {low:.6} && frame.time_relative <= {high:.6}");
    let fields = fields_strings(&[
        "frame.number",
        "frame.time_relative",
        "ip.src",
        "ip.dst",
        "_ws.col.protocol",
        "_ws.col.info",
        "frame.len",
    ]);
    let rows = tshark.fields(pcap, &fields, &display, None, None, false);
    let packets: Vec<Value> = rows
        .iter()
        .take(count)
        .map(|raw| {
            let row = pad_row(raw, 7);
            json!({
                "frame": row[0],
                "time": row[1],
                "src": row[2],
                "dst": row[3],
                "protocol": row[4],
                "info": row[5],
                "length": row[6],
            })
        })
        .collect();
    if packets.is_empty() {
        return result(false, "该时间范围内没有数据包", Map::new());
    }
    let mut extra = Map::new();
    extra.insert("packets".into(), Value::Array(packets.clone()));
    extra.insert("start".into(), json!(low));
    extra.insert("end".into(), json!(high));
    result(
        true,
        format!("{low:.2}s–{high:.2}s: {} 个数据包", packets.len()),
        extra,
    )
}

// ---------------------------------------------------------------------------
// Log statistics
// ---------------------------------------------------------------------------

const LOG_BUCKET_WIDTHS: &[f64] = &[
    1.0, 5.0, 10.0, 30.0, 60.0, 300.0, 600.0, 900.0, 1800.0, 3600.0, 10800.0,
    21600.0, 43200.0, 86400.0, 604800.0,
];
const LOG_ENTITY_KEYS: &[&str] = &["client_id", "user", "client_ip", "src_ip", "ip"];
const LOG_PEER_KEYS: &[&str] = &[
    "server", "server_ip", "host", "dst_ip", "peer", "target", "node",
    "program", "source",
];
const PREFERRED_ENTITIES: &[&str] = &[
    "client_id", "user", "username", "account", "client_ip", "src_ip",
    "remote_ip", "ip", "网段", "host", "program", "source", "service",
    "operation", "action", "status", "auth_result", "key",
];
const DEFAULT_FAIL_PATTERN: &str = "invalid key|invalid|failed|failure|denied|unauthori[sz]ed|forbidden|error|exception|timeout|timed out|refused|rejected|panic|fatal|critical|corrupt|unreachable|out of memory|\\boom\\b|killed|reset by peer|disconnect(?:ed|ion)";

fn parse_log(path: &str) -> Result<logfile::LogFile, Value> {
    let expanded = paths::expanduser(path);
    if !expanded.is_file() {
        let mut map = Map::new();
        map.insert("kind".into(), Value::String("log".into()));
        return Err(result(
            false,
            format!("日志解析失败：文件不存在: {}", expanded.display()),
            map,
        ));
    }
    Ok(logfile::parse_path(&expanded, logfile::MAX_RECORDS))
}

fn log_entity(record: &logfile::LogRecord) -> String {
    let value = record.value(LOG_ENTITY_KEYS);
    if !value.is_empty() {
        return value;
    }
    record.ips.first().cloned().unwrap_or_default()
}

fn log_peer(record: &logfile::LogRecord) -> String {
    let value = record.value(LOG_PEER_KEYS);
    if !value.is_empty() && value != log_entity(record) {
        value
    } else {
        String::new()
    }
}

fn looks_ip(value: &str) -> bool {
    value.trim().parse::<std::net::IpAddr>().is_ok()
}

fn subnet_label(ip_text: &str, prefix: u32) -> String {
    let text = ip_text.trim();
    if text.is_empty() {
        return String::new();
    }
    match text.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(addr)) => {
            let bits = u32::from(addr);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            let network = std::net::Ipv4Addr::from(bits & mask);
            format!("{network}/{prefix}")
        }
        Ok(std::net::IpAddr::V6(addr)) => {
            let bits = u128::from(addr);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            let network = std::net::Ipv6Addr::from(bits & mask);
            format!("{network}/64")
        }
        Err(_) => String::new(),
    }
}

pub fn log_timeline_points(log: &logfile::LogFile, buckets: i64) -> Vec<Value> {
    let stamped: Vec<f64> = log
        .records
        .iter()
        .filter_map(|record| record.epoch)
        .collect();
    if stamped.len() < 2 {
        return Vec::new();
    }
    let count = buckets.clamp(1, 240) as usize;
    let low = stamped.iter().cloned().fold(f64::INFINITY, f64::min);
    let high = stamped.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let span = (high - low).max(0.0);
    let mut width = LOG_BUCKET_WIDTHS
        .iter()
        .cloned()
        .find(|item| span / item <= count as f64)
        .unwrap_or(0.0);
    if width <= 0.0 {
        width = (span / count as f64).max(1e-6);
    }
    let mut counts: BTreeMap<i64, usize> = BTreeMap::new();
    for epoch in &stamped {
        let index = ((epoch - low) / width).floor() as i64;
        *counts.entry(index).or_insert(0) += 1;
    }
    let max_index = ((high - low) / width).floor() as i64;
    (0..=max_index)
        .map(|index| {
            json!({
                "time": low + index as f64 * width,
                "frames": counts.get(&index).copied().unwrap_or(0),
                "bytes": 0,
            })
        })
        .collect()
}

fn log_kind() -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("kind".into(), Value::String("log".into()));
    map
}

pub fn log_timeline(path: &str, buckets: i64) -> Value {
    let log = match parse_log(path) {
        Ok(log) => log,
        Err(payload) => return payload,
    };
    let points = log_timeline_points(&log, buckets);
    if points.is_empty() {
        return result(
            false,
            "日志任务：日志中没有可解析的时间戳，无法生成时间线",
            log_kind(),
        );
    }
    let total: i64 = points
        .iter()
        .map(|point| point.get("frames").and_then(Value::as_i64).unwrap_or(0))
        .sum();
    let low = points[0].get("time").and_then(Value::as_f64).unwrap_or(0.0);
    let high = points
        .last()
        .and_then(|point| point.get("time").and_then(Value::as_f64))
        .unwrap_or(0.0);
    let duration = (high - low).max(0.0);
    let text = format!(
        "日志时间线：{total} 条日志 · 时间跨度 {duration:.3}s · {} 个时间桶",
        points.len()
    );
    let mut extra = log_kind();
    extra.insert("points".into(), Value::Array(points.clone()));
    extra.insert("duration".into(), json!(duration));
    extra.insert("total_frames".into(), json!(total));
    extra.insert("total_bytes".into(), json!(0));
    extra.insert("start".into(), json!(low));
    extra.insert("end".into(), json!(high));
    extra.insert("buckets".into(), json!(points.len()));
    result(true, text, extra)
}

pub fn log_level_hierarchy(path: &str) -> Value {
    let log = match parse_log(path) {
        Ok(log) => log,
        Err(payload) => return payload,
    };
    let mut items: Vec<(String, usize)> = log
        .levels()
        .into_iter()
        .map(|(label, count)| (label, count))
        .collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    if items.is_empty() {
        return result(false, "日志任务：日志中没有可解析的记录", log_kind());
    }
    let values: Vec<Value> = items
        .iter()
        .map(|(label, frames)| json!({"label": label, "frames": frames, "bytes": 0}))
        .collect();
    let breakdown: Vec<String> = items
        .iter()
        .map(|(label, frames)| format!("{label} {frames}"))
        .collect();
    let mut extra = log_kind();
    extra.insert("items".into(), Value::Array(values));
    result(
        true,
        format!("日志级别分层：{}", breakdown.join(" · ")),
        extra,
    )
}

pub fn log_top_entities(path: &str, limit: i64) -> Value {
    let log = match parse_log(path) {
        Ok(log) => log,
        Err(payload) => return payload,
    };
    let mut counts: HashMap<String, usize> = HashMap::new();
    for record in &log.records {
        let entity = log_entity(record);
        if !entity.is_empty() {
            *counts.entry(entity).or_insert(0) += 1;
        }
    }
    if counts.is_empty() {
        return result(
            false,
            "日志任务：日志中没有可识别的实体（client_id/user/IP）",
            log_kind(),
        );
    }
    let capped = limit.clamp(1, 50) as usize;
    let mut pairs: Vec<(String, usize)> = counts.into_iter().collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    pairs.truncate(capped);
    let total: usize = pairs.iter().map(|(_, count)| *count).sum();
    let values: Vec<Value> = pairs
        .iter()
        .map(|(label, frames)| json!({"label": label, "frames": frames, "bytes": 0}))
        .collect();
    let mut extra = log_kind();
    extra.insert("items".into(), Value::Array(values));
    result(
        true,
        format!("Top 实体：{} 个实体 · 共 {total} 条日志", pairs.len()),
        extra,
    )
}

pub fn log_entity_stats(
    path: &str,
    dimension: &str,
    limit: i64,
    success_regex: &str,
    subnet_prefix: Option<&Value>,
    fail_regex: &str,
) -> Value {
    let mut base_extra = log_kind();
    base_extra.insert("dimension".into(), Value::String(dimension.to_string()));
    base_extra.insert("dimensions".into(), Value::Array(Vec::new()));
    base_extra.insert("items".into(), Value::Array(Vec::new()));
    base_extra.insert("total".into(), json!(0));
    let log = match parse_log(path) {
        Ok(log) => log,
        Err(mut payload) => {
            if let Some(object) = payload.as_object_mut() {
                for (key, value) in base_extra {
                    object.entry(key).or_insert(value);
                }
            }
            return payload;
        }
    };
    if log.records.is_empty() {
        return result(false, "日志中没有可解析的记录", base_extra);
    }
    let available: Vec<String> = log.fields();
    let has_ips = log.records.iter().any(|record| !record.ips.is_empty());
    let mut dimensions: Vec<String> = Vec::new();
    for name in PREFERRED_ENTITIES {
        if available.iter().any(|field| field == name)
            || ((*name == "ip" || *name == "网段") && has_ips)
        {
            dimensions.push((*name).to_string());
        }
    }
    if dimensions.len() < 8 {
        for name in &available {
            if dimensions.contains(name) {
                continue;
            }
            let mut values = std::collections::HashSet::new();
            for record in &log.records {
                let value = record.value(&[name.as_str()]);
                if !value.is_empty() {
                    values.insert(value);
                }
            }
            if values.len() >= 2 && values.len() <= 30 {
                dimensions.push(name.clone());
            }
            if dimensions.len() >= 10 {
                break;
            }
        }
    }
    dimensions.truncate(10);
    let dims_json: Vec<Value> = dimensions.iter().cloned().map(Value::String).collect();
    let name = dimension.trim().to_string();
    if !dimensions.contains(&name) {
        let available_text = if dimensions.is_empty() {
            "（无）".to_string()
        } else {
            dimensions.join("、")
        };
        let shown = if name.is_empty() { "（空）".to_string() } else { name.clone() };
        let mut extra = base_extra;
        extra.insert("dimension".into(), Value::String(name));
        extra.insert("dimensions".into(), Value::Array(dims_json));
        return result(
            false,
            format!("未知实体维度 {shown}；可用维度: {available_text}"),
            extra,
        );
    }
    let mut notes: Vec<String> = Vec::new();
    let fail_re = if fail_regex.trim().is_empty() {
        Regex::new(&format!("(?i){DEFAULT_FAIL_PATTERN}")).ok()
    } else {
        match Regex::new(&format!("(?i){}", fail_regex.trim())) {
            Ok(re) => Some(re),
            Err(err) => {
                notes.push(format!("fail_regex 无效（{err}），使用默认失败规则"));
                Regex::new(&format!("(?i){DEFAULT_FAIL_PATTERN}")).ok()
            }
        }
    };
    let success_re = if success_regex.trim().is_empty() {
        None
    } else {
        match Regex::new(&format!("(?i){}", success_regex.trim())) {
            Ok(re) => Some(re),
            Err(err) => {
                notes.push(format!(
                    "success_regex 无效（{err}），回退为“未命中失败关键字即成功”口径"
                ));
                None
            }
        }
    };
    let mut prefix: u32 = 24;
    if let Some(raw) = subnet_prefix {
        let text = value_to_text(Some(raw));
        if !text.is_empty() {
            let value = text.parse::<i64>().unwrap_or(0);
            if (8..=32).contains(&value) {
                prefix = value as u32;
            } else {
                notes.push(format!("subnet_prefix 超出范围 8-32（{value}），回退 /24"));
            }
        }
    }
    let capped = limit.clamp(1, 50) as usize;

    struct Acc {
        value: String,
        count: usize,
        fail: usize,
        success: usize,
        first: String,
        last: String,
        first_epoch: Option<f64>,
        last_epoch: Option<f64>,
        raw: String,
        line: usize,
        fail_raw: String,
        fail_line: usize,
    }
    let record_values = |record: &logfile::LogRecord| -> Vec<String> {
        if name == "ip" {
            let value = record.value(&["ip", "client_ip", "src_ip", "remote_ip", "source_ip"]);
            if !value.is_empty() {
                return vec![value];
            }
            return record.ips.clone();
        }
        if name == "网段" {
            let ip_text = {
                let value = record.value(&["client_ip", "ip", "src_ip", "remote_ip", "source_ip"]);
                if !value.is_empty() {
                    value
                } else {
                    record.ips.first().cloned().unwrap_or_default()
                }
            };
            if ip_text.is_empty() {
                return Vec::new();
            }
            let label = subnet_label(&ip_text, prefix);
            if label.is_empty() {
                Vec::new()
            } else {
                vec![label]
            }
        } else if name == "source" {
            let value = record.value(&[
                "source", "logger", "service", "component", "program", "facility",
                "module", "source", "app", "application", "process",
            ]);
            if !value.is_empty() {
                vec![value]
            } else if !record.source.is_empty() {
                vec![record.source.clone()]
            } else {
                Vec::new()
            }
        } else {
            let value = record.value(&[name.as_str()]);
            if value.is_empty() {
                Vec::new()
            } else {
                vec![value]
            }
        }
    };
    let mut stats: BTreeMap<String, Acc> = BTreeMap::new();
    let fail_re = fail_re.as_ref();
    let success_re = success_re.as_ref();
    for record in &log.records {
        let failed = fail_re
            .map(|re| re.is_match(&record.raw))
            .unwrap_or(false);
        let succeeded = match success_re {
            Some(re) => re.is_match(&record.raw),
            None => !failed,
        };
        for value in record_values(record) {
            let entry = stats.entry(value.clone()).or_insert_with(|| Acc {
                value,
                count: 0,
                fail: 0,
                success: 0,
                first: record.time.clone(),
                last: record.time.clone(),
                first_epoch: record.epoch,
                last_epoch: record.epoch,
                raw: record.raw.clone(),
                line: record.line,
                fail_raw: String::new(),
                fail_line: 0,
            });
            entry.count += 1;
            if failed {
                entry.fail += 1;
                if entry.fail_raw.is_empty() {
                    entry.fail_raw = record.raw.clone();
                    entry.fail_line = record.line;
                }
            }
            if succeeded {
                entry.success += 1;
            }
            if !record.time.is_empty() {
                if entry.first_epoch.is_none()
                    || (record.epoch.is_some()
                        && record.epoch.unwrap() < entry.first_epoch.unwrap())
                {
                    entry.first = record.time.clone();
                    entry.first_epoch = record.epoch;
                }
                if entry.last_epoch.is_none()
                    || (record.epoch.is_some()
                        && record.epoch.unwrap() > entry.last_epoch.unwrap())
                {
                    entry.last = record.time.clone();
                    entry.last_epoch = record.epoch;
                }
            }
        }
    }
    if stats.is_empty() {
        let mut extra = log_kind();
        extra.insert("dimension".into(), Value::String(name.clone()));
        extra.insert("dimensions".into(), Value::Array(dims_json));
        extra.insert("items".into(), Value::Array(Vec::new()));
        extra.insert("total".into(), json!(0));
        return result(false, format!("维度 {name} 没有统计到任何值"), extra);
    }
    let mut entries: Vec<Acc> = stats.into_values().collect();
    entries.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
    let total = entries.len();
    let total_records = log.records.len().max(1);
    let items: Vec<Value> = entries
        .iter()
        .take(capped)
        .map(|entry| {
            let (raw, line) = if !entry.fail_raw.is_empty() {
                (entry.fail_raw.clone(), entry.fail_line)
            } else {
                (entry.raw.clone(), entry.line)
            };
            let count = entry.count.max(1) as f64;
            json!({
                "value": entry.value,
                "count": entry.count,
                "share": ((entry.count as f64 / total_records as f64) * 10000.0).round() / 10000.0,
                "fail": entry.fail,
                "fail_rate": ((entry.fail as f64 / count) * 10000.0).round() / 10000.0,
                "success": entry.success,
                "success_rate": ((entry.success as f64 / count) * 10000.0).round() / 10000.0,
                "first": entry.first,
                "last": entry.last,
                "line": line,
                "sample": raw,
            })
        })
        .collect();
    let rule = if success_re.is_some() {
        "命中 success_regex 的记录计一次成功"
    } else {
        "未命中失败关键字（默认规则）的记录视为成功"
    };
    let mut text = format!(
        "实体统计（{name}）：共 {total} 个值 · 成功口径：{rule} · 网段前缀 /{prefix}（IPv6 固定 /64）"
    );
    if !notes.is_empty() {
        text.push_str("；");
        text.push_str(&notes.join("；"));
    }
    let mut extra = log_kind();
    extra.insert("dimension".into(), Value::String(name));
    extra.insert("dimensions".into(), Value::Array(dims_json));
    extra.insert("items".into(), Value::Array(items));
    extra.insert("total".into(), json!(total));
    extra.insert("truncated".into(), json!(total > capped));
    extra.insert("subnet_prefix".into(), json!(prefix));
    extra.insert("success_rule".into(), Value::String(rule.into()));
    result(true, text, extra)
}

pub fn log_topology(path: &str) -> Value {
    let log = match parse_log(path) {
        Ok(log) => log,
        Err(payload) => return payload,
    };
    struct NodeInfo {
        name: String,
        frames: usize,
        peers: std::collections::HashSet<String>,
    }
    struct EdgeInfo {
        source: String,
        target: String,
        frames: usize,
        first_line: usize,
        last_line: usize,
    }
    let mut nodes: Vec<NodeInfo> = Vec::new();
    let mut edges: Vec<EdgeInfo> = Vec::new();
    for record in &log.records {
        let client = log_entity(record);
        let peer = log_peer(record);
        if client.is_empty() || peer.is_empty() || client == peer {
            continue;
        }
        let edge_index = match edges
            .iter()
            .position(|edge| edge.source == client && edge.target == peer)
        {
            Some(index) => index,
            None => {
                edges.push(EdgeInfo {
                    source: client.clone(),
                    target: peer.clone(),
                    frames: 0,
                    first_line: record.line,
                    last_line: record.line,
                });
                edges.len() - 1
            }
        };
        edges[edge_index].frames += 1;
        edges[edge_index].last_line = record.line;
        for (name, other) in [(&client, &peer), (&peer, &client)] {
            let node_index = match nodes.iter().position(|node| node.name == *name) {
                Some(index) => index,
                None => {
                    nodes.push(NodeInfo {
                        name: name.clone(),
                        frames: 0,
                        peers: std::collections::HashSet::new(),
                    });
                    nodes.len() - 1
                }
            };
            nodes[node_index].frames += 1;
            nodes[node_index].peers.insert(other.clone());
        }
    }
    if nodes.is_empty() {
        return result(
            false,
            "日志任务：日志中无法同时得到客户端 IP 与对端标识（server/host/program），无法生成拓扑",
            log_kind(),
        );
    }
    let total_frames: usize = edges.iter().map(|edge| edge.frames).sum();
    let mut ranked = nodes;
    ranked.sort_by(|a, b| b.frames.cmp(&a.frames));
    ranked.truncate(60);
    let kept: std::collections::HashSet<&str> =
        ranked.iter().map(|node| node.name.as_str()).collect();
    let mut edge_list = edges;
    edge_list.sort_by(|a, b| b.frames.cmp(&a.frames));
    edge_list.truncate(200);
    let max_frames = ranked.iter().map(|node| node.frames).max().unwrap_or(0);
    let node_items: Vec<Value> = ranked
        .iter()
        .map(|node| {
            json!({
                "id": node.name,
                "label": node.name,
                "ip": if looks_ip(&node.name) { node.name.as_str() } else { "" },
                "port": "",
                "frames": node.frames,
                "bytes": 0,
                "peers": node.peers.len(),
                "protocols": [],
            })
        })
        .collect();
    let edge_items: Vec<Value> = edge_list
        .iter()
        .filter(|edge| kept.contains(edge.source.as_str()) && kept.contains(edge.target.as_str()))
        .map(|edge| {
            json!({
                "source": edge.source,
                "target": edge.target,
                "frames": edge.frames,
                "bytes": 0,
                "protocol": "日志",
                "protocols": ["日志"],
                "first_frame": edge.first_line.to_string(),
                "last_frame": edge.last_line.to_string(),
                "frames_list": [],
            })
        })
        .collect();
    let text = format!(
        "{} 个节点 · {} 条对端关系 · {total_frames} 条日志",
        node_items.len(),
        edge_items.len()
    );
    let mut extra = log_kind();
    extra.insert("nodes".into(), Value::Array(node_items));
    extra.insert("edges".into(), Value::Array(edge_items));
    extra.insert("total_bytes".into(), json!(0));
    extra.insert("total_frames".into(), json!(total_frames));
    extra.insert("max_bytes".into(), json!(0));
    extra.insert("max_frames".into(), json!(max_frames));
    result(true, text, extra)
}

pub fn log_protocol_detail(path: &str, protocol: &str, limit: i64) -> Value {
    let name = protocol.trim().to_string();
    let valid = Regex::new(r"^[A-Za-z0-9_.\-]{1,40}$")
        .map(|re| re.is_match(&name))
        .unwrap_or(false);
    if !valid {
        return result(false, "日志级别/来源名称无效", log_kind());
    }
    let log = match parse_log(path) {
        Ok(log) => log,
        Err(payload) => return payload,
    };
    let count = limit.clamp(1, 1000) as usize;
    let mut packets = Vec::new();
    for record in &log.records {
        let level = if record.level.is_empty() {
            "info".to_string()
        } else {
            record.level.clone()
        };
        if name.to_lowercase() != level.to_lowercase()
            && name.to_lowercase() != record.source.to_lowercase()
        {
            continue;
        }
        let info_text: String = if !record.message.is_empty() {
            record.message.clone()
        } else {
            record.raw.clone()
        };
        packets.push(json!({
            "frame": record.line,
            "time": record.time,
            "src": log_entity(record),
            "dst": log_peer(record),
            "protocol": level,
            "info": info_text.chars().take(200).collect::<String>(),
            "length": 0,
        }));
        if packets.len() >= count {
            break;
        }
    }
    if packets.is_empty() {
        return result(false, format!("没有找到 {name} 相关日志记录"), log_kind());
    }
    let mut extra = log_kind();
    extra.insert("protocol".into(), Value::String(name.clone()));
    extra.insert("packets".into(), Value::Array(packets.clone()));
    extra.insert("filter".into(), Value::String(name.clone()));
    result(
        true,
        format!("{name}: {} 条日志记录", packets.len()),
        extra,
    )
}

pub fn log_timeline_packets(
    path: &str,
    start: Option<&Value>,
    end: Option<&Value>,
    limit: i64,
) -> Value {
    let (Some(low), Some(high)) = (value_to_f64(start), value_to_f64(end)) else {
        return result(false, "时间范围无效", log_kind());
    };
    if !(-1e12 <= low && low <= high && high < 1e12) {
        return result(false, "时间范围无效", log_kind());
    }
    let log = match parse_log(path) {
        Ok(log) => log,
        Err(payload) => return payload,
    };
    let count = limit.clamp(1, 1000) as usize;
    let mut packets = Vec::new();
    for record in &log.records {
        let Some(epoch) = record.epoch else {
            continue;
        };
        if epoch < low || epoch > high {
            continue;
        }
        let info_text: String = if !record.message.is_empty() {
            record.message.clone()
        } else {
            record.raw.clone()
        };
        packets.push(json!({
            "frame": record.line,
            "time": record.time,
            "src": log_entity(record),
            "dst": log_peer(record),
            "protocol": if record.level.is_empty() { "info".to_string() } else { record.level.clone() },
            "info": info_text.chars().take(200).collect::<String>(),
            "length": 0,
        }));
        if packets.len() >= count {
            break;
        }
    }
    if packets.is_empty() {
        return result(false, "该时间范围内没有日志记录", log_kind());
    }
    let mut extra = log_kind();
    extra.insert("packets".into(), Value::Array(packets.clone()));
    extra.insert("start".into(), json!(low));
    extra.insert("end".into(), json!(high));
    result(
        true,
        format!("{low:.2}s–{high:.2}s: {} 条日志", packets.len()),
        extra,
    )
}

// ---------------------------------------------------------------------------
// Job log reading (GET /api/jobs/<id>, GET /api/log?job= and MCP get_log)
// ---------------------------------------------------------------------------

/// Log levels accepted by the MCP `get_log` level filter.
pub const LOG_LEVELS: &[&str] = &["debug", "info", "warn", "error"];

#[derive(Debug, Clone, Copy, Default)]
pub struct JobLogQuery<'a> {
    pub since: u64,
    pub limit: Option<usize>,
    pub level: Option<&'a str>,
    pub query: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct JobLogPage {
    pub records: Vec<LogRecord>,
    pub log_total: usize,
    pub matched: usize,
    pub log_seq: u64,
    pub next_cursor: u64,
    pub has_more: bool,
}

fn normalized_log_filters(level: Option<&str>, query: Option<&str>) -> (Option<String>, Option<String>) {
    let level = level
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_lowercase);
    let query = query
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_lowercase);
    (level, query)
}

fn select_log_records<'a, I>(
    records: I,
    since: u64,
    level: Option<&str>,
    query: Option<&str>,
    limit: usize,
) -> (Vec<LogRecord>, usize)
where
    I: Iterator<Item = &'a LogRecord>,
{
    let mut selected = Vec::new();
    let mut matched = 0usize;
    for record in records {
        if record.seq <= since {
            continue;
        }
        if let Some(level) = level {
            if !record.level.eq_ignore_ascii_case(level) {
                continue;
            }
        }
        if let Some(query) = query {
            if !record.text.to_lowercase().contains(query) {
                continue;
            }
        }
        matched += 1;
        if selected.len() < limit {
            selected.push(record.clone());
        }
    }
    (selected, matched)
}

fn finish_log_page(
    records: Vec<LogRecord>,
    log_total: usize,
    matched: usize,
    log_seq: u64,
    since: u64,
) -> JobLogPage {
    let has_more = records.len() < matched;
    let next_cursor = if has_more {
        records.last().map(|record| record.seq).unwrap_or(since)
    } else {
        log_seq.max(since)
    };
    JobLogPage {
        records,
        log_total,
        matched,
        log_seq,
        next_cursor,
        has_more,
    }
}

/// Select records from a live job's log buffer (same source as HTTP
/// `/api/jobs/<id>` and `/api/log?job=`), optionally filtered by level and a
/// case-insensitive substring query.
pub fn job_log_page(log: &JobLog, filter: &JobLogQuery<'_>) -> JobLogPage {
    let (level, query) = normalized_log_filters(filter.level, filter.query);
    let limit = filter.limit.unwrap_or(usize::MAX).max(1);
    let (records, log_total, matched) = log.with_records_since(0, None, |all| {
        let (records, matched) = select_log_records(
            all.iter().copied(),
            filter.since,
            level.as_deref(),
            query.as_deref(),
            limit,
        );
        (records, all.len(), matched)
    });
    let log_seq = log.last_seq();
    finish_log_page(records, log_total, matched, log_seq, filter.since)
}

/// Same selection over an already-materialized record list (used for
/// historical jobs whose logs are parsed from report.txt).
pub fn job_log_slice(records: &[LogRecord], filter: &JobLogQuery<'_>) -> JobLogPage {
    let (level, query) = normalized_log_filters(filter.level, filter.query);
    let limit = filter.limit.unwrap_or(usize::MAX).max(1);
    let (selected, matched) = select_log_records(
        records.iter(),
        filter.since,
        level.as_deref(),
        query.as_deref(),
        limit,
    );
    let log_seq = records.last().map(|record| record.seq).unwrap_or(0);
    finish_log_page(selected, records.len(), matched, log_seq, filter.since)
}

// ---------------------------------------------------------------------------
// Job artifacts (GET /api/download, MCP list_artifacts / get_artifact)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactPathError {
    MissingDir,
    Invalid,
    NotFound,
}

/// Resolve a relative path inside a job output directory. Mirrors the
/// existing `/api/download` validation: canonicalize both sides and require
/// the candidate to stay inside the output directory and be a regular file.
pub fn resolve_artifact_path(output: &Path, relative: &str) -> Result<PathBuf, ArtifactPathError> {
    let base = output
        .canonicalize()
        .map_err(|_| ArtifactPathError::MissingDir)?;
    let candidate = base
        .join(relative)
        .canonicalize()
        .map_err(|_| ArtifactPathError::NotFound)?;
    if !candidate.starts_with(&base) {
        return Err(ArtifactPathError::Invalid);
    }
    if !candidate.is_file() {
        return Err(ArtifactPathError::NotFound);
    }
    Ok(candidate)
}

/// Strict relative path check for MCP callers: rejects empty paths, NUL
/// bytes, absolute paths and any `.`/`..`/root component before touching the
/// filesystem.
pub fn validate_artifact_relative_path(relative: &str) -> Result<(), String> {
    if relative.trim().is_empty() {
        return Err("path 不能为空".to_string());
    }
    if relative.contains('\0') {
        return Err(format!("路径非法：包含非法字符: {relative}"));
    }
    let path = Path::new(relative);
    if path.is_absolute() {
        return Err(format!("路径非法：不允许使用绝对路径: {relative}"));
    }
    for component in path.components() {
        if !matches!(component, std::path::Component::Normal(_)) {
            return Err(format!("路径非法：不允许路径穿越或目录引用: {relative}"));
        }
    }
    Ok(())
}

pub fn is_printable_text(text: &str) -> bool {
    text.chars()
        .all(|ch| ch == '\n' || ch == '\r' || ch == '\t' || !ch.is_control())
}

fn utf8_prefix(bytes: &[u8], file_truncated: bool) -> Option<&str> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Some(text),
        Err(err) if file_truncated && err.error_len().is_none() => {
            std::str::from_utf8(&bytes[..err.valid_up_to()]).ok()
        }
        Err(_) => None,
    }
}

pub struct ArtifactContent {
    pub encoding: &'static str,
    pub content: String,
    pub truncated: bool,
    pub bytes: usize,
    pub size: u64,
}

#[derive(Debug)]
pub enum ArtifactContentError {
    Io(String),
    NotText,
}

/// Read up to `max_bytes` bytes of an artifact for MCP `get_artifact`.
/// `encoding` is `"auto"`, `"text"` or `"base64"` (already validated).
/// `auto` keeps printable UTF-8 text as text and falls back to base64;
/// truncation never splits a UTF-8 character for text output.
pub fn read_artifact_content(
    path: &Path,
    encoding: &str,
    max_bytes: usize,
) -> Result<ArtifactContent, ArtifactContentError> {
    use base64::Engine;
    let size = fs::metadata(path)
        .map_err(|err| ArtifactContentError::Io(err.to_string()))?
        .len();
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|err| ArtifactContentError::Io(err.to_string()))?
        .take(max_bytes as u64)
        .read_to_end(&mut bytes)
        .map_err(|err| ArtifactContentError::Io(err.to_string()))?;
    let file_truncated = size > bytes.len() as u64;
    let want_text = match encoding {
        "text" => true,
        "base64" => false,
        _ => utf8_prefix(&bytes, file_truncated)
            .map(is_printable_text)
            .unwrap_or(false),
    };
    if want_text {
        let Some(text) = utf8_prefix(&bytes, file_truncated) else {
            return Err(ArtifactContentError::NotText);
        };
        if !is_printable_text(text) {
            return Err(ArtifactContentError::NotText);
        }
        let returned = text.len();
        return Ok(ArtifactContent {
            encoding: "text",
            content: text.to_string(),
            truncated: (returned as u64) < size,
            bytes: returned,
            size,
        });
    }
    let returned = bytes.len();
    Ok(ArtifactContent {
        encoding: "base64",
        content: base64::engine::general_purpose::STANDARD.encode(&bytes),
        truncated: file_truncated,
        bytes: returned,
        size,
    })
}

// ---------------------------------------------------------------------------
// Shared stats dispatch (POST /api/action action=stats and MCP get_stats)
// ---------------------------------------------------------------------------

pub const PCAP_STATS_SUBS: &[&str] = &[
    "ports",
    "http_uri",
    "ip",
    "hierarchy",
    "timeline",
    "topology",
    "protocol",
    "timeline_packets",
];
pub const LOG_STATS_SUBS: &[&str] = &[
    "timeline",
    "hierarchy",
    "ip",
    "entities",
    "topology",
    "protocol",
    "timeline_packets",
];
pub const STATS_SUBS: &[&str] = &[
    "ports",
    "http_uri",
    "ip",
    "hierarchy",
    "timeline",
    "topology",
    "protocol",
    "timeline_packets",
    "entities",
];

pub enum StatsOutcome {
    Payload(Value),
    LogUnsupported,
    UnknownSub,
}

pub fn stats_action(pcap: &str, data: &Map<String, Value>, toolbox: &ToolBox) -> StatsOutcome {
    let sub = crate::value_text(data.get("sub"));
    if logfile::is_log_input(pcap) {
        let result = match sub.as_str() {
            "timeline" => log_timeline(pcap, crate::parse_int_value(data.get("buckets"), 60)),
            "hierarchy" => log_level_hierarchy(pcap),
            "ip" => log_top_entities(pcap, crate::parse_int_value(data.get("limit"), 20)),
            "entities" => {
                let dimension = crate::value_text(data.get("dimension"));
                let limit = crate::parse_int_value(data.get("limit"), 50);
                let success_regex = crate::value_text(data.get("success_regex"));
                let fail_regex = crate::value_text(data.get("fail_regex"));
                let subnet = data.get("subnet_prefix");
                log_entity_stats(pcap, &dimension, limit, &success_regex, subnet, &fail_regex)
            }
            "topology" => log_topology(pcap),
            "protocol" => log_protocol_detail(
                pcap,
                &crate::value_text(data.get("protocol")),
                crate::parse_int_value(data.get("limit"), 300),
            ),
            "timeline_packets" => log_timeline_packets(
                pcap,
                data.get("start"),
                data.get("end"),
                crate::parse_int_value(data.get("limit"), 200),
            ),
            _ => return StatsOutcome::LogUnsupported,
        };
        return StatsOutcome::Payload(result);
    }
    let result = match sub.as_str() {
        "ports" => port_scan(pcap, toolbox),
        "http_uri" => http_uri_stats(pcap, toolbox),
        "ip" => ip_conversations(pcap, toolbox),
        "hierarchy" => protocol_hierarchy(pcap, toolbox),
        "timeline" => traffic_timeline(
            pcap,
            toolbox,
            crate::parse_int_value(data.get("buckets"), 60),
        ),
        "topology" => session_topology(pcap, toolbox),
        "protocol" => protocol_detail(
            pcap,
            toolbox,
            &crate::value_text(data.get("protocol")),
            crate::parse_int_value(data.get("limit"), 300),
        ),
        "timeline_packets" => timeline_packets(
            pcap,
            toolbox,
            data.get("start"),
            data.get("end"),
            crate::parse_int_value(data.get("limit"), 200),
        ),
        _ => return StatsOutcome::UnknownSub,
    };
    StatsOutcome::Payload(result)
}

// ---------------------------------------------------------------------------
// Network topology (compact endpoint graph)
// ---------------------------------------------------------------------------

pub fn network_topology(pcap: &str, toolbox: &ToolBox) -> Value {
    let base = if logfile::is_log_input(pcap) {
        log_topology(pcap)
    } else {
        session_topology(pcap, toolbox)
    };
    if base.get("ok").and_then(Value::as_bool) != Some(true) {
        return base;
    }
    let nodes: Vec<Value> = base
        .get("nodes")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    let id = item.get("id").and_then(Value::as_str).unwrap_or("");
                    let label = item
                        .get("label")
                        .and_then(Value::as_str)
                        .filter(|text| !text.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| {
                            let ip = item.get("ip").and_then(Value::as_str).unwrap_or("");
                            let port = item.get("port").and_then(Value::as_str).unwrap_or("");
                            if !port.is_empty() {
                                format!("{ip}:{port}")
                            } else if !ip.is_empty() {
                                ip.to_string()
                            } else {
                                id.to_string()
                            }
                        });
                    json!({
                        "id": id,
                        "label": label,
                        "protocols": item.get("protocols").cloned().unwrap_or_else(|| json!([])),
                        "count": item.get("frames").cloned().unwrap_or_else(|| json!(0)),
                        "bytes": item.get("bytes").cloned().unwrap_or_else(|| json!(0)),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let links: Vec<Value> = base
        .get("edges")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    json!({
                        "source": item.get("source").cloned().unwrap_or_else(|| json!("")),
                        "target": item.get("target").cloned().unwrap_or_else(|| json!("")),
                        "protocol": item.get("protocol").and_then(Value::as_str).filter(|text| !text.is_empty()).unwrap_or("IP"),
                        "protocols": item.get("protocols").cloned().unwrap_or_else(|| json!([])),
                        "frames": item.get("frames").cloned().unwrap_or_else(|| json!(0)),
                        "bytes": item.get("bytes").cloned().unwrap_or_else(|| json!(0)),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let mut extra = Map::new();
    extra.insert("nodes".into(), Value::Array(nodes));
    extra.insert("links".into(), Value::Array(links));
    extra.insert(
        "total_bytes".into(),
        base.get("total_bytes").cloned().unwrap_or(Value::Null),
    );
    extra.insert(
        "total_frames".into(),
        base.get("total_frames").cloned().unwrap_or(Value::Null),
    );
    let text = base.get("text").and_then(Value::as_str).unwrap_or("").to_string();
    result(true, text, extra)
}

// ---------------------------------------------------------------------------
// Text decoding
// ---------------------------------------------------------------------------

fn py_is_printable(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphanumeric()
            || ch.is_ascii_punctuation()
            || matches!(ch, ' ' | '\t' | '\n' | '\r' | '\u{0b}' | '\u{0c}')
    } else {
        !ch.is_control() && !ch.is_whitespace()
    }
}

fn printable_ratio(text: &str) -> f64 {
    if text.is_empty() {
        return 0.0;
    }
    let good = text.chars().filter(|ch| py_is_printable(*ch)).count();
    good as f64 / text.chars().count() as f64
}

fn best_effort(raw: &[u8]) -> String {
    for encoding in ["utf-8", "gbk", "latin-1"] {
        let decoded = match encoding {
            "utf-8" => std::str::from_utf8(raw).ok().map(str::to_string),
            "gbk" => {
                let (text, _, had_errors) = encoding_rs::GBK.decode(raw);
                if had_errors {
                    None
                } else {
                    Some(text.into_owned())
                }
            }
            _ => Some(raw.iter().map(|byte| *byte as char).collect()),
        };
        if let Some(text) = decoded {
            if printable_ratio(&text) > 0.85 {
                return text;
            }
        }
    }
    raw.iter().map(|byte| *byte as char).collect()
}

fn base64_decode_py(value: &str) -> Option<Vec<u8>> {
    let mut padded = value.to_string();
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    if padded.chars().any(|ch| !ch.is_ascii()) {
        return None;
    }
    let mut values: Vec<u8> = Vec::new();
    let mut pad_count = 0usize;
    let mut padding = false;
    for ch in padded.chars() {
        if ch == '=' {
            padding = true;
            pad_count += 1;
            continue;
        }
        let val = match ch {
            'A'..='Z' => ch as u8 - b'A',
            'a'..='z' => ch as u8 - b'a' + 26,
            '0'..='9' => ch as u8 - b'0' + 52,
            '+' => 62,
            '/' => 63,
            _ => continue,
        };
        if padding {
            return None;
        }
        values.push(val);
    }
    if values.len() % 4 == 1 {
        return None;
    }
    let required = (4 - values.len() % 4) % 4;
    if pad_count < required {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    for chunk in values.chunks(4) {
        match chunk.len() {
            4 => {
                let bits = ((chunk[0] as u32) << 18)
                    | ((chunk[1] as u32) << 12)
                    | ((chunk[2] as u32) << 6)
                    | chunk[3] as u32;
                out.push((bits >> 16) as u8);
                out.push((bits >> 8) as u8);
                out.push(bits as u8);
            }
            3 => {
                let bits = ((chunk[0] as u32) << 18)
                    | ((chunk[1] as u32) << 12)
                    | ((chunk[2] as u32) << 6);
                out.push((bits >> 16) as u8);
                out.push((bits >> 8) as u8);
            }
            2 => {
                let bits = ((chunk[0] as u32) << 18) | ((chunk[1] as u32) << 12);
                out.push((bits >> 16) as u8);
            }
            _ => return None,
        }
    }
    Some(out)
}

fn b64_padded(value: &str) -> String {
    let cleaned: String = value.chars().filter(|ch| !ch.is_whitespace()).collect();
    let mut padded = cleaned;
    let pad = (4 - padded.chars().count() % 4) % 4;
    padded.push_str(&"=".repeat(pad));
    padded
}

fn b64decode_bytes(value: &str) -> Option<Vec<u8>> {
    base64_decode_py(&b64_padded(value))
}

fn b64decode_text(value: &str) -> String {
    let padded = b64_padded(value);
    match base64_decode_py(&padded) {
        Some(raw) => best_effort(&raw),
        None => padded,
    }
}

fn b64decode_strict(value: &str) -> Option<String> {
    let raw = b64decode_bytes(value)?;
    if raw.is_empty() {
        return None;
    }
    Some(best_effort(&raw))
}

fn b32_padded(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .flat_map(|ch| ch.to_uppercase())
        .collect();
    let mut padded = cleaned;
    let pad = (8 - padded.chars().count() % 8) % 8;
    padded.push_str(&"=".repeat(pad));
    padded
}

fn b32decode_strict(value: &str) -> Option<String> {
    let padded = b32_padded(value);
    let body = padded.trim_end_matches('=');
    if body.is_empty()
        || body.chars().count() % 8 == 1
        || body.chars().any(|ch| !matches!(ch, 'A'..='Z' | '2'..='7'))
    {
        return None;
    }
    let mut bits: u64 = 0;
    let mut count = 0u32;
    let mut out: Vec<u8> = Vec::new();
    for ch in body.chars() {
        let index = match ch {
            'A'..='Z' => (ch as u8 - b'A') as u64,
            '2'..='7' => (ch as u8 - b'2' + 26) as u64,
            _ => return None,
        };
        bits = (bits << 5) | index;
        count += 5;
        while count >= 8 {
            count -= 8;
            out.push(((bits >> count) & 0xFF) as u8);
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(best_effort(&out))
    }
}

fn b32decode_text(value: &str) -> String {
    b32decode_strict(value).unwrap_or_else(|| b32_padded(value))
}

fn hex_cleaned(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mut cleaned = String::new();
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '0' && index + 1 < chars.len() && (chars[index + 1] == 'x' || chars[index + 1] == 'X')
        {
            index += 2;
            continue;
        }
        if ch.is_whitespace() || ch == ':' || ch == ',' {
            index += 1;
            continue;
        }
        cleaned.push(ch);
        index += 1;
    }
    if cleaned.chars().count() % 2 == 1 {
        cleaned.pop();
    }
    cleaned
}

fn hexdecode_strict(value: &str) -> Option<String> {
    let cleaned = hex_cleaned(value);
    if cleaned.is_empty() || !cleaned.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::new();
    let bytes = cleaned.as_bytes();
    let mut position = 0usize;
    while position + 1 < bytes.len() {
        let pair = std::str::from_utf8(&bytes[position..position + 2]).unwrap_or("");
        match u8::from_str_radix(pair, 16) {
            Ok(byte) => out.push(byte),
            Err(_) => return None,
        }
        position += 2;
    }
    if out.is_empty() {
        None
    } else {
        Some(best_effort(&out))
    }
}

fn hexdecode_text(value: &str) -> String {
    hexdecode_strict(value).unwrap_or_else(|| hex_cleaned(value))
}

fn urldecode_strict(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[index + 1..index + 3]) {
                if let Ok(byte) = u8::from_str_radix(hex, 16) {
                    out.push(byte);
                    index += 3;
                    changed = true;
                    continue;
                }
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    if !changed {
        return None;
    }
    let text = String::from_utf8_lossy(&out).to_string();
    if text == value {
        None
    } else {
        Some(text)
    }
}

fn urldecode_text(value: &str) -> String {
    urldecode_strict(value).unwrap_or_else(|| value.to_string())
}

fn rot13(value: &str) -> String {
    value
        .chars()
        .map(|ch| match ch {
            'a'..='z' => (((ch as u8 - b'a' + 13) % 26) + b'a') as char,
            'A'..='Z' => (((ch as u8 - b'A' + 13) % 26) + b'A') as char,
            other => other,
        })
        .collect()
}

fn gbk_text(value: &str) -> String {
    let raw: Vec<u8> = value
        .chars()
        .filter_map(|ch| {
            let code = ch as u32;
            if code <= 0xFF {
                Some(code as u8)
            } else {
                None
            }
        })
        .collect();
    let (text, _, _) = encoding_rs::GBK.decode(&raw);
    text.replace('\u{fffd}', "")
}

fn xor_candidates(data: &[u8], limit: usize) -> Vec<(u8, Vec<u8>)> {
    let mut scored: Vec<(f64, u8, Vec<u8>)> = Vec::new();
    for key in 0u16..=255 {
        let key = key as u8;
        let out: Vec<u8> = data.iter().map(|byte| byte ^ key).collect();
        let printable = out
            .iter()
            .filter(|byte| {
                let ch = **byte;
                ch.is_ascii_alphanumeric()
                    || ch.is_ascii_punctuation()
                    || matches!(ch, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
            })
            .count();
        let score = printable as f64 / out.len().max(1) as f64;
        scored.push((score, key, out));
    }
    scored.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
    });
    scored
        .into_iter()
        .take(limit)
        .map(|(_, key, out)| (key, out))
        .collect()
}

fn decode_chain(text: &str, rounds: usize) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    let mut frontier: Vec<String> = vec![text.to_string()];
    for _ in 0..rounds {
        let mut next: Vec<String> = Vec::new();
        for item in &frontier {
            let outputs = [
                b64decode_text(item),
                b32decode_text(item),
                hexdecode_text(item),
                urldecode_text(item),
            ];
            for out in outputs {
                if !out.is_empty() && out != *item && !seen.contains(&out) {
                    seen.push(out.clone());
                    next.push(out);
                }
            }
        }
        frontier = next;
        if frontier.is_empty() {
            break;
        }
    }
    seen
}

fn read_decompressed(mut reader: impl Read) -> Option<String> {
    const MAX_DECOMPRESSED: u64 = 8 * 1024 * 1024;
    let mut out = Vec::new();
    (&mut reader)
        .take(MAX_DECOMPRESSED)
        .read_to_end(&mut out)
        .ok()?;
    if out.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn gzip_text(raw: &[u8]) -> Option<String> {
    read_decompressed(flate2::read::GzDecoder::new(raw))
}

fn zlib_text(raw: &[u8]) -> Option<String> {
    read_decompressed(flate2::read::ZlibDecoder::new(raw))
}

pub const DECODE_MAX_BYTES: usize = 2 * 1024 * 1024;
pub const DECODE_MODES: &[&str] = &[
    "auto", "base64", "base32", "hex", "url", "rot13", "gbk", "gzip", "zlib",
];

pub fn decode_text_exceeds_limit(text: &str) -> bool {
    text.len() > DECODE_MAX_BYTES
}

struct DecodeCandidates<'a> {
    input: &'a str,
    candidates: Vec<Value>,
    seen: Vec<String>,
}

impl<'a> DecodeCandidates<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            candidates: Vec::new(),
            seen: Vec::new(),
        }
    }

    fn add(&mut self, label: &str, value: String, threshold: f64) -> bool {
        if value.is_empty() || value == self.input || self.seen.contains(&value) {
            return false;
        }
        let flags = flag::find_flags(&value);
        if printable_ratio(&value) < threshold && flags.is_empty() {
            return false;
        }
        self.seen.push(value.clone());
        let clipped: String = value.chars().take(8000).collect();
        self.candidates
            .push(json!({"label": label, "value": clipped}));
        true
    }

    fn finish(self) -> Value {
        let mut flags: Vec<String> = flag::find_flags(self.input);
        for candidate in &self.candidates {
            if let Some(value) = candidate.get("value").and_then(Value::as_str) {
                for item in flag::find_flags(value) {
                    if !flags.contains(&item) {
                        flags.push(item);
                    }
                }
            }
        }
        flags.sort();
        let text_out = self
            .candidates
            .iter()
            .map(|candidate| {
                format!(
                    "[{}]\n{}",
                    candidate.get("label").and_then(Value::as_str).unwrap_or(""),
                    candidate.get("value").and_then(Value::as_str).unwrap_or("")
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let mut extra = Map::new();
        extra.insert("candidates".into(), Value::Array(self.candidates));
        extra.insert("flags".into(), json!(flags));
        result(true, text_out, extra)
    }
}

fn base64_compact_raw(value: &str) -> Option<Vec<u8>> {
    let compact: String = value.chars().filter(|ch| !ch.is_whitespace()).collect();
    let mut padded = compact;
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    base64_decode_py(&padded)
}

fn decode_auto(text: &str) -> Value {
    let mut out = DecodeCandidates::new(text);
    out.add("Base64", b64decode_text(text), 0.75);
    out.add("Base32", b32decode_text(text), 0.75);
    out.add("Hex", hexdecode_text(text), 0.75);
    out.add("URL", urldecode_text(text), 0.75);
    out.add("ROT13", rot13(text), 0.75);
    out.add("GBK", gbk_text(text), 0.75);

    if let Some(raw) = base64_compact_raw(text) {
        if !raw.is_empty() {
            if let Some(decoded) = gzip_text(&raw) {
                out.add("Gzip", decoded, 0.75);
            }
            if let Some(decoded) = zlib_text(&raw) {
                out.add("Zlib", decoded, 0.75);
            }
            for (key, xor_out) in xor_candidates(&raw, 3) {
                let decoded: String = xor_out.iter().map(|byte| *byte as char).collect();
                let alpha = decoded.chars().filter(|ch| ch.is_alphabetic()).count();
                if alpha >= 4 {
                    out.add(&format!("XOR 0x{key:02x}"), decoded, 0.95);
                }
            }
        }
    }
    for (index, item) in decode_chain(text, 3).into_iter().enumerate() {
        let flags = flag::find_flags(&item);
        let printable = item.is_ascii()
            && item
                .chars()
                .all(|ch| ch.is_ascii_graphic() || ch == ' ')
            && item.chars().any(|ch| ch.is_ascii_alphabetic());
        if !flags.is_empty() || printable {
            out.add(&format!("解码链 #{}", index + 1), item, 0.75);
        }
    }
    if out.candidates.is_empty() {
        let clipped: String = text.chars().take(8000).collect();
        out.candidates
            .push(json!({"label": "原始文本（未识别编码）", "value": clipped}));
    }
    out.finish()
}

pub fn decode_text(text: &str) -> Value {
    decode_auto(text)
}

fn decode_failed(label: &str, reason: &str) -> String {
    format!("{label} 解码失败：{reason}")
}

fn decode_specific_mode(text: &str, mode: &str) -> Result<Value, String> {
    let mut out = DecodeCandidates::new(text);
    match mode {
        "base64" => {
            let value = b64decode_strict(text)
                .ok_or_else(|| decode_failed("Base64", "输入不是有效的 Base64"))?;
            if !out.add("Base64", value, 0.75) {
                return Err(decode_failed("Base64", "解码结果不是可读文本"));
            }
        }
        "base32" => {
            let value = b32decode_strict(text)
                .ok_or_else(|| decode_failed("Base32", "输入不是有效的 Base32"))?;
            if !out.add("Base32", value, 0.75) {
                return Err(decode_failed("Base32", "解码结果不是可读文本"));
            }
        }
        "hex" => {
            let value = hexdecode_strict(text)
                .ok_or_else(|| decode_failed("Hex", "输入不是有效的十六进制"))?;
            if !out.add("Hex", value, 0.75) {
                return Err(decode_failed("Hex", "解码结果不是可读文本"));
            }
        }
        "url" => {
            let value = urldecode_strict(text)
                .ok_or_else(|| decode_failed("URL", "输入不包含 %XX 转义序列"))?;
            if !out.add("URL", value, 0.75) {
                return Err(decode_failed("URL", "解码结果不是可读文本"));
            }
        }
        "rot13" => {
            if !out.add("ROT13", rot13(text), 0.75) {
                return Err(decode_failed("ROT13", "输入不包含可转换的字母"));
            }
        }
        "gbk" => {
            if !out.add("GBK", gbk_text(text), 0.75) {
                return Err(decode_failed("GBK", "无法得到可读文本"));
            }
        }
        "gzip" => {
            let raw = base64_compact_raw(text)
                .filter(|raw| !raw.is_empty())
                .ok_or_else(|| decode_failed("Gzip", "输入需为 Base64 编码的 Gzip 数据"))?;
            let value = gzip_text(&raw)
                .ok_or_else(|| decode_failed("Gzip", "输入需为 Base64 编码的 Gzip 数据"))?;
            if !out.add("Gzip", value, 0.75) {
                return Err(decode_failed("Gzip", "解压结果不是可读文本"));
            }
        }
        "zlib" => {
            let raw = base64_compact_raw(text)
                .filter(|raw| !raw.is_empty())
                .ok_or_else(|| decode_failed("Zlib", "输入需为 Base64 编码的 Zlib 数据"))?;
            let value = zlib_text(&raw)
                .ok_or_else(|| decode_failed("Zlib", "输入需为 Base64 编码的 Zlib 数据"))?;
            if !out.add("Zlib", value, 0.75) {
                return Err(decode_failed("Zlib", "解压结果不是可读文本"));
            }
        }
        _ => {
            return Err(format!(
                "不支持的 mode: {mode}（支持 {}）",
                DECODE_MODES.join(" / ")
            ));
        }
    }
    if out.candidates.is_empty() {
        return Err(decode_failed(mode, "无法得到可读文本"));
    }
    Ok(out.finish())
}

pub fn decode_text_with_mode(text: &str, mode: Option<&str>) -> Result<Value, String> {
    let normalized = match mode {
        None => "auto".to_string(),
        Some(raw) => {
            let lower = raw.trim().to_lowercase();
            if lower.is_empty() {
                "auto".to_string()
            } else {
                lower
            }
        }
    };
    if !DECODE_MODES.contains(&normalized.as_str()) {
        return Err(format!(
            "不支持的 mode: {}（支持 {}）",
            mode.unwrap_or("").trim(),
            DECODE_MODES.join(" / ")
        ));
    }
    if decode_text_exceeds_limit(text) {
        return Err("文本过长（上限 2 MiB）".to_string());
    }
    if normalized == "auto" {
        return Ok(decode_auto(text));
    }
    decode_specific_mode(text, &normalized)
}

// ---------------------------------------------------------------------------
// Replay scripts
// ---------------------------------------------------------------------------

const REPLAY_METHODS: &[&str] = &[
    "GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE",
];
const REPLAY_MAX_SPANS: usize = 64;

fn py_str(value: &str) -> String {
    let mut out = String::from("'");
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('\'');
    out
}

fn py_bytes(value: &[u8]) -> String {
    let mut out = String::from("b'");
    for byte in value {
        match *byte {
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("\\'"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(*byte as char),
            other => out.push_str(&format!("\\x{other:02x}")),
        }
    }
    out.push('\'');
    out
}

fn hex_payload(value: &str) -> Vec<u8> {
    let cleaned: String = value
        .chars()
        .filter(|ch| ch.is_ascii_hexdigit())
        .collect();
    let cleaned = if cleaned.len() % 2 == 1 {
        &cleaned[..cleaned.len() - 1]
    } else {
        &cleaned
    };
    (0..cleaned.len())
        .step_by(2)
        .filter_map(|index| u8::from_str_radix(&cleaned[index..index + 2], 16).ok())
        .collect()
}

struct Direction {
    src: String,
    sport: String,
    dst: String,
    dport: String,
    data: Vec<u8>,
    spans: Vec<(usize, usize, String)>,
}

fn reassemble_direction(rows: &[(String, String, String, String, String, String, Vec<u8>)]) -> Direction {
    // rows: (frame, seq, src, sport, dst, dport, payload)
    let first = &rows[0];
    let mut direction = Direction {
        src: first.2.clone(),
        sport: first.3.clone(),
        dst: first.4.clone(),
        dport: first.5.clone(),
        data: Vec::new(),
        spans: Vec::new(),
    };
    if rows.iter().any(|row| row.1.is_empty()) {
        for row in rows {
            let start = direction.data.len();
            direction.data.extend_from_slice(&row.6);
            direction.spans.push((start, direction.data.len(), row.0.clone()));
        }
        return direction;
    }
    let base: u32 = rows[0].1.parse::<u32>().unwrap_or(0);
    let mut rel: Vec<(i64, usize, &(String, String, String, String, String, String, Vec<u8>))> = rows
        .iter()
        .enumerate()
        .map(|(order, row)| {
            let seq = row.1.parse::<u32>().unwrap_or(0);
            let mut delta = (seq.wrapping_sub(base)) as i64;
            if delta >= 0x8000_0000 {
                delta -= 0x1_0000_0000;
            }
            (delta, order, row)
        })
        .collect();
    rel.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let origin = rel[0].0;
    let mut expected = origin;
    let mut buffer: Vec<u8> = Vec::new();
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    for (offset, _, row) in rel {
        let payload = &row.6;
        let end = offset + payload.len() as i64;
        if end <= expected {
            continue;
        }
        let skip = (expected - offset).max(0) as usize;
        let chunk = &payload[skip..];
        let start = buffer.len();
        buffer.extend_from_slice(chunk);
        spans.push((start, buffer.len(), row.0.clone()));
        expected = end;
    }
    direction.data = buffer;
    direction.spans = spans;
    direction
}

struct HttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn parse_http_requests(data: &[u8]) -> Vec<HttpRequest> {
    let mut parsed = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let head_end = match data[offset..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            Some(pos) => offset + pos,
            None => break,
        };
        let head = String::from_utf8_lossy(&data[offset..head_end]);
        let lines: Vec<&str> = head.split("\r\n").collect();
        let first: Vec<&str> = lines[0].split(' ').collect();
        if first.len() < 2 || !REPLAY_METHODS.contains(&first[0].to_uppercase().as_str()) {
            break;
        }
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut length = 0usize;
        for line in &lines[1..] {
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim().to_string();
                let value = value.trim().to_string();
                if !name.is_empty() {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.parse::<usize>().unwrap_or(0);
                    }
                    headers.push((name, value));
                }
            }
        }
        let body_start = head_end + 4;
        let body_end = (body_start + length).min(data.len());
        let body = data[body_start..body_end].to_vec();
        offset = body_end.min(data.len());
        parsed.push(HttpRequest {
            method: first[0].to_uppercase(),
            path: first[1].to_string(),
            headers,
            body,
        });
        if parsed.len() >= 64 {
            break;
        }
    }
    parsed
}

fn looks_sensitive(headers: &[(String, String)], body: &[u8]) -> bool {
    for (name, value) in headers {
        let lower = name.to_lowercase();
        if lower == "authorization" || lower == "cookie" || lower == "proxy-authorization" {
            return true;
        }
        let lower_value = value.to_lowercase();
        if lower_value.contains("password")
            || lower_value.contains("passwd")
            || lower_value.contains("pwd=")
        {
            return true;
        }
    }
    let head: String = String::from_utf8_lossy(&body[..body.len().min(8192)]).to_lowercase();
    head.contains("password")
        || head.contains("passwd")
        || head.contains("pwd=")
        || head.contains("pass=")
}

fn http_replay_script(stream_id: &str, client: &Direction, requests: &[HttpRequest]) -> Vec<String> {
    let host = if client.dst.is_empty() { "0.0.0.0" } else { &client.dst };
    let port = if client.dport.is_empty() { "80" } else { &client.dport };
    let mut lines = vec![
        "#!/usr/bin/env python3".to_string(),
        format!("# Fnet 攻击重放脚本（requests 版）· tcp.stream {stream_id}"),
        format!("# 来源会话: {}:{} -> {host}:{port}", client.src, client.sport),
        "# 警告: 以下请求头与请求体原样保留了会话中的凭据 / Cookie / 密码等敏感数据，".into(),
        "#       仅用于在获得授权的环境中完整重放，请勿外传。".into(),
        "import requests".into(),
        String::new(),
        format!("HOST = {}", py_str(host)),
        if port.chars().all(|ch| ch.is_ascii_digit()) {
            format!("PORT = {port}")
        } else {
            format!("PORT = {}", py_str(port))
        },
        "session = requests.Session()".into(),
        "base = f\"http://{HOST}:{PORT}\"".into(),
        String::new(),
    ];
    for (index, req) in requests.iter().enumerate() {
        let number = index + 1;
        let url = if req.path.starts_with("http://") || req.path.starts_with("https://") {
            py_str(&req.path)
        } else {
            format!("base + {}", py_str(&req.path))
        };
        lines.push(format!("# ---- 请求 {number} · {} {}", req.method, req.path));
        if looks_sensitive(&req.headers, &req.body) {
            lines.push("# 注意: 该请求包含敏感凭据（Authorization/Cookie/密码），已原样保留。".into());
        }
        let headers = req
            .headers
            .iter()
            .map(|(name, value)| format!("{}: {}", py_str(name), py_str(value)))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push("resp = session.request(".into());
        lines.push(format!("    {},", py_str(&req.method)));
        lines.push(format!("    {url},"));
        lines.push(format!("    headers={{{headers}}},"));
        if !req.body.is_empty() {
            lines.push(format!("    data={},", py_bytes(&req.body)));
        }
        lines.push(")".into());
        lines.push("print(resp.status_code, resp.url, len(resp.content))".into());
        lines.push(String::new());
    }
    lines
}

fn tcp_replay_script(stream_id: &str, client: &Direction, spans: &[(usize, usize, String)]) -> Vec<String> {
    let host = if client.dst.is_empty() { "0.0.0.0" } else { &client.dst };
    let port = if client.dport.is_empty() { "0" } else { &client.dport };
    let mut lines = vec![
        "#!/usr/bin/env python3".to_string(),
        format!("# Fnet 攻击重放脚本（socket 版）· tcp.stream {stream_id}"),
        format!("# 来源会话: {}:{} -> {host}:{port}", client.src, client.sport),
        "# 警告: 以下二进制载荷原样保留了会话中的凭据等敏感数据，".into(),
        "#       仅用于在获得授权的环境中完整重放，请勿外传。".into(),
        "import socket".into(),
        String::new(),
        format!("HOST = {}", py_str(host)),
        if port.chars().all(|ch| ch.is_ascii_digit()) {
            format!("PORT = {port}")
        } else {
            format!("PORT = {}", py_str(port))
        },
        String::new(),
        "# 按捕获顺序原样重放客户端发送的数据段（帧号注释便于回溯抓包）。".into(),
        "payloads = [".into(),
    ];
    for (start, end, frame) in spans {
        let chunk = &client.data[*start..(*end).min(client.data.len())];
        lines.push(format!("    ({},  # 帧 {frame}", py_bytes(chunk)));
        lines.push("    ),".into());
    }
    lines.extend([
        "]".to_string(),
        String::new(),
        "conn = socket.create_connection((HOST, PORT), timeout=10)".into(),
        "try:".into(),
        "    for data, frame in payloads:".into(),
        "        conn.sendall(data)".into(),
        "        conn.settimeout(1.0)".into(),
        "        try:".into(),
        "            reply = conn.recv(65536)".into(),
        "            print(frame, '->', len(reply), 'bytes', reply[:200])".into(),
        "        except socket.timeout:".into(),
        "            print(frame, '-> no reply within 1s')".into(),
        "finally:".into(),
        "    conn.close()".into(),
    ]);
    lines
}

pub fn replay_script(
    pcap: &str,
    toolbox: &ToolBox,
    stream: Option<&Value>,
    frame: Option<&Value>,
) -> Value {
    let tshark = match tshark_or_error(toolbox) {
        Ok(tshark) => tshark,
        Err(payload) => return payload,
    };
    let mut stream_id = value_to_i64(stream).filter(|value| *value >= 0);
    let frame_text = value_to_text(frame);
    if stream_id.is_none() && !frame_text.is_empty() {
        let Some(number) = clamp_frame_str(&frame_text) else {
            return result(false, "帧号无效", Map::new());
        };
        let rows = tshark.fields(
            pcap,
            &fields_strings(&["frame.number", "tcp.stream"]),
            &format!("frame.number == {number}"),
            None,
            None,
            false,
        );
        stream_id = rows
            .iter()
            .filter_map(|row| row.get(1))
            .filter_map(|value| value.trim().parse::<i64>().ok())
            .find(|value| *value >= 0);
        if stream_id.is_none() {
            return result(false, format!("帧 {number} 不属于任何 TCP 会话"), Map::new());
        }
    }
    let Some(stream_id) = stream_id else {
        return result(false, "需要 stream 或 frame 参数", Map::new());
    };
    let fields = fields_strings(&[
        "frame.number",
        "tcp.stream",
        "ip.src",
        "tcp.srcport",
        "ip.dst",
        "tcp.dstport",
        "tcp.seq",
        "tcp.payload",
    ]);
    let rows = tshark.fields(
        pcap,
        &fields,
        &format!("tcp.stream == {stream_id}"),
        None,
        None,
        false,
    );
    let mut directions: Vec<Vec<(String, String, String, String, String, String, Vec<u8>)>> =
        Vec::new();
    let mut keys: Vec<(String, String, String, String)> = Vec::new();
    for raw in &rows {
        let row = pad_row(raw, 8);
        let key = (row[2].clone(), row[3].clone(), row[4].clone(), row[5].clone());
        let payload = hex_payload(&row[7]);
        let entry = (row[0].clone(), row[6].clone(), row[2].clone(), row[3].clone(), row[4].clone(), row[5].clone(), payload);
        if let Some(index) = keys.iter().position(|item| *item == key) {
            directions[index].push(entry);
        } else {
            keys.push(key);
            directions.push(vec![entry]);
        }
    }
    if directions.is_empty() {
        return result(false, format!("没有找到 tcp.stream {stream_id} 的会话数据"), Map::new());
    }
    let assembled: Vec<Direction> = directions.iter().map(|rows| reassemble_direction(rows)).collect();
    let client = assembled
        .iter()
        .min_by_key(|direction| {
            direction
                .spans
                .first()
                .and_then(|(_, _, frame)| frame.parse::<i64>().ok())
                .unwrap_or(1 << 30)
        })
        .unwrap();
    if client.data.is_empty() {
        return result(
            false,
            format!("tcp.stream {stream_id} 没有客户端发送的数据"),
            Map::new(),
        );
    }
    let requests = parse_http_requests(&client.data);
    let (kind, steps, text_kind, script) = if !requests.is_empty() {
        (
            "http",
            requests.len(),
            "HTTP",
            http_replay_script(&stream_id.to_string(), client, &requests).join("\n") + "\n",
        )
    } else {
        let mut spans = client.spans.clone();
        if spans.len() > REPLAY_MAX_SPANS {
            spans.truncate(REPLAY_MAX_SPANS);
            if let Some(last) = spans.last_mut() {
                last.1 = client.data.len();
            }
        }
        let steps = spans.len();
        (
            "tcp",
            steps,
            "裸 TCP",
            tcp_replay_script(&stream_id.to_string(), client, &spans).join("\n") + "\n",
        )
    };
    let mut extra = Map::new();
    extra.insert("kind".into(), Value::String(kind.into()));
    extra.insert("script".into(), Value::String(script));
    extra.insert("stream".into(), Value::String(stream_id.to_string()));
    extra.insert(
        "client".into(),
        Value::String(format!("{}:{}", client.src, client.sport)),
    );
    extra.insert(
        "server".into(),
        Value::String(format!("{}:{}", client.dst, client.dport)),
    );
    result(
        true,
        format!("tcp.stream {stream_id} · {text_kind} 重放脚本（{steps} 步）"),
        extra,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_text_supports_gzip_and_zlib() {
        use base64::Engine;
        use std::io::Write;

        let text = b"flag{gzip_zlib_decode}";
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(text).unwrap();
        let gz = gz.finish().unwrap();
        let gz_b64 = base64::engine::general_purpose::STANDARD.encode(&gz);
        let decoded = decode_text(&gz_b64);
        let labels: Vec<&str> = decoded["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["label"].as_str().unwrap())
            .collect();
        assert!(labels.contains(&"Gzip"), "{labels:?}");
        let gzip = decoded["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["label"] == "Gzip")
            .unwrap();
        assert!(gzip["value"].as_str().unwrap().contains("flag{gzip_zlib_decode}"));
        assert!(decoded["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag == "flag{gzip_zlib_decode}"));

        let mut zl = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zl.write_all(b"zlib payload token=ok").unwrap();
        let zl = zl.finish().unwrap();
        let zl_b64 = base64::engine::general_purpose::STANDARD.encode(&zl);
        let decoded = decode_text(&zl_b64);
        let labels: Vec<&str> = decoded["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["label"].as_str().unwrap())
            .collect();
        assert!(labels.contains(&"Zlib"), "{labels:?}");
        let zlib = decoded["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["label"] == "Zlib")
            .unwrap();
        assert!(zlib["value"].as_str().unwrap().contains("zlib payload token=ok"));

        let garbage = base64::engine::general_purpose::STANDARD.encode(b"not compressed");
        let garbage_decoded = decode_text(&garbage);
        let labels: Vec<&str> = garbage_decoded["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["label"].as_str().unwrap())
            .collect();
        assert!(!labels.contains(&"Gzip"));
        assert!(!labels.contains(&"Zlib"));
    }

    #[cfg(unix)]
    #[test]
    fn frame_detail_caches_and_invalidates_on_capture_change() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcapdata").unwrap();
        let counter = dir.path().join("detail-calls.txt");
        let stub = dir.path().join("stub-tshark");
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"-G\" ]; then\n  printf 'F\\tx\\tframe.number\\nF\\tx\\tframe.time_relative\\nF\\tx\\tframe.len\\nF\\tx\\t_ws.col.protocol\\nF\\tx\\t_ws.col.info\\n'\n  exit 0\nfi\nif [ \"$1\" = \"--version\" ]; then\n  echo 'TShark stub'\n  exit 0\nfi\ncase \" $* \" in\n  *\" -T fields \"*) printf '1\\t0.0\\t60\\tHTTP\\tGET /\\n'; exit 0 ;;\nesac\necho call >> '{}'\nprintf 'Frame 1 detail\\n'\n",
            counter.display()
        );
        fs::write(&stub, &script).unwrap();
        let mut perms = fs::metadata(&stub).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&stub, perms).unwrap();
        let mut config = fnet_core::config::Config::new(Some(dir.path().join("config.ini")));
        config.set("tshark", &stub.to_string_lossy(), "paths");
        config.set("tshark_protocol_prefilter", "false", "config");
        config.set("tshark_cache", "false", "config");
        let toolbox = ToolBox::new(Arc::new(config));

        let first = frame_detail(
            &pcap.to_string_lossy(),
            Some(&json!(1)),
            &toolbox,
            Some(&json!(1)),
        );
        assert_eq!(first["ok"], true);
        assert!(first["detail"].as_str().unwrap().contains("Frame 1 detail"));
        assert_eq!(first["neighbors"].as_array().unwrap().len(), 1);
        let second = frame_detail(
            &pcap.to_string_lossy(),
            Some(&json!(1)),
            &toolbox,
            Some(&json!(1)),
        );
        assert_eq!(first, second);
        assert_eq!(
            fs::read_to_string(&counter).unwrap().lines().count(),
            1,
            "second frame_detail call should hit the cache"
        );

        fs::write(&pcap, b"pcapdata-changed").unwrap();
        let third = frame_detail(
            &pcap.to_string_lossy(),
            Some(&json!(1)),
            &toolbox,
            Some(&json!(1)),
        );
        assert_eq!(third["ok"], true);
        assert_eq!(
            fs::read_to_string(&counter).unwrap().lines().count(),
            2,
            "changed capture stamp should invalidate the cache"
        );
    }

    #[test]
    fn decode_text_matches_python_samples() {
        let first = decode_text("ZmxhZ3tkZWNvZGVfdGVzdH0=");
        assert_eq!(first["flags"], json!(["FLAG{DECODE_TEST}", "flag{decode_test}"]));
        let labels: Vec<&str> = first["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["label"].as_str().unwrap())
            .collect();
        assert_eq!(
            labels,
            vec![
                "Base64",
                "Base32",
                "ROT13",
                "解码链 #4",
                "解码链 #5",
                "解码链 #11"
            ]
        );
        let second = decode_text("48656c6c6f");
        let labels: Vec<&str> = second["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["label"].as_str().unwrap())
            .collect();
        assert_eq!(
            labels,
            vec![
                "Base64",
                "Base32",
                "Hex",
                "ROT13",
                "解码链 #8",
                "解码链 #10"
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn follow_stream_handles_tcp_udp_raw_truncation_and_errors() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"pcapdata").unwrap();
        let stub = dir.path().join("stub-tshark");
        let script = r#"#!/bin/sh
case "$*" in
  *"frame.number == 1 "*)
    printf '0\t\n'
    ;;
  *"frame.number == 2 "*)
    printf '\t1\n'
    ;;
  *"frame.number == 3 "*)
    printf '\t\n'
    ;;
  *"frame.number == 4 "*)
    exit 0
    ;;
  *"frame.number == 5 "*)
    printf '\t7\n'
    ;;
  *"frame.number == 6 "*)
    echo 'tshark: boom' >&2
    exit 3
    ;;
  *"frame.number == 7 "*)
    printf '9\t\n'
    ;;
  *"frame.number == 8 "*)
    printf '8\t\n'
    ;;
  *"frame.number == 9 "*)
    printf 'abc\t\n'
    ;;
  *"follow,tcp,ascii,0")
    printf '====\nFollow: tcp,ascii\nNode 0: 1.1.1.1:1\nNode 1: 2.2.2.2:2\nGET / HTTP/1.1\n'
    ;;
  *"follow,tcp,raw,0")
    printf '====\nFollow: tcp,raw\n474554\n'
    ;;
  *"follow,udp,ascii,1")
    printf '====\nFollow: udp,ascii\nDNSDATA\n'
    ;;
  *"follow,udp,ascii,7")
    i=0; while [ "$i" -lt 200 ]; do printf '0123456789abcdef'; i=$((i+1)); done
    ;;
  *"follow,tcp,ascii,9")
    echo 'follow failed' >&2
    exit 4
    ;;
  *"follow,tcp,ascii,8")
    exec sleep 5
    ;;
esac
"#;
        fs::write(&stub, script).unwrap();
        let mut perms = fs::metadata(&stub).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&stub, perms).unwrap();
        let mut config = fnet_core::config::Config::new(Some(dir.path().join("config.ini")));
        config.set("tshark", &stub.to_string_lossy(), "paths");
        config.set("tshark_protocol_prefilter", "false", "config");
        config.set("tshark_cache", "false", "config");
        let toolbox = ToolBox::new(Arc::new(config));
        let pcap = pcap.to_string_lossy().to_string();

        let ascii = follow_stream_limited(&pcap, 1, &toolbox, "ascii", MAX_FOLLOW_BYTES, 30);
        assert_eq!(ascii["ok"], true, "{ascii}");
        assert_eq!(ascii["protocol"], "tcp");
        assert_eq!(ascii["stream"], 0);
        assert_eq!(ascii["format"], "ascii");
        assert_eq!(ascii["encoding"], "utf-8");
        assert_eq!(ascii["truncated"], false);
        assert_eq!(ascii["limit"], MAX_FOLLOW_BYTES as u64);
        let text = ascii["text"].as_str().unwrap();
        assert!(text.contains("Follow: tcp,ascii"), "{text}");
        assert!(text.contains("GET / HTTP/1.1"), "{text}");
        assert_eq!(ascii["bytes"], text.len() as u64);

        let raw = follow_stream_limited(&pcap, 1, &toolbox, "raw", MAX_FOLLOW_BYTES, 30);
        assert_eq!(raw["ok"], true, "{raw}");
        assert_eq!(raw["protocol"], "tcp");
        assert_eq!(raw["stream"], 0);
        assert_eq!(raw["format"], "raw");
        assert_eq!(raw["encoding"], "hex");
        assert!(raw["text"].as_str().unwrap().contains("Follow: tcp,raw"));

        let udp = follow_stream_limited(&pcap, 2, &toolbox, "ascii", MAX_FOLLOW_BYTES, 30);
        assert_eq!(udp["ok"], true, "{udp}");
        assert_eq!(udp["protocol"], "udp");
        assert_eq!(udp["stream"], 1);
        assert!(udp["text"].as_str().unwrap().contains("DNSDATA"));

        let truncated = follow_stream_limited(&pcap, 5, &toolbox, "ascii", 100, 30);
        assert_eq!(truncated["ok"], true, "{truncated}");
        assert_eq!(truncated["protocol"], "udp");
        assert_eq!(truncated["stream"], 7);
        assert_eq!(truncated["truncated"], true);
        assert_eq!(truncated["bytes"], 100);
        assert_eq!(truncated["limit"], 100);
        let clipped = truncated["text"].as_str().unwrap();
        assert_eq!(clipped.len(), 100);
        assert_eq!(clipped, "0123456789abcdef".repeat(6) + "0123");

        let non_stream = follow_stream_limited(&pcap, 3, &toolbox, "ascii", 1024, 30);
        assert_eq!(non_stream["ok"], false);
        assert!(non_stream["text"]
            .as_str()
            .unwrap()
            .contains("不是 TCP/UDP"));

        let missing = follow_stream_limited(&pcap, 4, &toolbox, "ascii", 1024, 30);
        assert_eq!(missing["ok"], false);
        assert_eq!(missing["reason"], "frame_not_found");
        assert!(missing["text"].as_str().unwrap().contains("抓包中没有帧 4"));

        let lookup_error = follow_stream_limited(&pcap, 6, &toolbox, "ascii", 1024, 30);
        assert_eq!(lookup_error["ok"], false);
        let message = lookup_error["text"].as_str().unwrap();
        assert!(message.contains("无法读取抓包") && message.contains("boom"), "{message}");

        let follow_error = follow_stream_limited(&pcap, 7, &toolbox, "ascii", 1024, 30);
        assert_eq!(follow_error["ok"], false);
        let message = follow_error["text"].as_str().unwrap();
        assert!(message.contains("读取流失败") && message.contains("follow failed"), "{message}");

        let parse_error = follow_stream_limited(&pcap, 9, &toolbox, "ascii", 1024, 30);
        assert_eq!(parse_error["ok"], false);
        assert!(parse_error["text"].as_str().unwrap().contains("无法解析"));

        let started = std::time::Instant::now();
        let timeout = follow_stream_limited(&pcap, 8, &toolbox, "ascii", 1024, 1);
        assert_eq!(timeout["ok"], false);
        assert!(timeout["text"].as_str().unwrap().contains("超时"), "{timeout}");
        assert!(started.elapsed() < std::time::Duration::from_secs(4));

        let bad_format = follow_stream_limited(&pcap, 1, &toolbox, "hex", 1024, 30);
        assert_eq!(bad_format["ok"], false);
        assert!(bad_format["text"].as_str().unwrap().contains("format 仅支持"));

        let bad_frame = follow_stream_limited(&pcap, 0, &toolbox, "ascii", 1024, 30);
        assert_eq!(bad_frame["ok"], false);
        assert_eq!(bad_frame["text"], "帧号无效");

        let missing_pcap = follow_stream_limited(
            &dir.path().join("missing.pcap").to_string_lossy(),
            1,
            &toolbox,
            "ascii",
            1024,
            30,
        );
        assert_eq!(missing_pcap["ok"], false);
        assert!(missing_pcap["text"].as_str().unwrap().contains("抓包文件不存在"));
    }

    #[test]
    fn decode_text_with_mode_supports_explicit_modes_and_errors() {
        use base64::Engine;
        use std::io::Write;

        let base64_input = base64::engine::general_purpose::STANDARD.encode("flag{mode_base64}");
        let decoded = decode_text_with_mode(&base64_input, Some("base64")).unwrap();
        assert_eq!(decoded["ok"], true);
        assert_eq!(decoded["candidates"].as_array().unwrap().len(), 1);
        assert_eq!(decoded["candidates"][0]["label"], "Base64");
        assert!(decoded["candidates"][0]["value"]
            .as_str()
            .unwrap()
            .contains("flag{mode_base64}"));
        assert!(decoded["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag == "flag{mode_base64}"));

        let hex_input = hex::encode("flag{mode_hex}");
        let decoded = decode_text_with_mode(&hex_input, Some("HEX")).unwrap();
        assert_eq!(decoded["candidates"][0]["label"], "Hex");
        assert!(decoded["candidates"][0]["value"]
            .as_str()
            .unwrap()
            .contains("flag{mode_hex}"));

        let decoded = decode_text_with_mode("flag%7Bmode_url%7D", Some("url")).unwrap();
        assert_eq!(decoded["candidates"][0]["label"], "URL");
        assert!(decoded["candidates"][0]["value"]
            .as_str()
            .unwrap()
            .contains("flag{mode_url}"));

        let decoded = decode_text_with_mode("synt{zbqr_ebg13}", Some("rot13")).unwrap();
        assert_eq!(decoded["candidates"][0]["label"], "ROT13");
        assert!(decoded["candidates"][0]["value"]
            .as_str()
            .unwrap()
            .contains("flag{mode_rot13}"));

        let decoded = decode_text_with_mode("MZXW6YTBOI======", Some("base32")).unwrap();
        assert_eq!(decoded["candidates"][0]["label"], "Base32");
        assert_eq!(decoded["candidates"][0]["value"], "foobar");

        let decoded = decode_text_with_mode("\u{ba}\u{c3}", Some("gbk")).unwrap();
        assert_eq!(decoded["candidates"][0]["label"], "GBK");
        assert_eq!(decoded["candidates"][0]["value"], "好");

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"flag{mode_gzip}").unwrap();
        let gzip_b64 = base64::engine::general_purpose::STANDARD.encode(gz.finish().unwrap());
        let decoded = decode_text_with_mode(&gzip_b64, Some("gzip")).unwrap();
        assert_eq!(decoded["candidates"][0]["label"], "Gzip");
        assert!(decoded["candidates"][0]["value"]
            .as_str()
            .unwrap()
            .contains("flag{mode_gzip}"));

        let mut zl = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zl.write_all(b"flag{mode_zlib}").unwrap();
        let zlib_b64 = base64::engine::general_purpose::STANDARD.encode(zl.finish().unwrap());
        let decoded = decode_text_with_mode(&zlib_b64, Some("zlib")).unwrap();
        assert_eq!(decoded["candidates"][0]["label"], "Zlib");
        assert!(decoded["candidates"][0]["value"]
            .as_str()
            .unwrap()
            .contains("flag{mode_zlib}"));

        let auto = decode_text_with_mode("ZmxhZ3ttb2RlX2F1dG99", None).unwrap();
        assert_eq!(auto, decode_text("ZmxhZ3ttb2RlX2F1dG99"));
        let explicit_auto = decode_text_with_mode("ZmxhZ3ttb2RlX2F1dG99", Some("auto")).unwrap();
        assert_eq!(explicit_auto, auto);
        let empty_mode = decode_text_with_mode("ZmxhZ3ttb2RlX2F1dG99", Some("  ")).unwrap();
        assert_eq!(empty_mode, auto);

        for (input, mode, needle) in [
            ("zz", "hex", "Hex 解码失败"),
            ("hello", "base64", "Base64 解码失败"),
            ("plain", "url", "URL 解码失败"),
            ("12345", "rot13", "ROT13 解码失败"),
            ("Zm9v", "gzip", "Gzip 解码失败"),
            ("Zm9v", "zlib", "Zlib 解码失败"),
        ] {
            let error = decode_text_with_mode(input, Some(mode)).unwrap_err();
            assert!(
                error.contains(needle) && error.contains("解码失败"),
                "{mode}: {error}"
            );
        }
        let error = decode_text_with_mode("Zm9v", Some("rot47")).unwrap_err();
        assert!(error.contains("不支持的 mode: rot47"), "{error}");
        let huge = "a".repeat(DECODE_MAX_BYTES + 1);
        assert!(decode_text_exceeds_limit(&huge));
        assert!(!decode_text_exceeds_limit(&"a".repeat(DECODE_MAX_BYTES)));
        assert_eq!(decode_text_with_mode(&huge, None).unwrap_err(), "文本过长（上限 2 MiB）");
    }

    #[test]
    fn job_log_page_filters_paginates_and_tracks_cursors() {
        use fnet_core::logger::LogSink;

        let log = JobLog::new("job123", 100);
        log.debug("调试：中文 debug");
        log.info("Info 用户 Alice 登录");
        log.warn("警告 Warn 登录失败");
        log.error("错误 ERROR 数据库失败");
        log.info("第二条 Info 信息");
        log.good("成功 Good 完成");

        let all = job_log_page(&log, &JobLogQuery::default());
        assert_eq!(all.records.len(), 6);
        assert_eq!(all.log_total, 6);
        assert_eq!(all.matched, 6);
        assert_eq!(all.log_seq, 6);
        assert_eq!(all.next_cursor, 6);
        assert!(!all.has_more);
        assert_eq!(
            all.records.iter().map(|record| record.seq).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5, 6]
        );

        let errors = job_log_page(
            &log,
            &JobLogQuery {
                since: 0,
                limit: Some(10),
                level: Some("ERROR"),
                query: None,
            },
        );
        assert_eq!(errors.records.len(), 1);
        assert_eq!(errors.records[0].seq, 4);
        assert_eq!(errors.matched, 1);
        assert!(!errors.has_more);

        let queried = job_log_page(
            &log,
            &JobLogQuery {
                since: 0,
                limit: None,
                level: None,
                query: Some("info"),
            },
        );
        assert_eq!(
            queried
                .records
                .iter()
                .map(|record| record.seq)
                .collect::<Vec<_>>(),
            vec![2, 5]
        );
        let chinese = job_log_page(
            &log,
            &JobLogQuery {
                since: 0,
                limit: None,
                level: None,
                query: Some("数据库"),
            },
        );
        assert_eq!(chinese.records.len(), 1);
        assert_eq!(chinese.records[0].seq, 4);

        let first = job_log_page(
            &log,
            &JobLogQuery {
                since: 0,
                limit: Some(2),
                level: None,
                query: None,
            },
        );
        assert_eq!(
            first.records.iter().map(|record| record.seq).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(first.matched, 6);
        assert!(first.has_more);
        assert_eq!(first.next_cursor, 2);
        let second = job_log_page(
            &log,
            &JobLogQuery {
                since: first.next_cursor,
                limit: Some(2),
                level: None,
                query: None,
            },
        );
        assert_eq!(
            second.records.iter().map(|record| record.seq).collect::<Vec<_>>(),
            vec![3, 4]
        );
        assert!(second.has_more);
        assert_eq!(second.next_cursor, 4);
        let tail = job_log_page(
            &log,
            &JobLogQuery {
                since: second.next_cursor,
                limit: Some(2),
                level: None,
                query: None,
            },
        );
        assert_eq!(
            tail.records.iter().map(|record| record.seq).collect::<Vec<_>>(),
            vec![5, 6]
        );
        assert!(!tail.has_more);
        assert_eq!(tail.next_cursor, 6);

        let filtered_page = job_log_page(
            &log,
            &JobLogQuery {
                since: 0,
                limit: Some(1),
                level: Some("info"),
                query: Some("info"),
            },
        );
        assert_eq!(filtered_page.records.len(), 1);
        assert_eq!(filtered_page.records[0].seq, 2);
        assert_eq!(filtered_page.matched, 2);
        assert!(filtered_page.has_more);
        assert_eq!(filtered_page.next_cursor, 2);
        let filtered_tail = job_log_page(
            &log,
            &JobLogQuery {
                since: filtered_page.next_cursor,
                limit: Some(1),
                level: Some("info"),
                query: Some("info"),
            },
        );
        assert_eq!(filtered_tail.records.len(), 1);
        assert_eq!(filtered_tail.records[0].seq, 5);
        assert!(!filtered_tail.has_more);
        assert_eq!(filtered_tail.next_cursor, 6);

        let none = job_log_page(
            &log,
            &JobLogQuery {
                since: 0,
                limit: None,
                level: None,
                query: Some("不存在"),
            },
        );
        assert!(none.records.is_empty());
        assert_eq!(none.matched, 0);
        assert!(!none.has_more);
        assert_eq!(none.next_cursor, 6);

        let beyond = job_log_page(
            &log,
            &JobLogQuery {
                since: 99,
                limit: None,
                level: None,
                query: None,
            },
        );
        assert!(beyond.records.is_empty());
        assert_eq!(beyond.next_cursor, 99);

        let slice = job_log_slice(
            &log.records(),
            &JobLogQuery {
                since: 2,
                limit: Some(2),
                level: Some("info"),
                query: Some("INFO"),
            },
        );
        assert_eq!(
            slice.records.iter().map(|record| record.seq).collect::<Vec<_>>(),
            vec![5]
        );
        assert_eq!(slice.log_seq, 6);
        assert_eq!(slice.log_total, 6);
        assert!(!slice.has_more);
        assert_eq!(slice.next_cursor, 6);
    }

    #[test]
    fn artifact_path_validation_and_content_encoding() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("out");
        fs::create_dir_all(output.join("sub")).unwrap();
        let text_bytes = "中文 flag\n".as_bytes().to_vec();
        fs::write(output.join("flag.txt"), &text_bytes).unwrap();
        fs::write(output.join("bin.dat"), [0xffu8, 0x00, 0x01]).unwrap();
        fs::write(output.join("empty.txt"), b"").unwrap();
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, "outside").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, output.join("link.txt")).unwrap();

        assert!(validate_artifact_relative_path("flag.txt").is_ok());
        assert!(validate_artifact_relative_path("sub/a.txt").is_ok());
        for bad in [
            "",
            "   ",
            "../outside.txt",
            "sub/../flag.txt",
            "./flag.txt",
            "/etc/passwd",
            "a\0b",
        ] {
            assert!(validate_artifact_relative_path(bad).is_err(), "{bad}");
        }

        assert_eq!(
            resolve_artifact_path(&output, "flag.txt").unwrap(),
            output.join("flag.txt").canonicalize().unwrap()
        );
        // Mirrors /api/download: `..` that resolves inside the output stays valid.
        assert_eq!(
            resolve_artifact_path(&output, "sub/../flag.txt").unwrap(),
            output.join("flag.txt").canonicalize().unwrap()
        );
        assert_eq!(
            resolve_artifact_path(&output, "missing.txt").unwrap_err(),
            ArtifactPathError::NotFound
        );
        assert_eq!(
            resolve_artifact_path(&output, "sub").unwrap_err(),
            ArtifactPathError::NotFound
        );
        #[cfg(unix)]
        assert_eq!(
            resolve_artifact_path(&output, "link.txt").unwrap_err(),
            ArtifactPathError::Invalid
        );
        assert_eq!(
            resolve_artifact_path(&dir.path().join("nope"), "flag.txt").unwrap_err(),
            ArtifactPathError::MissingDir
        );

        let text = read_artifact_content(&output.join("flag.txt"), "auto", 1024).unwrap();
        assert_eq!(text.encoding, "text");
        assert_eq!(text.content, "中文 flag\n");
        assert_eq!(text.bytes, text_bytes.len());
        assert_eq!(text.size, text_bytes.len() as u64);
        assert!(!text.truncated);

        let empty = read_artifact_content(&output.join("empty.txt"), "auto", 1024).unwrap();
        assert_eq!(empty.encoding, "text");
        assert_eq!(empty.content, "");
        assert!(!empty.truncated);

        let binary = read_artifact_content(&output.join("bin.dat"), "auto", 1024).unwrap();
        assert_eq!(binary.encoding, "base64");
        assert_eq!(binary.content, "/wAB");
        assert_eq!(binary.bytes, 3);
        assert!(!binary.truncated);
        assert!(matches!(
            read_artifact_content(&output.join("bin.dat"), "text", 1024),
            Err(ArtifactContentError::NotText)
        ));

        // UTF-8 boundary truncation for text.
        let cut_one = read_artifact_content(&output.join("flag.txt"), "text", 1).unwrap();
        assert_eq!(cut_one.encoding, "text");
        assert_eq!(cut_one.content, "");
        assert_eq!(cut_one.bytes, 0);
        assert!(cut_one.truncated);
        let cut_four = read_artifact_content(&output.join("flag.txt"), "text", 4).unwrap();
        assert_eq!(cut_four.content, "中");
        assert_eq!(cut_four.bytes, 3);
        assert!(cut_four.truncated);

        // Base64 truncation cuts raw bytes.
        let cut_b64 = read_artifact_content(&output.join("bin.dat"), "base64", 2).unwrap();
        assert_eq!(cut_b64.encoding, "base64");
        assert_eq!(cut_b64.content, "/wA=");
        assert_eq!(cut_b64.bytes, 2);
        assert!(cut_b64.truncated);

        // Invalid UTF-8 in a fully read file stays base64 even with auto.
        fs::write(output.join("broken.txt"), [0xe4u8, 0xb8]).unwrap();
        let broken = read_artifact_content(&output.join("broken.txt"), "auto", 1024).unwrap();
        assert_eq!(broken.encoding, "base64");
        assert!(matches!(
            read_artifact_content(&output.join("broken.txt"), "text", 1024),
            Err(ArtifactContentError::NotText)
        ));

        assert!(is_printable_text("中文\n\t\r"));
        assert!(!is_printable_text("nul\0byte"));
        assert!(!is_printable_text("esc\x1b[0m"));
    }
}
