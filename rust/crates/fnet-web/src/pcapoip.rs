//! PCAP-over-IP: TCP listener that receives pcap/pcapng byte streams and
//! submits one analysis job per connection (mirrors ``fnet/pcapoip.py``).

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use chrono::Local;
use fnet_core::config::Config;
use fnet_core::job::{Job, JobManager};
use fnet_core::paths;
use parking_lot::Mutex;
use rand::RngCore;
use serde_json::{Map, Value};

use crate::output::errln;

pub const PCAP_HEADER_LEN: usize = 24;
pub const PCAPNG_HEADER_LEN: usize = 28;
pub const DEFAULT_MAX_BYTES: usize = 512 * 1024 * 1024;

/// Return the stream format for a 4-byte magic, or ``None`` if unknown.
pub fn detect_magic(head: &[u8]) -> Option<&'static str> {
    if head.len() < 4 {
        return None;
    }
    match &head[..4] {
        b"\xd4\xc3\xb2\xa1" | b"\xa1\xb2\xc3\xd4" => Some("pcap"),
        b"\x4d\x3c\xb2\xa1" | b"\xa1\xb2\x3c\x4d" => Some("pcap-ns"),
        b"\x0a\x0d\x0d\x0a" => Some("pcapng"),
        _ => None,
    }
}

/// Incremental stream parser: buffers bytes until EOF and validates the
/// global header magic / minimum length.
pub struct PcapStreamParser {
    max_bytes: usize,
    buf: Vec<u8>,
    magic_checked: bool,
    broken: Option<String>,
    pub kind: String,
}

impl PcapStreamParser {
    pub fn new(max_bytes: usize) -> Self {
        PcapStreamParser {
            max_bytes: max_bytes.max(4),
            buf: Vec::new(),
            magic_checked: false,
            broken: None,
            kind: String::new(),
        }
    }

    pub fn broken(&self) -> Option<&str> {
        self.broken.as_deref()
    }

    pub fn size(&self) -> usize {
        self.buf.len()
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<(), String> {
        if let Some(message) = &self.broken {
            return Err(message.clone());
        }
        if data.is_empty() {
            return Ok(());
        }
        if self.buf.len() + data.len() > self.max_bytes {
            let message = format!("数据流超过大小上限 {} 字节", self.max_bytes);
            self.broken = Some(message.clone());
            return Err(message);
        }
        self.buf.extend_from_slice(data);
        if !self.magic_checked {
            if self.buf.len() < 4 {
                return Ok(());
            }
            match detect_magic(&self.buf[..4]) {
                Some(kind) => {
                    self.kind = kind.to_string();
                    self.magic_checked = true;
                }
                None => {
                    let head: String = self.buf[..self.buf.len().min(8)]
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect();
                    let message =
                        format!("不是有效的 pcap/pcapng 数据流（魔数不识别: {head}）");
                    self.broken = Some(message.clone());
                    return Err(message);
                }
            }
        }
        Ok(())
    }

    pub fn finish(&mut self) -> Result<Vec<u8>, String> {
        if let Some(message) = &self.broken {
            return Err(message.clone());
        }
        if !self.magic_checked {
            let message = "数据流太短，缺少 pcap/pcapng 全局头".to_string();
            self.broken = Some(message.clone());
            return Err(message);
        }
        let minimum = if self.kind == "pcapng" {
            PCAPNG_HEADER_LEN
        } else {
            PCAP_HEADER_LEN
        };
        if self.buf.len() < minimum {
            let message = format!(
                "数据流不完整：只有 {} 字节，不足 {} 全局头所需的 {} 字节",
                self.buf.len(),
                self.kind,
                minimum
            );
            self.broken = Some(message.clone());
            return Err(message);
        }
        Ok(self.buf.clone())
    }
}

fn random_hex(bytes: usize) -> String {
    let mut data = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut data);
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Streaming receiver that writes pcap bytes directly to a temporary file
/// after validating the 4-byte magic, keeping memory bounded for large streams.
pub struct PcapFileSink {
    max_bytes: usize,
    directory: PathBuf,
    temp: Option<PathBuf>,
    file: Option<fs::File>,
    head: Vec<u8>,
    magic_checked: bool,
    broken: Option<String>,
    written: usize,
    pub kind: String,
}

impl PcapFileSink {
    pub fn new(directory: PathBuf, max_bytes: usize) -> Self {
        PcapFileSink {
            max_bytes: max_bytes.max(4),
            directory,
            temp: None,
            file: None,
            head: Vec::with_capacity(4),
            magic_checked: false,
            broken: None,
            written: 0,
            kind: String::new(),
        }
    }

    pub fn size(&self) -> usize {
        self.written
    }

    pub fn broken(&self) -> Option<&str> {
        self.broken.as_deref()
    }

    fn cleanup(&mut self) {
        self.file = None;
        if let Some(path) = self.temp.take() {
            let _ = fs::remove_file(path);
        }
    }

    fn fail(&mut self, message: String) -> String {
        self.broken = Some(message.clone());
        self.cleanup();
        message
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<(), String> {
        if let Some(message) = &self.broken {
            return Err(message.clone());
        }
        if data.is_empty() {
            return Ok(());
        }
        if self.written + data.len() > self.max_bytes {
            let message = format!("数据流超过大小上限 {} 字节", self.max_bytes);
            return Err(self.fail(message));
        }
        if !self.magic_checked {
            let need = 4 - self.head.len();
            let take = need.min(data.len());
            self.head.extend_from_slice(&data[..take]);
            if self.head.len() < 4 {
                self.written += data.len();
                return Ok(());
            }
            match detect_magic(&self.head[..4]) {
                Some(kind) => {
                    self.kind = kind.to_string();
                    self.magic_checked = true;
                }
                None => {
                    let head: String = self.head[..4]
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect();
                    let message = format!("不是有效的 pcap/pcapng 数据流（魔数不识别: {head}）");
                    return Err(self.fail(message));
                }
            }
            let temp = self.directory.join(format!("pcapoip-{}.part", random_hex(8)));
            let mut file = match fs::File::create(&temp) {
                Ok(file) => file,
                Err(err) => {
                    let _ = fs::remove_file(&temp);
                    let message = format!("临时文件创建失败: {err}");
                    return Err(self.fail(message));
                }
            };
            if let Err(err) = file.write_all(&self.head) {
                let _ = fs::remove_file(&temp);
                let message = format!("数据流写入失败: {err}");
                return Err(self.fail(message));
            }
            self.temp = Some(temp);
            self.file = Some(file);
            self.written += data.len();
            if take < data.len() {
                if let Some(file) = self.file.as_mut() {
                    if let Err(err) = file.write_all(&data[take..]) {
                        let message = format!("数据流写入失败: {err}");
                        return Err(self.fail(message));
                    }
                }
            }
            return Ok(());
        }
        self.written += data.len();
        if let Some(file) = self.file.as_mut() {
            if let Err(err) = file.write_all(data) {
                let message = format!("数据流写入失败: {err}");
                return Err(self.fail(message));
            }
        }
        Ok(())
    }

    pub fn finish(&mut self) -> Result<PathBuf, String> {
        if let Some(message) = &self.broken {
            return Err(message.clone());
        }
        if !self.magic_checked {
            let message = "数据流太短，缺少 pcap/pcapng 全局头".to_string();
            return Err(self.fail(message));
        }
        let minimum = if self.kind == "pcapng" {
            PCAPNG_HEADER_LEN
        } else {
            PCAP_HEADER_LEN
        };
        if self.written < minimum {
            let message = format!(
                "数据流不完整：只有 {} 字节，不足 {} 全局头所需的 {} 字节",
                self.written, self.kind, minimum
            );
            return Err(self.fail(message));
        }
        if let Some(file) = self.file.as_mut() {
            if let Err(err) = file.flush() {
                let message = format!("数据流写入失败: {err}");
                return Err(self.fail(message));
            }
        }
        self.file = None;
        self.temp
            .take()
            .ok_or_else(|| "数据流未落盘".to_string())
    }
}

impl Drop for PcapFileSink {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn handle_connection(
    mut stream: TcpStream,
    peer: String,
    jobs: JobManager,
    features: Vec<String>,
    params: Map<String, Value>,
    shards: u32,
    created: Arc<Mutex<Vec<Arc<Mutex<Job>>>>>,
) {
    if let Err(err) = stream.set_read_timeout(Some(Duration::from_secs(600))) {
        errln!("PCAP-over-IP 设置读取超时失败 ({peer}): {err}");
    }
    let directory = paths::cache_dir().join("pcap-over-ip");
    if let Err(err) = fs::create_dir_all(&directory) {
        errln!("PCAP-over-IP 落盘失败 ({peer}): {err}");
        return;
    }
    let mut sink = PcapFileSink::new(directory.clone(), DEFAULT_MAX_BYTES);
    let mut buffer = [0u8; 65536];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                if let Err(err) = sink.feed(&buffer[..count]) {
                    errln!("PCAP-over-IP 接收失败 ({peer}): {err}");
                    return;
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                errln!(
                    "PCAP-over-IP 接收失败 ({peer}): 接收超时（已收 {} 字节）",
                    sink.size()
                );
                return;
            }
            Err(err) => {
                errln!("PCAP-over-IP 接收失败 ({peer}): {err}");
                return;
            }
        }
    }
    let temp = match sink.finish() {
        Ok(path) => path,
        Err(err) => {
            errln!("PCAP-over-IP 数据无效 ({peer}): {err}");
            return;
        }
    };
    let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let suffix = if sink.kind == "pcapng" {
        ".pcapng"
    } else {
        ".pcap"
    };
    let target = directory.join(format!(
        "pcapoip-{stamp}-{}{suffix}",
        random_hex(3)
    ));
    if let Err(err) = fs::rename(&temp, &target) {
        let _ = fs::remove_file(&temp);
        errln!("PCAP-over-IP 落盘失败 ({peer}): {err}");
        return;
    }
    errln!(
        "[+] PCAP-over-IP 已保存: {}（{} 字节，{}）",
        target.display(),
        sink.size(),
        sink.kind
    );
    let resolved = target
        .canonicalize()
        .unwrap_or_else(|_| target.clone())
        .to_string_lossy()
        .to_string();
    match jobs.submit(&resolved, &features, params, shards) {
        Ok(job) => {
            let (id, name) = {
                let guard = job.lock();
                (guard.id.clone(), guard.pcap_name())
            };
            errln!("[+] PCAP-over-IP 任务已创建: {id} | {name}");
            created.lock().push(job);
        }
        Err(err) => {
            errln!("PCAP-over-IP 任务创建失败: {err}");
        }
    }
}

/// Blocking listener used by ``fnet --pcap-over-ip PORT``.
#[allow(clippy::too_many_arguments)]
pub fn run_server(
    config: &Config,
    jobs: JobManager,
    port: i64,
    host: Option<String>,
    features: Vec<String>,
    params: Map<String, Value>,
    shards: u32,
    stop: impl Fn() -> bool,
) -> i32 {
    let host = host
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            let configured = config.get("host", "config", "");
            if configured.trim().is_empty() {
                None
            } else {
                Some(configured)
            }
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());
    if !(0..=65535).contains(&port) {
        errln!("无法在 {host}:{port} 启动 PCAP-over-IP 监听: 端口超出范围");
        return 1;
    }
    let listener = match TcpListener::bind((host.as_str(), port as u16)) {
        Ok(listener) => listener,
        Err(err) => {
            errln!("无法在 {host}:{port} 启动 PCAP-over-IP 监听: {err}");
            return 1;
        }
    };
    let actual_port = listener
        .local_addr()
        .map(|addr| addr.port())
        .unwrap_or(port as u16);
    if let Err(err) = listener.set_nonblocking(true) {
        errln!("无法在 {host}:{port} 启动 PCAP-over-IP 监听: {err}");
        return 1;
    }
    errln!(
        "PCAP-over-IP 监听 {host}:{actual_port}（如需监听其他地址: fnet --host 0.0.0.0 --pcap-over-ip PORT）"
    );
    errln!(
        "收到 pcap 后自动分析 {} 个功能；Ctrl+C 退出",
        features.len()
    );
    let created: Arc<Mutex<Vec<Arc<Mutex<Job>>>>> = Arc::new(Mutex::new(Vec::new()));
    while !stop() {
        match listener.accept() {
            Ok((stream, addr)) => {
                let peer = format!("{}:{}", addr.ip(), addr.port());
                let jobs = jobs.clone();
                let features = features.clone();
                let params = params.clone();
                let created = created.clone();
                let spawned = thread::Builder::new()
                    .name("fnet-pcapoip-conn".into())
                    .spawn(move || {
                        handle_connection(stream, peer, jobs, features, params, shards, created);
                    });
                if let Err(err) = spawned {
                    errln!("PCAP-over-IP 接收线程创建失败: {err}");
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::ConnectionReset
                ) => {}
            Err(err) => {
                errln!("PCAP-over-IP 接收失败: {err}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    let jobs_snapshot = created.lock().clone();
    for job in &jobs_snapshot {
        let guard = job.lock();
        let state = if guard.status == "paused" || guard.status == "interrupted" {
            format!(
                "{}（已完成 {}/{}）",
                guard.status,
                guard.completed.len(),
                guard.features.len()
            )
        } else {
            guard.status.clone()
        };
        errln!(
            "任务 {}: {state} | 输出目录: {}",
            guard.id,
            guard.output_dir.display()
        );
    }
    if !jobs_snapshot.is_empty() {
        errln!("未完成的任务可用 fnet --resume <job-id> 继续");
    }
    0
}

/// Used by tests to keep an explicit stop flag around.
pub fn stop_flag() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

pub fn flag_is_set(flag: &AtomicBool) -> bool {
    flag.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_pcap() -> Vec<u8> {
        let mut data = vec![0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00];
        data.extend_from_slice(&[0u8; 8]);
        data.extend_from_slice(&[0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);
        let frame = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00GET /flag HTTP/1.1\r\nHost: example.test\r\n\r\n";
        data.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        data.extend_from_slice(&123_456u32.to_le_bytes());
        data.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        data.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        data.extend_from_slice(frame);
        data
    }

    fn minimal_pcapng() -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&0x0A0D0D0Au32.to_le_bytes());
        data.extend_from_slice(&28u32.to_le_bytes());
        data.extend_from_slice(&0x1A2B3C4Du32.to_le_bytes());
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
        data.extend_from_slice(&[0u8; 4]);
        data.extend_from_slice(&28u32.to_le_bytes());
        data
    }

    #[test]
    fn file_sink_streams_to_disk_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let data = minimal_pcap();
        let mut sink = PcapFileSink::new(dir.path().to_path_buf(), DEFAULT_MAX_BYTES);
        for chunk in data.chunks(3) {
            sink.feed(chunk).unwrap();
        }
        assert_eq!(sink.kind, "pcap");
        assert_eq!(sink.size(), data.len());
        let path = sink.finish().unwrap();
        assert_eq!(path.parent(), Some(dir.path()));
        assert_eq!(fs::read(&path).unwrap(), data);
        assert!(path.exists(), "finished file is owned by caller");
        fs::remove_file(&path).unwrap();

        let mut sink = PcapFileSink::new(dir.path().to_path_buf(), 16);
        let err = sink.feed(&[0u8; 32]).unwrap_err();
        assert!(err.contains("大小上限"), "{err}");
        assert!(sink.broken().unwrap().contains("大小上限"));

        let mut sink = PcapFileSink::new(dir.path().to_path_buf(), DEFAULT_MAX_BYTES);
        assert!(sink.feed(b"NOPE-GARBAGE").is_err());
        assert!(sink.broken().unwrap().contains("魔数"));

        let mut sink = PcapFileSink::new(dir.path().to_path_buf(), DEFAULT_MAX_BYTES);
        sink.feed(&data[..12]).unwrap();
        assert!(sink.finish().is_err());
        drop(sink);
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".part"))
            .collect();
        assert!(leftovers.is_empty(), "truncated streams must clean temp files");
    }

    #[test]
    fn detect_magic_variants() {
        assert_eq!(detect_magic(b"\xd4\xc3\xb2\xa1"), Some("pcap"));
        assert_eq!(detect_magic(b"\xa1\xb2\xc3\xd4"), Some("pcap"));
        assert_eq!(detect_magic(b"\x4d\x3c\xb2\xa1"), Some("pcap-ns"));
        assert_eq!(detect_magic(b"\xa1\xb2\x3c\x4d"), Some("pcap-ns"));
        assert_eq!(detect_magic(b"\x0a\x0d\x0d\x0a"), Some("pcapng"));
        assert_eq!(detect_magic(b"NOPE"), None);
        assert_eq!(detect_magic(b"NO"), None);
        assert_eq!(detect_magic(b""), None);
    }

    #[test]
    fn parser_full_and_split_feeds() {
        let data = minimal_pcap();
        let mut parser = PcapStreamParser::new(DEFAULT_MAX_BYTES);
        parser.feed(&data).unwrap();
        assert_eq!(parser.kind, "pcap");
        assert_eq!(parser.finish().unwrap(), data);

        let mut parser = PcapStreamParser::new(DEFAULT_MAX_BYTES);
        for chunk in data.chunks(7) {
            parser.feed(chunk).unwrap();
        }
        assert_eq!(parser.finish().unwrap(), data);

        let mut parser = PcapStreamParser::new(DEFAULT_MAX_BYTES);
        for byte in &data {
            parser.feed(&[*byte]).unwrap();
        }
        assert_eq!(parser.finish().unwrap(), data);

        let ng = minimal_pcapng();
        let mut parser = PcapStreamParser::new(DEFAULT_MAX_BYTES);
        parser.feed(&ng).unwrap();
        assert_eq!(parser.kind, "pcapng");
        assert_eq!(parser.finish().unwrap(), ng);
    }

    #[test]
    fn parser_rejects_bad_magic_and_truncated_streams() {
        let mut parser = PcapStreamParser::new(DEFAULT_MAX_BYTES);
        let err = parser.feed(b"NOT A PCAP AT ALL").unwrap_err();
        assert!(err.contains("魔数"), "{err}");
        assert!(parser.broken().unwrap().contains("魔数"));
        assert!(parser.feed(b"more garbage").is_err());
        assert!(parser.finish().is_err());

        let mut parser = PcapStreamParser::new(DEFAULT_MAX_BYTES);
        parser.feed(b"\xd4\xc3").unwrap();
        assert!(parser.finish().is_err());

        let header = minimal_pcap();
        let mut parser = PcapStreamParser::new(DEFAULT_MAX_BYTES);
        parser.feed(&header[..PCAP_HEADER_LEN - 6]).unwrap();
        let err = parser.finish().unwrap_err();
        assert!(err.contains("不完整"), "{err}");
        assert!(parser.broken().unwrap().contains("不完整"));

        let ng = minimal_pcapng();
        let mut parser = PcapStreamParser::new(DEFAULT_MAX_BYTES);
        parser.feed(&ng[..PCAPNG_HEADER_LEN - 4]).unwrap();
        assert!(parser.finish().is_err());

        let mut parser = PcapStreamParser::new(DEFAULT_MAX_BYTES);
        parser.feed(b"").unwrap();
        assert!(parser.finish().is_err());

        let mut parser = PcapStreamParser::new(16);
        assert!(parser.feed(&[0u8; 32]).is_err());
        assert!(parser.broken().unwrap().contains("大小上限"));
    }
}
