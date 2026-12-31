//! PCAP-over-IP: TCP listener that receives pcap/pcapng byte streams and
//! submits one analysis job per connection (mirrors ``fnet/pcapoip.py``).

use std::fs;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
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

fn handle_connection(
    mut stream: TcpStream,
    peer: String,
    jobs: JobManager,
    features: Vec<String>,
    params: Map<String, Value>,
    shards: u32,
    created: Arc<Mutex<Vec<Arc<Mutex<Job>>>>>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(600)));
    let mut parser = PcapStreamParser::new(DEFAULT_MAX_BYTES);
    let mut buffer = [0u8; 65536];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                if let Err(err) = parser.feed(&buffer[..count]) {
                    eprintln!("PCAP-over-IP 接收失败 ({peer}): {err}");
                    return;
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                eprintln!(
                    "PCAP-over-IP 接收失败 ({peer}): 接收超时（已收 {} 字节）",
                    parser.size()
                );
                return;
            }
            Err(err) => {
                eprintln!("PCAP-over-IP 接收失败 ({peer}): {err}");
                return;
            }
        }
    }
    let data = match parser.finish() {
        Ok(data) => data,
        Err(err) => {
            eprintln!("PCAP-over-IP 数据无效 ({peer}): {err}");
            return;
        }
    };
    let directory = paths::cache_dir().join("pcap-over-ip");
    if let Err(err) = fs::create_dir_all(&directory) {
        eprintln!("PCAP-over-IP 落盘失败 ({peer}): {err}");
        return;
    }
    let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let suffix = if parser.kind == "pcapng" {
        ".pcapng"
    } else {
        ".pcap"
    };
    let target = directory.join(format!(
        "pcapoip-{stamp}-{}{suffix}",
        random_hex(3)
    ));
    if let Err(err) = fs::write(&target, &data) {
        eprintln!("PCAP-over-IP 落盘失败 ({peer}): {err}");
        return;
    }
    eprintln!(
        "[+] PCAP-over-IP 已保存: {}（{} 字节，{}）",
        target.display(),
        data.len(),
        parser.kind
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
            eprintln!("[+] PCAP-over-IP 任务已创建: {id} | {name}");
            created.lock().push(job);
        }
        Err(err) => {
            eprintln!("PCAP-over-IP 任务创建失败: {err}");
        }
    }
}

/// Blocking listener used by ``fnet-rs --pcap-over-ip PORT``.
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
        eprintln!("无法在 {host}:{port} 启动 PCAP-over-IP 监听: 端口超出范围");
        return 1;
    }
    let listener = match TcpListener::bind((host.as_str(), port as u16)) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("无法在 {host}:{port} 启动 PCAP-over-IP 监听: {err}");
            return 1;
        }
    };
    let actual_port = listener
        .local_addr()
        .map(|addr| addr.port())
        .unwrap_or(port as u16);
    if let Err(err) = listener.set_nonblocking(true) {
        eprintln!("无法在 {host}:{port} 启动 PCAP-over-IP 监听: {err}");
        return 1;
    }
    eprintln!(
        "PCAP-over-IP 监听 {host}:{actual_port}（如需监听其他地址: fnet --host 0.0.0.0 --pcap-over-ip PORT）"
    );
    eprintln!(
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
                thread::spawn(move || {
                    handle_connection(stream, peer, jobs, features, params, shards, created);
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(_) => break,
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
        eprintln!(
            "任务 {}: {state} | 输出目录: {}",
            guard.id,
            guard.output_dir.display()
        );
    }
    if !jobs_snapshot.is_empty() {
        eprintln!("未完成的任务可用 fnet --resume <job-id> 继续");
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
