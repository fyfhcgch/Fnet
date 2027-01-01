//! Hashcat and local NetNTLMv2 cracking services behind ``/api/crack`` and
//! ``/api/ntlmcrack`` (mirrors ``fnet/crack.py`` and
//! ``fnet/ntlmcrack_service.py``).

use std::collections::HashMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use fnet_core::config::Config;
use fnet_core::job::JobManager;
use fnet_core::paths;
use fnet_core::tshark::{self, ToolBox};
use md5::{Digest, Md5};
use parking_lot::Mutex;
use rand::RngCore;
use regex::Regex;
use serde_json::{json, Value};

fn random_id(len: usize) -> String {
    let mut bytes = vec![0u8; (len + 1) / 2];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)[..len].to_string()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let cleaned: String = text
        .chars()
        .filter(|ch| ch.is_ascii_hexdigit())
        .collect();
    if cleaned.len() % 2 != 0 {
        return None;
    }
    (0..cleaned.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&cleaned[index..index + 2], 16).ok())
        .collect()
}

// ---------------------------------------------------------------------------
// MD4 / HMAC-MD5 (for local NetNTLMv2 verification)
// ---------------------------------------------------------------------------

fn md4(data: &[u8]) -> [u8; 16] {
    fn f(x: u32, y: u32, z: u32) -> u32 {
        (x & y) | (!x & z)
    }
    fn g(x: u32, y: u32, z: u32) -> u32 {
        (x & y) | (x & z) | (y & z)
    }
    fn h(x: u32, y: u32, z: u32) -> u32 {
        x ^ y ^ z
    }
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_le_bytes());
    let mut a: u32 = 0x6745_2301;
    let mut b: u32 = 0xefcd_ab89;
    let mut c: u32 = 0x98ba_dcfe;
    let mut d: u32 = 0x1032_5476;
    let s1 = [3u32, 7, 11, 19];
    let s2 = [3u32, 5, 9, 13];
    let s3 = [3u32, 9, 11, 15];
    let order3 = [0usize, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
    for chunk in message.chunks(64) {
        let mut x = [0u32; 16];
        for (index, word) in x.iter_mut().enumerate() {
            let start = index * 4;
            *word = u32::from_le_bytes([
                chunk[start],
                chunk[start + 1],
                chunk[start + 2],
                chunk[start + 3],
            ]);
        }
        let (aa, bb, cc, dd) = (a, b, c, d);
        for i in 0..16 {
            let k = i;
            let s = s1[i % 4];
            let value = a.wrapping_add(f(b, c, d)).wrapping_add(x[k]);
            a = d;
            d = c;
            c = b;
            b = value.rotate_left(s);
        }
        for i in 0..16 {
            let k = (i % 4) * 4 + i / 4;
            let s = s2[i % 4];
            let value = a
                .wrapping_add(g(b, c, d))
                .wrapping_add(x[k])
                .wrapping_add(0x5a82_7999);
            a = d;
            d = c;
            c = b;
            b = value.rotate_left(s);
        }
        for i in 0..16 {
            let k = order3[i];
            let s = s3[i % 4];
            let value = a
                .wrapping_add(h(b, c, d))
                .wrapping_add(x[k])
                .wrapping_add(0x6ed9_eba1);
            a = d;
            d = c;
            c = b;
            b = value.rotate_left(s);
        }
        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a.to_le_bytes());
    out[4..8].copy_from_slice(&b.to_le_bytes());
    out[8..12].copy_from_slice(&c.to_le_bytes());
    out[12..16].copy_from_slice(&d.to_le_bytes());
    out
}

fn md5_bytes(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&result);
    out
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = md5_bytes(key);
        key_block[..16].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    for byte in &key_block {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = md5_bytes(&inner);
    let mut outer = Vec::with_capacity(64 + 16);
    for byte in &key_block {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    md5_bytes(&outer)
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(|unit| unit.to_le_bytes()).collect()
}

fn normalize_account(user: &str) -> String {
    let mut text = user.to_string();
    if let Some((_, tail)) = text.rsplit_once('\\') {
        text = tail.to_string();
    }
    if let Some((head, _)) = text.split_once('@') {
        text = head.to_string();
    }
    text.trim().to_uppercase()
}

fn verify_ntlmv2(
    password: &str,
    challenge: &[u8],
    nt_response: &[u8],
    user: &str,
    domain: &str,
) -> bool {
    if nt_response.len() <= 24 || challenge.len() != 8 {
        return false;
    }
    let proof = &nt_response[..16];
    let blob = &nt_response[16..];
    let nt_hash = md4(&utf16le(password));
    let mut identity = utf16le(&normalize_account(user));
    identity.extend_from_slice(&utf16le(&domain.trim().to_uppercase()));
    let response_key = hmac_md5(&nt_hash, &identity);
    let mut data = Vec::with_capacity(8 + blob.len());
    data.extend_from_slice(challenge);
    data.extend_from_slice(blob);
    let expected = hmac_md5(&response_key, &data);
    expected.as_slice() == proof
}

// ---------------------------------------------------------------------------
// Hashcat cracking
// ---------------------------------------------------------------------------

const MODE_LABELS: &[(i64, &str)] = &[
    (1000, "NTLM"),
    (5500, "NetNTLMv1"),
    (5600, "NetNTLMv2"),
    (13100, "Kerberos 5 TGS-REP etype 23"),
    (18200, "Kerberos 5 AS-REP etype 23"),
    (19600, "Kerberos 5 AS-REP etype 17"),
    (19700, "Kerberos 5 AS-REP etype 18"),
    (19800, "Kerberos 5 TGS-REP etype 17"),
    (19900, "Kerberos 5 TGS-REP etype 18"),
    (22000, "WPA-PBKDF2-PMKID+EAPOL"),
];

pub fn mode_label(mode: i64) -> String {
    MODE_LABELS
        .iter()
        .find(|(value, _)| *value == mode)
        .map(|(_, label)| (*label).to_string())
        .unwrap_or_else(|| format!("hashcat -m {mode}"))
}

pub fn crack_target(finding: &Value) -> Option<(i64, String)> {
    let extra = finding.get("extra").and_then(Value::as_object);
    let get_extra = |key: &str| -> String {
        extra
            .and_then(|map| map.get(key))
            .map(|value| match value {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            })
            .unwrap_or_default()
    };
    let line = get_extra("hash").trim().to_string();
    let mode = get_extra("mode").trim().to_string();
    let summary = finding
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !line.is_empty() && mode.chars().all(|ch| ch.is_ascii_digit()) && !mode.is_empty() {
        return Some((mode.parse().ok()?, line));
    }
    let protocol = get_extra("protocol").trim().to_lowercase();
    if protocol == "ntlm" && !line.is_empty() {
        if summary.contains("NetNTLMv1") {
            return Some((5500, line));
        }
        return Some((5600, line));
    }
    if protocol == "wifi" && line.starts_with("WPA*") {
        return Some((22000, line));
    }
    if protocol == "kerberos" && !line.is_empty() {
        if let Ok(re) = Regex::new(r"hashcat -m (\d+)") {
            if let Some(captures) = re.captures(summary) {
                if let Some(number) = captures.get(1).and_then(|m| m.as_str().parse().ok()) {
                    return Some((number, line));
                }
            }
        }
    }
    None
}

pub fn identity_from_hash_line(line: &str) -> (String, String) {
    let text = line.trim();
    let Some((user, rest)) = text.split_once("::") else {
        return (String::new(), String::new());
    };
    let domain = rest.split(':').next().unwrap_or("").trim().to_string();
    (user.trim().to_string(), domain)
}

fn append_log(target: &Arc<Mutex<String>>, text: &str) {
    let mut log = target.lock();
    let combined = format!("{}{}", log, text.replace("\r\n", "\n").replace('\r', "\n"));
    if combined.chars().count() > 12_000 {
        let tail: String = combined
            .chars()
            .rev()
            .take(12_000)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        *log = format!("…\n{tail}");
    } else {
        *log = combined;
    }
}

fn split_args(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in text.chars() {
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
    if quote.is_some() {
        return Err("附加参数无法解析: No closing quotation".to_string());
    }
    if !current.is_empty() {
        out.push(current);
    }
    Ok(out)
}

struct CrackTask {
    id: String,
    job: String,
    seq: i64,
    mode: i64,
    hash_line: String,
    status: String,
    password: String,
    log: Arc<Mutex<String>>,
    error: String,
    started: Instant,
    finished: Option<Instant>,
    timeout: i64,
    hash_file: String,
    potfile: String,
    command: Vec<String>,
    cancel: Arc<AtomicBool>,
}

impl CrackTask {
    fn as_dict(&self) -> Value {
        let elapsed = self
            .finished
            .unwrap_or_else(Instant::now)
            .saturating_duration_since(self.started)
            .as_secs() as i64;
        json!({
            "id": self.id,
            "job": self.job,
            "seq": self.seq,
            "mode": self.mode,
            "mode_label": mode_label(self.mode),
            "status": self.status,
            "finished": self.finished.is_some(),
            "elapsed": elapsed.max(0),
            "timeout": self.timeout,
            "password": self.password,
            "error": self.error,
            "log": self.log.lock().clone(),
            "command": self.command,
        })
    }
}

#[derive(Clone)]
pub struct CrackManager {
    jobs: JobManager,
    toolbox: ToolBox,
    config: Arc<Mutex<Config>>,
    tasks: Arc<Mutex<HashMap<String, Arc<Mutex<CrackTask>>>>>,
}

impl CrackManager {
    pub fn new(jobs: JobManager, toolbox: ToolBox, config: Arc<Mutex<Config>>) -> Self {
        CrackManager {
            jobs,
            toolbox,
            config,
            tasks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn get(&self, task_id: &str) -> Option<Value> {
        self.tasks
            .lock()
            .get(task_id)
            .map(|task| task.lock().as_dict())
    }

    pub fn cancel(&self, task_id: &str) -> bool {
        let Some(task) = self.tasks.lock().get(task_id).cloned() else {
            return false;
        };
        let mut guard = task.lock();
        if guard.finished.is_some() {
            return false;
        }
        guard.cancel.store(true, Ordering::SeqCst);
        guard.status = "cancelled".into();
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start(
        &self,
        job_id: &str,
        seq: Option<&Value>,
        wordlist: Option<&Value>,
        workload: Option<&Value>,
        optimized: Option<&Value>,
        force: Option<&Value>,
        timeout: Option<&Value>,
        extra: Option<&Value>,
    ) -> Result<Value, String> {
        let job_id = job_id.trim();
        if job_id.is_empty() {
            return Err("缺少任务 ID".into());
        }
        let items = self
            .jobs
            .findings_snapshot(job_id)
            .ok_or_else(|| "任务不存在".to_string())?;
        let wanted = match seq {
            Some(Value::Number(number)) => number.to_string(),
            Some(Value::String(text)) => text.trim().to_string(),
            Some(other) => other.to_string(),
            None => String::new(),
        };
        let number: i64 = wanted
            .parse()
            .map_err(|_| "seq 必须是正整数".to_string())?;
        if number <= 0 {
            return Err("seq 必须是正整数".to_string());
        }
        let finding = items
            .iter()
            .find(|item| item.seq == Some(number))
            .map(fnet_core::findings::to_json)
            .ok_or_else(|| "找不到该分析结果".to_string())?;
        let (mode, hash_line) =
            crack_target(&finding).ok_or_else(|| "该结果不是可直接破解的哈希格式".to_string())?;
        let hashcat = self
            .toolbox
            .path("hashcat")
            .ok_or_else(|| "未找到 hashcat，请先安装或在设置中指定路径".to_string())?;
        let config = self.config.lock().clone();
        let raw_wordlist = match wordlist {
            Some(Value::String(text)) if !text.trim().is_empty() => text.trim().to_string(),
            Some(Value::String(_)) => config.get("passwddir", "config", "").trim().to_string(),
            Some(other) if !other.is_null() => other.to_string().trim().to_string(),
            _ => config.get("passwddir", "config", "").trim().to_string(),
        };
        let resolved = if raw_wordlist.is_empty() {
            paths::wordlist(None)
        } else {
            paths::wordlist(Some(&raw_wordlist))
        };
        let Some(resolved) = resolved.filter(|path| path.is_file()) else {
            return Err(format!(
                "字典不存在: {}",
                if raw_wordlist.is_empty() {
                    "未配置字典"
                } else {
                    raw_wordlist.as_str()
                }
            ));
        };
        let output = self
            .jobs
            .output_dir_for(job_id)
            .ok_or_else(|| "任务输出目录不存在".to_string())?;
        let workdir = output.join("hashcat");
        std::fs::create_dir_all(&workdir).map_err(|err| err.to_string())?;
        let hash_file = workdir.join(format!("hash_{number}_{mode}.txt"));
        let potfile = workdir.join(format!("hashcat_{mode}.potfile"));
        std::fs::write(&hash_file, format!("{hash_line}\n")).map_err(|err| err.to_string())?;
        let level_text = match workload {
            Some(Value::Number(number)) => number.to_string(),
            Some(Value::String(text)) => text.trim().to_string(),
            Some(other) if !other.is_null() => other.to_string(),
            _ => config.get("hashcat_workload", "config", "3").trim().to_string(),
        };
        let level_number = level_text.parse::<i64>().unwrap_or(3).clamp(1, 4);
        let opt = match optimized {
            Some(Value::Bool(flag)) => *flag,
            Some(Value::String(text)) => matches!(
                text.trim().to_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            ),
            _ => config.get_bool("hashcat_optimized", "config", true),
        };
        let forced = match force {
            Some(Value::Bool(flag)) => *flag,
            Some(Value::String(text)) => matches!(
                text.trim().to_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            ),
            _ => config.get_bool("hashcat_force", "config", false),
        };
        let mut limit = config.get_int("hashcat_timeout", "config", 300);
        if let Some(value) = timeout {
            let parsed = match value {
                Value::Number(number) => number.as_i64().unwrap_or(300),
                Value::String(text) => text.trim().parse::<i64>().unwrap_or(300),
                _ => 300,
            };
            limit = parsed;
        }
        limit = limit.clamp(10, 3600);
        let extra_args = match extra {
            Some(Value::String(text)) => text.trim().to_string(),
            Some(other) if !other.is_null() => other.to_string().trim().to_string(),
            _ => config.get("hashcat_extra", "config", "").trim().to_string(),
        };
        if extra_args.chars().count() > 400 {
            return Err("附加参数过长".into());
        }
        let mut argv: Vec<String> = vec![
            hashcat,
            "-m".into(),
            mode.to_string(),
            "-a".into(),
            "0".into(),
            hash_file.to_string_lossy().to_string(),
            resolved.to_string_lossy().to_string(),
            "--potfile-path".into(),
            potfile.to_string_lossy().to_string(),
            "--status".into(),
            "--status-timer".into(),
            "2".into(),
            "-w".into(),
            level_number.to_string(),
        ];
        if opt {
            argv.push("-O".into());
        }
        if forced {
            argv.push("--force".into());
        }
        if !extra_args.is_empty() {
            argv.extend(split_args(&extra_args)?);
        }
        {
            let mut config = self.config.lock();
            if !raw_wordlist.is_empty() {
                config.set("passwddir", &raw_wordlist, "config");
            }
            config.set("hashcat_workload", &level_number.to_string(), "config");
            config.set("hashcat_optimized", if opt { "1" } else { "0" }, "config");
            config.set("hashcat_force", if forced { "1" } else { "0" }, "config");
            config.set("hashcat_timeout", &limit.to_string(), "config");
            config.set("hashcat_extra", &extra_args, "config");
            let _ = config.save();
        }
        let task = Arc::new(Mutex::new(CrackTask {
            id: random_id(12),
            job: job_id.to_string(),
            seq: number,
            mode,
            hash_line: hash_line.clone(),
            status: "running".into(),
            password: String::new(),
            log: Arc::new(Mutex::new(String::new())),
            error: String::new(),
            started: Instant::now(),
            finished: None,
            timeout: limit,
            hash_file: hash_file.to_string_lossy().to_string(),
            potfile: potfile.to_string_lossy().to_string(),
            command: argv.clone(),
            cancel: Arc::new(AtomicBool::new(false)),
        }));
        let task_id = task.lock().id.clone();
        self.tasks.lock().insert(task_id, task.clone());
        let worker = task.clone();
        let spawned = thread::Builder::new()
            .name("fnet-crack".into())
            .spawn(move || run_crack_task(worker, argv));
        if let Err(err) = spawned {
            let mut guard = task.lock();
            guard.status = "error".into();
            guard.error = format!("无法启动破解线程: {err}");
            guard.finished = Some(Instant::now());
        }
        let dict = task.lock().as_dict();
        Ok(dict)
    }

    pub fn passwords_for(&self, job_id: &str) -> Vec<Value> {
        let wanted = job_id.trim();
        if wanted.is_empty() {
            return Vec::new();
        }
        let tasks: Vec<Arc<Mutex<CrackTask>>> = self
            .tasks
            .lock()
            .values()
            .filter(|task| {
                let guard = task.lock();
                guard.job == wanted && guard.status == "cracked" && !guard.password.is_empty()
            })
            .cloned()
            .collect();
        if tasks.is_empty() {
            return Vec::new();
        }
        let streams = streams_by_seq(&self.jobs, wanted);
        let mut entries: Vec<Value> = tasks
            .iter()
            .map(|task| {
                let guard = task.lock();
                let (user, domain) = identity_from_hash_line(&guard.hash_line);
                json!({
                    "user": user,
                    "domain": domain,
                    "password": guard.password,
                    "stream": streams.get(&guard.seq).cloned().unwrap_or_default(),
                    "source": format!("hashcat -m {}", guard.mode),
                    "mode": guard.mode,
                    "seq": guard.seq,
                })
            })
            .collect();
        entries.sort_by_key(|item| item.get("seq").and_then(Value::as_i64).unwrap_or(0));
        entries
    }
}

fn run_crack_task(task: Arc<Mutex<CrackTask>>, argv: Vec<String>) {
    let (hashcat, mode, hash_file, potfile, timeout, cancel, log) = {
        let guard = task.lock();
        (
            guard.command[0].clone(),
            guard.mode,
            guard.hash_file.clone(),
            guard.potfile.clone(),
            guard.timeout,
            guard.cancel.clone(),
            guard.log.clone(),
        )
    };
    let mut timed_out = false;
    let mut code = 0i32;
    match Command::new(&hashcat)
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(mut child) => {
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            let log_out = log.clone();
            let reader_out = thread::spawn(move || {
                if let Some(mut stream) = stdout {
                    let mut buffer = [0u8; 4096];
                    while let Ok(count) = stream.read(&mut buffer) {
                        if count == 0 {
                            break;
                        }
                        append_log(&log_out, &String::from_utf8_lossy(&buffer[..count]));
                    }
                }
            });
            let log_err = log.clone();
            let reader_err = thread::spawn(move || {
                if let Some(mut stream) = stderr {
                    let mut buffer = [0u8; 4096];
                    while let Ok(count) = stream.read(&mut buffer) {
                        if count == 0 {
                            break;
                        }
                        append_log(&log_err, &String::from_utf8_lossy(&buffer[..count]));
                    }
                }
            });
            let deadline = Instant::now() + Duration::from_secs(timeout.max(1) as u64);
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        code = status.code().unwrap_or(0);
                        break;
                    }
                    Ok(None) => {
                        if cancel.load(Ordering::SeqCst) {
                            let _ = child.kill();
                            let _ = child.wait();
                            code = 2;
                            break;
                        }
                        if Instant::now() >= deadline {
                            timed_out = true;
                            let _ = child.kill();
                            let _ = child.wait();
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                    Err(_) => {
                        code = 1;
                        break;
                    }
                }
            }
            let _ = reader_out.join();
            let _ = reader_err.join();
        }
        Err(_) => {
            code = 127;
        }
    }
    let mut password = String::new();
    if code == 0 || code == 1 || timed_out {
        let (show_code, out) = tshark::run(
            &[
                hashcat.clone(),
                "-m".into(),
                mode.to_string(),
                hash_file.clone(),
                "--show".into(),
                "--potfile-path".into(),
                potfile.clone(),
            ],
            60,
            None,
            None,
            false,
            None,
        );
        if show_code == 0 {
            let hash_lower = {
                let guard = task.lock();
                guard.hash_line.to_lowercase()
            };
            let prefix = format!("{hash_lower}:");
            for line in out.lines() {
                let line = line.trim();
                if line.to_lowercase().starts_with(&prefix) {
                    password = line[hash_lower.len() + 1..].to_string();
                    break;
                }
            }
        }
    }
    let mut guard = task.lock();
    let log_text = guard.log.lock().clone();
    if guard.cancel.load(Ordering::SeqCst) {
        guard.status = "cancelled".into();
    } else if !password.is_empty() {
        guard.status = "cracked".into();
        guard.password = password.clone();
        append_log(&guard.log, &format!("\n[+] 已破解: {password}"));
    } else if timed_out {
        guard.status = "error".into();
        guard.error = format!("超过 {} 秒仍未破解，已停止", guard.timeout);
    } else if code == 1 {
        guard.status = "exhausted".into();
    } else if code == 2 || code == 3 {
        guard.status = "cancelled".into();
    } else {
        guard.status = "error".into();
        if log_text.contains("No hashes loaded") {
            guard.error = "hashcat 未加载任何哈希：哈希格式或模式不匹配".into();
        } else if Regex::new(
            r"Token length exception|Separator unmatched|Salt-length exception|Hash parsing error",
        )
        .map(|re| re.is_match(&log_text))
        .unwrap_or(false)
        {
            guard.error = "hashcat 无法解析该哈希（格式或模式不匹配）".into();
        } else if Regex::new(r"No devices found|CL_PLATFORM_NOT_FOUND|No OpenCL|No CUDA")
            .map(|re| re.is_match(&log_text))
            .unwrap_or(false)
        {
            guard.error = "hashcat 找不到可用的 GPU/OpenCL 设备，可勾选强制模式 --force 后重试".into();
        } else {
            guard.error = format!("hashcat 退出码 {code}");
        }
    }
    guard.finished = Some(Instant::now());
}

fn streams_by_seq(jobs: &JobManager, job_id: &str) -> HashMap<i64, String> {
    let mut streams = HashMap::new();
    let Some(items) = jobs.findings_snapshot(job_id) else {
        return streams;
    };
    for item in items.iter() {
        let stream = item
            .extra
            .as_ref()
            .and_then(|extra| extra.get("stream"))
            .map(|value| value.trim().to_string())
            .unwrap_or_default();
        if let Some(seq) = item.seq {
            if seq != 0 && !stream.is_empty() {
                streams.insert(seq, stream);
            }
        }
    }
    streams
}

// ---------------------------------------------------------------------------
// Local NetNTLMv2 cracking
// ---------------------------------------------------------------------------

const NTLM_DEFAULT_TIMEOUT: i64 = 300;
const NTLM_MAX_TIMEOUT: i64 = 3600;
const NTLM_MIN_TIMEOUT: i64 = 1;
const NTLM_DEFAULT_MAX_ATTEMPTS: i64 = 200_000;
const NTLM_MAX_ATTEMPTS_LIMIT: i64 = 5_000_000;
const NTLM_MAX_CANDIDATES: usize = 200_000;
const NTLM_MAX_CANDIDATE_LEN: usize = 128;
const NTLM_MAX_ALPHABET: usize = 256;
const NTLM_MIN_PASSWORD_LEN: i64 = 1;
const NTLM_MAX_PASSWORD_LEN: i64 = 12;
const NTLM_DEFAULT_MIN_LEN: i64 = 1;
const NTLM_DEFAULT_MAX_LEN: i64 = 4;
const NTLM_DEFAULT_ALPHABET: &str = "ascii_letters+digits";
const NTLM_PROGRESS_EVERY: i64 = 20_000;

fn clamp_int(value: Option<&Value>, default: i64, lo: i64, hi: i64) -> i64 {
    let parsed = match value {
        Some(Value::Number(number)) => number.as_i64().unwrap_or(default),
        Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(default),
        Some(other) if !other.is_null() => other.to_string().trim().parse::<i64>().unwrap_or(default),
        _ => default,
    };
    parsed.clamp(lo, hi)
}

fn resolve_alphabet(alphabet: &str) -> String {
    let name = alphabet.trim();
    if name.is_empty() {
        return "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".into();
    }
    let lookup = |part: &str| -> Option<String> {
        match part {
            "ascii_letters" | "letters" => {
                Some("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".into())
            }
            "ascii_lowercase" | "lower" => Some("abcdefghijklmnopqrstuvwxyz".into()),
            "ascii_uppercase" | "upper" => Some("ABCDEFGHIJKLMNOPQRSTUVWXYZ".into()),
            "digits" => Some("0123456789".into()),
            "hexdigits" => Some("0123456789abcdefABCDEF".into()),
            "punctuation" => Some("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~".into()),
            _ => None,
        }
    };
    if let Some(value) = lookup(name) {
        return value;
    }
    let mut combined = String::new();
    for part in name.split('+') {
        match lookup(part.trim()) {
            Some(value) => combined.push_str(&value),
            None => combined.push_str(part.trim()),
        }
    }
    if combined.is_empty() {
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".into()
    } else {
        combined
    }
}

struct NtlmTask {
    id: String,
    job: String,
    seq: i64,
    user: String,
    domain: String,
    challenge: String,
    nt_response: String,
    engine: String,
    status: String,
    password: String,
    log: Arc<Mutex<String>>,
    error: String,
    started: Instant,
    finished: Option<Instant>,
    timeout: i64,
    max_attempts: i64,
    attempts: i64,
    alphabet: String,
    min_len: i64,
    max_len: i64,
    words: Vec<String>,
    cancel: Arc<AtomicBool>,
}

impl NtlmTask {
    fn as_dict(&self) -> Value {
        let elapsed = self
            .finished
            .unwrap_or_else(Instant::now)
            .saturating_duration_since(self.started)
            .as_secs() as i64;
        json!({
            "id": self.id,
            "job": self.job,
            "seq": self.seq,
            "status": self.status,
            "finished": self.finished.is_some(),
            "elapsed": elapsed.max(0),
            "timeout": self.timeout,
            "password": self.password,
            "error": self.error,
            "log": self.log.lock().clone(),
            "user": self.user,
            "domain": self.domain,
            "challenge": self.challenge,
            "nt_response": self.nt_response,
            "engine": self.engine,
            "attempts": self.attempts,
            "max_attempts": self.max_attempts,
            "alphabet": self.alphabet,
            "min_len": self.min_len,
            "max_len": self.max_len,
        })
    }
}

#[derive(Clone)]
pub struct NtlmCrackManager {
    jobs: JobManager,
    tasks: Arc<Mutex<HashMap<String, Arc<Mutex<NtlmTask>>>>>,
}

impl NtlmCrackManager {
    pub fn new(jobs: JobManager) -> Self {
        NtlmCrackManager {
            jobs,
            tasks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn get(&self, task_id: &str) -> Option<Value> {
        self.tasks
            .lock()
            .get(task_id)
            .map(|task| task.lock().as_dict())
    }

    pub fn cancel(&self, task_id: &str) -> bool {
        let Some(task) = self.tasks.lock().get(task_id).cloned() else {
            return false;
        };
        let mut guard = task.lock();
        if guard.finished.is_some() {
            return false;
        }
        guard.cancel.store(true, Ordering::SeqCst);
        guard.status = "cancelled".into();
        true
    }

    pub fn start(
        &self,
        job_id: &str,
        seq: Option<&Value>,
        candidates: Option<&Value>,
        min_len: Option<&Value>,
        max_len: Option<&Value>,
        alphabet: Option<&Value>,
        max_attempts: Option<&Value>,
        timeout: Option<&Value>,
    ) -> Result<Value, String> {
        let job_id = job_id.trim();
        if job_id.is_empty() {
            return Err("缺少任务 ID".into());
        }
        let items = self
            .jobs
            .findings_snapshot(job_id)
            .ok_or_else(|| "任务不存在".to_string())?;
        let wanted = match seq {
            Some(Value::Number(number)) => number.to_string(),
            Some(Value::String(text)) => text.trim().to_string(),
            Some(other) => other.to_string(),
            None => String::new(),
        };
        let number: Option<i64> = wanted.parse().ok();
        let finding = items
            .iter()
            .find(|item| number.is_some() && item.seq == number)
            .or_else(|| {
                items.iter().find(|item| {
                    item.id.as_deref() == Some(wanted.as_str()) && !wanted.is_empty()
                })
            })
            .map(fnet_core::findings::to_json)
            .ok_or_else(|| "找不到该分析结果".to_string())?;
        let extra = finding.get("extra").and_then(Value::as_object);
        let get_extra = |key: &str| -> String {
            extra
                .and_then(|map| map.get(key))
                .map(|value| match value {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                })
                .unwrap_or_default()
        };
        if get_extra("mode").trim() == "5500"
            || (get_extra("protocol").trim().eq_ignore_ascii_case("ntlm")
                && finding
                    .get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .contains("NetNTLMv1"))
        {
            return Err(
                "该结果是 NetNTLMv1，本地 Rust 回退不支持 DES 运算；请改用 hashcat -m 5500"
                    .into(),
            );
        }
        let challenge_re = Regex::new(r"(?i)^(?:[0-9a-f]{2}){8}$").unwrap();
        let proof_re = Regex::new(r"(?i)^(?:[0-9a-f]{2}){16}$").unwrap();
        let blob_re = Regex::new(r"(?i)^(?:[0-9a-f]{2}){9,}$").unwrap();
        let response_re = Regex::new(r"(?i)^(?:[0-9a-f]{2}){25,}$").unwrap();
        let mut target: Option<(String, String, String, String)> = None;
        let hash_line = get_extra("hash").trim().to_string();
        if !hash_line.is_empty() && hash_line.contains("::") {
            if let Some((user, rest)) = hash_line.split_once("::") {
                let parts: Vec<&str> = rest.split(':').collect();
                if parts.len() == 4
                    && challenge_re.is_match(parts[1])
                    && proof_re.is_match(parts[2])
                    && blob_re.is_match(parts[3])
                {
                    let challenge = parts[1].to_lowercase();
                    let nt_response =
                        format!("{}{}", parts[2], parts[3]).to_lowercase();
                    if response_re.is_match(&nt_response) {
                        target = Some((
                            user.trim().to_string(),
                            parts[0].trim().to_string(),
                            challenge,
                            nt_response,
                        ));
                    }
                }
            }
        }
        if target.is_none() {
            let mut user = get_extra("user").trim().to_string();
            if user.is_empty() {
                let account = get_extra("account").trim().to_string();
                let tail = account.rsplit('\\').next().unwrap_or("").to_string();
                user = tail.split('@').next().unwrap_or("").trim().to_string();
            }
            let challenge = get_extra("challenge").trim().to_lowercase();
            let mut nt_response = get_extra("nt_response").trim().to_lowercase();
            if nt_response.is_empty() {
                let mut proof = get_extra("ntproofstr").trim().to_lowercase();
                if proof.is_empty() {
                    proof = get_extra("proof").trim().to_lowercase();
                }
                let blob = get_extra("blob").trim().to_lowercase();
                if !proof.is_empty() && !blob.is_empty() {
                    nt_response = format!("{proof}{blob}");
                }
            }
            if !user.is_empty()
                && challenge_re.is_match(&challenge)
                && response_re.is_match(&nt_response)
            {
                target = Some((
                    user,
                    get_extra("domain").trim().to_string(),
                    challenge,
                    nt_response,
                ));
            }
        }
        let Some((user, domain, challenge, nt_response)) = target else {
            return Err(
                "该结果不包含可离线破解的 NetNTLMv2 目标（需要 user + challenge + nt_response）"
                    .into(),
            );
        };
        let words = match candidates {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::String(text)) => {
                let raw = text.replace(';', ",").replace('\n', ",");
                let mut words: Vec<String> = Vec::new();
                for item in raw.split(',') {
                    let word = item.trim();
                    if word.is_empty() {
                        continue;
                    }
                    let word: String = word.chars().take(NTLM_MAX_CANDIDATE_LEN).collect();
                    if !words.contains(&word) {
                        words.push(word);
                    }
                }
                words
            }
            Some(Value::Array(items)) => {
                let mut words: Vec<String> = Vec::new();
                for item in items {
                    let word = match item {
                        Value::String(text) => text.clone(),
                        other => other.to_string(),
                    };
                    let word = word.trim().to_string();
                    if word.is_empty() {
                        continue;
                    }
                    let word: String = word.chars().take(NTLM_MAX_CANDIDATE_LEN).collect();
                    if !words.contains(&word) {
                        words.push(word);
                    }
                }
                words
            }
            Some(_) => {
                return Err("候选口令格式不支持（请用逗号/分号分隔的文本）".into());
            }
        };
        if words.len() > NTLM_MAX_CANDIDATES {
            return Err(format!(
                "候选口令过多（上限 {NTLM_MAX_CANDIDATES} 个），请改用 hashcat 或缩小列表"
            ));
        }
        let attempt_cap = clamp_int(
            max_attempts,
            NTLM_DEFAULT_MAX_ATTEMPTS,
            1,
            NTLM_MAX_ATTEMPTS_LIMIT,
        );
        let limit = clamp_int(
            timeout,
            NTLM_DEFAULT_TIMEOUT,
            NTLM_MIN_TIMEOUT,
            NTLM_MAX_TIMEOUT,
        );
        let lo = clamp_int(
            min_len,
            NTLM_DEFAULT_MIN_LEN,
            NTLM_MIN_PASSWORD_LEN,
            NTLM_MAX_PASSWORD_LEN,
        );
        let hi = clamp_int(
            max_len,
            NTLM_DEFAULT_MAX_LEN,
            NTLM_MIN_PASSWORD_LEN,
            NTLM_MAX_PASSWORD_LEN,
        )
        .max(lo);
        let raw_alphabet = match alphabet {
            Some(Value::String(text)) if !text.trim().is_empty() => text.trim().to_string(),
            Some(Value::String(_)) | None | Some(Value::Null) => NTLM_DEFAULT_ALPHABET.into(),
            Some(other) => other.to_string(),
        };
        let alpha = if raw_alphabet.trim().is_empty() {
            NTLM_DEFAULT_ALPHABET.to_string()
        } else {
            raw_alphabet.trim().to_string()
        };
        if alpha.chars().count() > NTLM_MAX_ALPHABET {
            return Err(format!(
                "字母表过长（上限 {NTLM_MAX_ALPHABET} 个字符）"
            ));
        }
        let seq_number = finding.get("seq").and_then(Value::as_i64).unwrap_or(0);
        let task = Arc::new(Mutex::new(NtlmTask {
            id: random_id(12),
            job: job_id.to_string(),
            seq: seq_number,
            user,
            domain,
            challenge,
            nt_response,
            engine: if words.is_empty() {
                "bruteforce".into()
            } else {
                "candidates".into()
            },
            status: "running".into(),
            password: String::new(),
            log: Arc::new(Mutex::new(String::new())),
            error: String::new(),
            started: Instant::now(),
            finished: None,
            timeout: limit,
            max_attempts: attempt_cap,
            attempts: 0,
            alphabet: alpha,
            min_len: lo,
            max_len: hi,
            words,
            cancel: Arc::new(AtomicBool::new(false)),
        }));
        let task_id = task.lock().id.clone();
        self.tasks.lock().insert(task_id, task.clone());
        let worker = task.clone();
        let spawned = thread::Builder::new()
            .name("fnet-ntlmcrack".into())
            .spawn(move || run_ntlm_task(worker));
        if let Err(err) = spawned {
            let mut guard = task.lock();
            guard.status = "error".into();
            guard.error = format!("无法启动破解线程: {err}");
            guard.finished = Some(Instant::now());
        }
        let dict = task.lock().as_dict();
        Ok(dict)
    }

    pub fn passwords_for(&self, job_id: &str) -> Vec<Value> {
        let wanted = job_id.trim();
        if wanted.is_empty() {
            return Vec::new();
        }
        let tasks: Vec<Arc<Mutex<NtlmTask>>> = self
            .tasks
            .lock()
            .values()
            .filter(|task| {
                let guard = task.lock();
                guard.job == wanted && guard.status == "cracked" && !guard.password.is_empty()
            })
            .cloned()
            .collect();
        if tasks.is_empty() {
            return Vec::new();
        }
        let streams = streams_by_seq(&self.jobs, wanted);
        let mut entries: Vec<Value> = tasks
            .iter()
            .map(|task| {
                let guard = task.lock();
                json!({
                    "user": guard.user,
                    "domain": guard.domain,
                    "password": guard.password,
                    "stream": streams.get(&guard.seq).cloned().unwrap_or_default(),
                    "source": "本地 NTLM 破解",
                    "mode": 5600,
                    "seq": guard.seq,
                })
            })
            .collect();
        entries.sort_by_key(|item| item.get("seq").and_then(Value::as_i64).unwrap_or(0));
        entries
    }
}

fn run_ntlm_task(task: Arc<Mutex<NtlmTask>>) {
    let (job, seq, user, domain, challenge_hex, response_hex, engine, timeout, max_attempts, alphabet, min_len, max_len, words, cancel, log) = {
        let guard = task.lock();
        (
            guard.job.clone(),
            guard.seq,
            guard.user.clone(),
            guard.domain.clone(),
            guard.challenge.clone(),
            guard.nt_response.clone(),
            guard.engine.clone(),
            guard.timeout,
            guard.max_attempts,
            guard.alphabet.clone(),
            guard.min_len,
            guard.max_len,
            guard.words.clone(),
            guard.cancel.clone(),
            guard.log.clone(),
        )
    };
    let _ = (job, seq);
    let identity = if domain.is_empty() {
        user.clone()
    } else {
        format!("{domain}\\{user}")
    };
    append_log(&log, &format!("目标: {identity}\n"));
    append_log(&log, &format!("服务器挑战: {challenge_hex}\n"));
    if engine == "candidates" {
        append_log(&log, &format!("模式: 候选口令列表（{} 个）\n", words.len()));
    } else {
        append_log(
            &log,
            &format!(
                "模式: 枚举 长度 {min_len}~{max_len}，字母表 {alphabet}\n"
            ),
        );
    }
    append_log(
        &log,
        &format!("上限: 最多尝试 {max_attempts} 次 / 超时 {timeout} 秒\n"),
    );
    append_log(&log, "提示: 本地 Rust 计算较慢，大量候选请改用 hashcat。\n");
    let Some(challenge) = hex_decode(&challenge_hex) else {
        let mut guard = task.lock();
        guard.status = "error".into();
        guard.error = "服务器挑战格式无效".into();
        guard.finished = Some(Instant::now());
        return;
    };
    let Some(nt_response) = hex_decode(&response_hex) else {
        let mut guard = task.lock();
        guard.status = "error".into();
        guard.error = "NTLM 响应格式无效".into();
        guard.finished = Some(Instant::now());
        return;
    };
    let deadline = Instant::now() + Duration::from_secs(timeout.max(1) as u64);
    let keep_going = || !cancel.load(Ordering::SeqCst) && Instant::now() < deadline;
    let mut attempts: i64 = 0;
    let mut found: Option<String> = None;
    let mut capped = false;
    let mut next_progress = NTLM_PROGRESS_EVERY;
    let check = |candidate: &str, attempts: &mut i64, found: &mut Option<String>| -> bool {
        *attempts += 1;
        if verify_ntlmv2(candidate, &challenge, &nt_response, &user, &domain) {
            *found = Some(candidate.to_string());
            return true;
        }
        false
    };
    if engine == "candidates" {
        for word in &words {
            if !keep_going() || attempts >= max_attempts {
                if attempts >= max_attempts {
                    capped = true;
                }
                break;
            }
            if check(word, &mut attempts, &mut found) {
                break;
            }
            if attempts >= next_progress {
                next_progress += NTLM_PROGRESS_EVERY;
                append_log(
                    &log,
                    &format!("[进度] 已尝试 {attempts} 个候选，未命中\n"),
                );
            }
        }
    } else {
        let chars: Vec<char> = resolve_alphabet(&alphabet).chars().collect();
        'outer: for length in (min_len.max(1))..=(max_len.max(min_len.max(1))) {
            let len = length as usize;
            let mut indices = vec![0usize; len];
            if chars.is_empty() {
                break;
            }
            loop {
                if !keep_going() {
                    break 'outer;
                }
                if attempts >= max_attempts {
                    capped = true;
                    break 'outer;
                }
                let candidate: String = indices.iter().map(|index| chars[*index]).collect();
                if check(&candidate, &mut attempts, &mut found) {
                    break 'outer;
                }
                if attempts >= next_progress {
                    next_progress += NTLM_PROGRESS_EVERY;
                    append_log(
                        &log,
                        &format!("[进度] 已尝试 {attempts} 个候选，未命中\n"),
                    );
                }
                let mut pos = len;
                let mut advanced = false;
                while pos > 0 {
                    pos -= 1;
                    indices[pos] += 1;
                    if indices[pos] < chars.len() {
                        advanced = true;
                        break;
                    }
                    indices[pos] = 0;
                }
                if !advanced {
                    break;
                }
            }
        }
    }
    let mut guard = task.lock();
    guard.attempts = attempts;
    if let Some(password) = found {
        guard.status = "cracked".into();
        guard.password = password.clone();
        append_log(
            &guard.log,
            &format!("\n[+] 已破解: {password}（尝试 {attempts} 次）\n"),
        );
    } else if cancel.load(Ordering::SeqCst) {
        guard.status = "cancelled".into();
        append_log(&guard.log, "\n[!] 已取消\n");
    } else if Instant::now() >= deadline {
        guard.status = "error".into();
        guard.error = format!("超过 {timeout} 秒仍未破解，已停止");
        append_log(&guard.log, &format!("\n[!] {}\n", guard.error));
    } else {
        guard.status = "exhausted".into();
        if capped {
            append_log(
                &guard.log,
                &format!(
                    "\n[-] 已达尝试上限 {max_attempts}（共尝试 {attempts} 次），未命中；可调大上限、改用候选列表或 hashcat\n"
                ),
            );
        } else {
            append_log(
                &guard.log,
                &format!(
                    "\n[-] 候选已全部验证完毕（共尝试 {attempts} 次），未命中\n"
                ),
            );
        }
    }
    guard.finished = Some(Instant::now());
}

/// Compute the NT hash of a password (MD4 of UTF-16LE) — exposed for tests.
pub fn nt_hash(password: &str) -> String {
    hex_encode(&md4(&utf16le(password)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md4_matches_known_vectors() {
        assert_eq!(hex_encode(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex_encode(&md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(nt_hash("password"), "8846f7eaee8fb117ad06bdd830b7586c");
    }

    #[test]
    fn hmac_md5_matches_rfc2202() {
        let digest = hmac_md5(&[0x0b; 16], b"Hi There");
        assert_eq!(hex_encode(&digest), "9294727a3638bb1c13f48ef8158bfc9d");
    }

    #[test]
    fn ntlmcrack_candidates_and_bruteforce_crack() {
        use std::collections::BTreeMap;
        let dir = tempfile::tempdir().unwrap();
        let config = Arc::new(Config::new(Some(dir.path().join("config.ini"))));
        let toolbox = ToolBox::new(config.clone());
        let jobs = JobManager::new(config.clone(), toolbox.clone())
            .with_cache_dir(dir.path().join("cache"));
        let log = dir.path().join("sample.log");
        std::fs::write(&log, "hello\n").unwrap();
        let job = jobs
            .create(
                &log.to_string_lossy(),
                &["checkBox_10".to_string()],
                serde_json::Map::new(),
                1,
            )
            .unwrap();
        let user = "bob";
        let domain = "CORP";
        let password = "ab12";
        let challenge = [0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
        let mut blob = vec![0u8; 16];
        blob.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11]);
        let nt_hash = md4(&utf16le(password));
        let mut identity = utf16le(&user.to_uppercase());
        identity.extend_from_slice(&utf16le(&domain.to_uppercase()));
        let response_key = hmac_md5(&nt_hash, &identity);
        let mut challenge_blob = challenge.to_vec();
        challenge_blob.extend_from_slice(&blob);
        let proof = hmac_md5(&response_key, &challenge_blob);
        let hash_line = format!(
            "{user}::{domain}:{}:{}:{}",
            hex_encode(&challenge),
            hex_encode(&proof),
            hex_encode(&blob)
        );
        let mut extra = BTreeMap::new();
        extra.insert("protocol".to_string(), "ntlm".to_string());
        extra.insert("hash".to_string(), hash_line.clone());
        extra.insert("mode".to_string(), "5600".to_string());
        let job_id = job.lock().id.clone();
        job.lock().findings.push(fnet_core::findings::Finding {
            kind: "hash".into(),
            level: "good".into(),
            summary: format!("{domain}\\{user} NetNTLMv2"),
            extra: Some(extra),
            seq: Some(1),
            id: Some("f00001".into()),
            ..Default::default()
        });
        let manager = NtlmCrackManager::new(jobs.clone());
        let task = manager
            .start(
                &job_id,
                Some(&json!(1)),
                Some(&json!(["wrong", "ab12"])),
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(task["engine"], "candidates");
        let task_id = task["id"].as_str().unwrap().to_string();
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut final_task = task.clone();
        while Instant::now() < deadline {
            final_task = manager.get(&task_id).unwrap();
            if final_task["status"] != "running" {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(final_task["status"], "cracked", "{final_task}");
        assert_eq!(final_task["password"], "ab12");
        assert!(final_task["attempts"].as_i64().unwrap() >= 1);
        assert!(final_task["log"].as_str().unwrap().contains("已破解"));
        let cracked = manager.passwords_for(&job_id);
        assert_eq!(cracked.len(), 1);
        assert_eq!(cracked[0]["password"], "ab12");
        assert_eq!(cracked[0]["user"], "bob");
        assert_eq!(cracked[0]["domain"], "CORP");

        let task = manager
            .start(
                &job_id,
                Some(&json!("f00001")),
                None,
                Some(&json!(1)),
                Some(&json!(4)),
                Some(&json!("ab12")),
                Some(&json!(5000)),
                Some(&json!(20)),
            )
            .unwrap();
        assert_eq!(task["engine"], "bruteforce");
        let task_id = task["id"].as_str().unwrap().to_string();
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut final_task = task.clone();
        while Instant::now() < deadline {
            final_task = manager.get(&task_id).unwrap();
            if final_task["status"] != "running" {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(final_task["status"], "cracked", "{final_task}");
        assert_eq!(final_task["password"], "ab12");
    }

    #[test]
    fn crack_target_reads_extra_hash_and_mode() {
        let finding = json!({
            "summary": "NetNTLMv2 user",
            "extra": {"hash": "u::d:ch:proof:blob", "mode": "5600"}
        });
        assert_eq!(
            crack_target(&finding),
            Some((5600, "u::d:ch:proof:blob".to_string()))
        );
    }
}
