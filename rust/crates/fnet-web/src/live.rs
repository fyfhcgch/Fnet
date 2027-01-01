//! Live packet capture driven by ``tshark`` (mirrors ``fnet/live.py``).

use std::fs;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Local;
use fnet_core::paths;
use fnet_core::tshark::{self, ToolBox};
use parking_lot::Mutex;
use rand::RngCore;
use regex::Regex;
use serde_json::{json, Value};

fn random_hex(bytes: usize) -> String {
    let mut data = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut data);
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Parse ``tshark -D`` output into ``[{index, name, description}]``.
pub fn parse_interfaces(output: &str) -> Vec<Value> {
    let Ok(pattern) = Regex::new(r"^\s*(\d+)\.\s+(.+?)(?:\s+\(([^()]*)\))?\s*$") else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for line in output.lines() {
        let Some(captures) = pattern.captures(line) else {
            continue;
        };
        let index: i64 = captures
            .get(1)
            .and_then(|m| m.as_str().parse().ok())
            .unwrap_or(0);
        let name = captures
            .get(2)
            .map(|m| m.as_str().trim().to_string())
            .unwrap_or_default();
        let description = captures
            .get(3)
            .map(|m| m.as_str().trim().to_string())
            .unwrap_or_default();
        items.push(json!({
            "index": index,
            "name": name,
            "description": description,
        }));
    }
    items
}

struct LiveState {
    proc: Option<Child>,
    path: Option<std::path::PathBuf>,
    interface: String,
    filter: String,
    started: Option<Instant>,
    output: String,
}

/// One-at-a-time live capture process.
#[derive(Clone)]
pub struct LiveCapture {
    toolbox: ToolBox,
    state: Arc<Mutex<LiveState>>,
}

impl LiveCapture {
    pub fn new(toolbox: ToolBox) -> Self {
        LiveCapture {
            toolbox,
            state: Arc::new(Mutex::new(LiveState {
                proc: None,
                path: None,
                interface: String::new(),
                filter: String::new(),
                started: None,
                output: String::new(),
            })),
        }
    }

    fn is_running(proc: &mut Option<Child>) -> bool {
        match proc {
            Some(child) => match child.try_wait() {
                Ok(None) => true,
                Ok(Some(_)) => false,
                Err(_) => true,
            },
            None => false,
        }
    }

    fn build_status(state: &mut LiveState, running: bool) -> Value {
        let size = state
            .path
            .as_ref()
            .and_then(|path| fs::metadata(path).ok())
            .map(|meta| meta.len())
            .unwrap_or(0);
        let elapsed = if running {
            state
                .started
                .map(|started| {
                    let secs = started.elapsed().as_secs_f64();
                    (secs * 10.0).round() / 10.0
                })
                .unwrap_or(0.0)
        } else {
            0.0
        };
        let pid = if running {
            state.proc.as_ref().map(|child| child.id() as i64).unwrap_or(0)
        } else {
            0
        };
        json!({
            "running": running,
            "interface": state.interface,
            "filter": state.filter,
            "path": state.path.as_ref().map(|path| path.to_string_lossy().to_string()).unwrap_or_default(),
            "size": size,
            "elapsed": elapsed,
            "pid": pid,
            "output": state.output,
        })
    }

    pub fn interfaces(&self) -> Vec<Value> {
        let Some(tshark_path) = self.toolbox.path("tshark") else {
            return Vec::new();
        };
        let (code, out) = tshark::run(
            &[tshark_path, "-D".into()],
            30,
            None,
            None,
            false,
            None,
        );
        if code != 0 {
            return Vec::new();
        }
        parse_interfaces(&out)
    }

    pub fn status(&self) -> Value {
        let mut state = self.state.lock();
        let running = Self::is_running(&mut state.proc);
        Self::build_status(&mut state, running)
    }

    pub fn start(&self, interface: &str, filter: &str, name: &str) -> Result<Value, String> {
        let interface = interface.trim().to_string();
        let filter = filter.trim().to_string();
        let name = name.trim().to_string();
        if interface.is_empty() {
            return Err("请选择抓包网卡".to_string());
        }
        if interface.chars().any(|ch| ch == '\r' || ch == '\n' || ch == '\0') {
            return Err("网卡名称非法".to_string());
        }
        if filter.chars().any(|ch| ch == '\r' || ch == '\n' || ch == '\0') {
            return Err("抓包过滤器非法".to_string());
        }
        {
            let mut state = self.state.lock();
            if Self::is_running(&mut state.proc) {
                return Err("已有抓包任务在运行，请先停止".to_string());
            }
        }
        let Some(tshark_path) = self.toolbox.path("tshark") else {
            return Err("未找到 tshark，无法实时抓包".to_string());
        };
        let directory = paths::cache_dir().join("live");
        if let Err(err) = fs::create_dir_all(&directory) {
            return Err(format!("无法创建抓包目录: {err}"));
        }
        let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
        let safe: String = {
            let replaced = Regex::new(r"[^A-Za-z0-9._-]+")
                .map(|re| re.replace_all(&name, "_").to_string())
                .unwrap_or_default();
            replaced.chars().take(40).collect()
        };
        let safe = if safe.is_empty() {
            "capture".to_string()
        } else {
            safe
        };
        let target = directory.join(format!(
            "live-{stamp}-{safe}-{}.pcapng",
            random_hex(3)
        ));
        let mut command = Command::new(&tshark_path);
        command
            .arg("-i")
            .arg(&interface)
            .arg("-w")
            .arg(&target)
            .arg("-q");
        if !filter.is_empty() {
            command.arg("-f").arg(&filter);
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|err| format!("无法启动抓包: {err}"))?;
        std::thread::sleep(Duration::from_millis(500));
        if let Ok(Some(_status)) = child.try_wait() {
            let mut output = String::new();
            if let Some(mut stdout) = child.stdout.take() {
                let _ = stdout.read_to_string(&mut output);
            }
            if let Some(mut stderr) = child.stderr.take() {
                let mut err_text = String::new();
                let _ = stderr.read_to_string(&mut err_text);
                if !err_text.is_empty() {
                    if !output.is_empty() {
                        output.push('\n');
                    }
                    output.push_str(&err_text);
                }
            }
            let trimmed = output.trim();
            let message: String = trimmed
                .chars()
                .rev()
                .take(800)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            return Err(if message.trim().is_empty() {
                "抓包进程立即退出".to_string()
            } else {
                message
            });
        }
        {
            let mut state = self.state.lock();
            state.proc = Some(child);
            state.path = Some(target);
            state.interface = interface;
            state.filter = filter;
            state.started = Some(Instant::now());
            state.output.clear();
        }
        Ok(self.status())
    }

    pub fn stop(&self) -> Value {
        let proc = {
            let mut state = self.state.lock();
            state.proc.take()
        };
        let Some(mut child) = proc else {
            let mut state = self.state.lock();
            let running = Self::is_running(&mut state.proc);
            return Self::build_status(&mut state, running);
        };
        let running = match child.try_wait() {
            Ok(Some(_)) => false,
            Ok(None) | Err(_) => true,
        };
        if running {
            #[cfg(unix)]
            {
                let pid = child.id() as i32;
                unsafe {
                    libc::kill(pid, libc::SIGINT);
                }
            }
            #[cfg(not(unix))]
            {
                let _ = child.kill();
            }
            let deadline = Instant::now() + Duration::from_secs(6);
            let mut exited = false;
            while Instant::now() < deadline {
                match child.try_wait() {
                    Ok(Some(_)) => {
                        exited = true;
                        break;
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if !exited {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        let mut output = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            let _ = stdout.read_to_string(&mut output);
        }
        if let Some(mut stderr) = child.stderr.take() {
            let mut err_text = String::new();
            let _ = stderr.read_to_string(&mut err_text);
            if !err_text.is_empty() {
                if !output.is_empty() {
                    output.push('\n');
                }
                output.push_str(&err_text);
            }
        }
        let tail: String = {
            let chars: Vec<char> = output.chars().collect();
            let skip = chars.len().saturating_sub(2000);
            chars[skip..].iter().collect()
        };
        let mut state = self.state.lock();
        state.output = tail;
        state.proc = None;
        let elapsed = state
            .started
            .map(|started| {
                let secs = started.elapsed().as_secs_f64();
                (secs * 10.0).round() / 10.0
            })
            .unwrap_or(0.0);
        let mut status = Self::build_status(&mut state, false);
        status["elapsed"] = json!(elapsed);
        state.started = None;
        status
    }

    pub fn shutdown(&self) {
        let running = {
            let mut state = self.state.lock();
            Self::is_running(&mut state.proc)
        };
        if running {
            let _ = self.stop();
        }
    }
}
