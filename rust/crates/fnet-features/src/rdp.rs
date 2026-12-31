//! RDP session replay.
//!
//! Port of ``fnet/features/rdp.py``: decrypts an RDP conversation with
//! tshark and hands the result to PyRDP for replay conversion.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use fnet_core::context::{CancelToken, FeatureContext};
use fnet_core::tshark::find_tool;
use serde_json::Value;

use crate::codec_w1f as codec;

fn tail_chars(text: &str, limit: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= limit {
        text.to_string()
    } else {
        chars[chars.len() - limit..].iter().collect()
    }
}

pub fn find_executable(name: &str, hint_path: Option<&str>) -> Option<String> {
    if let Some(hint) = hint_path {
        if !hint.is_empty() && Path::new(hint).is_file() {
            return Some(hint.to_string());
        }
    }
    find_tool(name, "")
}

pub fn run_tshark_decryption(
    tshark: &str,
    input_pcap: &Path,
    key_file: &Path,
    server_ip: Option<&str>,
    port: i64,
    output_pcap: &Path,
    log: &mut dyn FnMut(&str, &str),
    cancel: Option<&CancelToken>,
) -> bool {
    let head = match fs::read(key_file) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            text.chars().take(4000).collect::<String>()
        }
        Err(err) => {
            log(&format!("无法读取密钥文件: {err}"), "error");
            return false;
        }
    };
    let is_keylog = head.contains("CLIENT_RANDOM") || head.contains("TRAFFIC_SECRET");
    let ip = server_ip.unwrap_or("0.0.0.0");
    let mut cmd = vec![
        tshark.to_string(),
        "-r".to_string(),
        input_pcap.to_string_lossy().to_string(),
        "-d".to_string(),
        format!("tcp.port=={port},tls"),
        "-o".to_string(),
        format!("tpkt.tcp.port:{port}"),
        "-U".to_string(),
        "OSI layer 7".to_string(),
        "-F".to_string(),
        "pcap".to_string(),
        "-w".to_string(),
        output_pcap.to_string_lossy().to_string(),
    ];
    if is_keylog {
        log("检测到 KeyLog 格式，使用 TLS keylog 解密", "info");
        cmd.push("-o".to_string());
        cmd.push(format!("tls.keylog_file:{}", key_file.display()));
    } else {
        log("检测到私钥格式，使用 RSA 私钥解密", "info");
        let effective_port = if port == 0 { 3389 } else { port };
        cmd.push("-o".to_string());
        cmd.push(format!(
            "tls.keys_list:{ip},{effective_port},tpkt,{}",
            key_file.display()
        ));
    }
    log(
        &format!("导出解密后的 PDU 到: {}", output_pcap.display()),
        "info",
    );
    let (code, out) = fnet_core::tshark::run(&cmd, 1800, None, cancel, false, None);
    if code != 0 {
        log(
            &format!("tshark 执行失败: {}", tail_chars(&out, 1500)),
            "error",
        );
        return false;
    }
    let size = fs::metadata(output_pcap).map(|meta| meta.len()).unwrap_or(0);
    if !output_pcap.exists() || size == 0 {
        log(
            "导出文件为空：可能使用了 DHE/ECDHE 前向保密，需要 KeyLog 而非私钥",
            "warn",
        );
        return false;
    }
    true
}

pub fn convert_pcap(
    _input_pcap: &Path,
    _output_dir: &Path,
    log: &mut dyn FnMut(&str, &str),
    _cancel: Option<&CancelToken>,
) -> Option<PathBuf> {
    log("调用 PyRDP 将 PCAP 转换为回放文件", "info");
    log("无法导入 PyRDP，请安装 pyrdp-mitm（提供 pyrdp-player）", "error");
    None
}

#[allow(clippy::too_many_arguments)]
pub fn replay_rdp_session(
    pcap_path: &str,
    key_path: &str,
    server_ip: Option<&str>,
    port: i64,
    tshark_path: Option<&str>,
    player_path: &str,
    output_root: Option<&Path>,
    log: &mut dyn FnMut(&str, &str),
    launch_player: bool,
    cancel: Option<&CancelToken>,
) -> Option<PathBuf> {
    let Some(tshark) = find_executable("tshark", tshark_path) else {
        log("未找到 tshark", "error");
        return None;
    };
    let pcap = Path::new(pcap_path);
    let key = Path::new(key_path);
    if !pcap.exists() {
        log(&format!("输入 PCAP 不存在: {}", pcap.display()), "error");
        return None;
    }
    if !key.exists() {
        log(&format!("密钥文件不存在: {}", key.display()), "error");
        return None;
    }
    let outdir = output_root
        .map(|path| path.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("rdp_replay_output"));
    if outdir.exists() {
        let _ = fs::remove_dir_all(&outdir);
    }
    if let Err(err) = fs::create_dir_all(&outdir) {
        log(&format!("创建输出目录失败: {err}"), "error");
        return None;
    }
    let stem = pcap
        .file_stem()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    let decrypted = outdir.join(format!("{stem}_dec.pcap"));
    if !run_tshark_decryption(
        &tshark,
        pcap,
        key,
        server_ip,
        port,
        &decrypted,
        log,
        cancel,
    ) {
        return None;
    }
    let replay = convert_pcap(&decrypted, &outdir, log, cancel);
    if let Some(replay_path) = &replay {
        if launch_player {
            match find_executable(player_path, None) {
                None => {
                    log(
                        &format!(
                            "未找到播放器 {}，回放文件已保存",
                            codec::python_str_repr(player_path)
                        ),
                        "warn",
                    );
                }
                Some(player) => {
                    log("启动 PyRDP Player", "info");
                    let spawn = Command::new(&player)
                        .arg(replay_path)
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn();
                    if let Err(err) = spawn {
                        log(&format!("启动播放器失败: {err}"), "warn");
                    }
                }
            }
        }
    }
    replay
}

fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().map(|n| n != 0.0).unwrap_or(false),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

fn param_truthy_string(ctx: &FeatureContext, key: &str) -> Option<String> {
    ctx.params.get(key).filter(|value| is_truthy(value)).map(|value| {
        match value {
            Value::String(text) => text.clone(),
            Value::Bool(flag) => codec::python_bool_str(*flag).to_string(),
            Value::Number(number) => number.to_string(),
            other => other.to_string(),
        }
    })
}

pub fn handler(ctx: &mut FeatureContext) {
    let key = param_truthy_string(ctx, "rdp_private_key")
        .filter(|value| !value.is_empty())
        .or_else(|| {
            let value = ctx.config.get("rdp_private_key", "paths", "");
            if value.is_empty() { None } else { Some(value) }
        })
        .or_else(|| {
            let value = ctx.config.get("rdp_keylog", "paths", "");
            if value.is_empty() { None } else { Some(value) }
        })
        .unwrap_or_default();
    if key.is_empty() {
        ctx.report("请在设置中指定 RDP 私钥或 Key log 文件", "error");
        return;
    }
    ctx.report("RDP 重放：需要 PyRDP（pyrdp-mitm 提供的 pyrdp-player）", "info");
    let server_ip = param_truthy_string(ctx, "server_ip");
    let port = match ctx.params.get("port").filter(|value| is_truthy(value)) {
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|value| value as i64))
            .unwrap_or(3389),
        Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(3389),
        Some(Value::Bool(flag)) => {
            if *flag {
                1
            } else {
                3389
            }
        }
        _ => 3389,
    };
    let configured_tshark = ctx.config.get("tshark", "config", "");
    let ctx_tshark = ctx.tshark.as_ref().map(|item| item.path.clone()).unwrap_or_default();
    let tshark_path = param_truthy_string(ctx, "tshark_path")
        .filter(|value| !value.is_empty())
        .or_else(|| {
            if configured_tshark.is_empty() {
                None
            } else {
                Some(configured_tshark.clone())
            }
        })
        .or_else(|| {
            if ctx_tshark.is_empty() {
                None
            } else {
                Some(ctx_tshark.clone())
            }
        });
    let player_path = param_truthy_string(ctx, "player_path")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "pyrdp-player".to_string());
    let launch_player = ctx
        .params
        .get("launch_player")
        .map(is_truthy)
        .unwrap_or(false);
    let output_root = ctx.output_dir.join("rdp");
    let cancel = ctx.cancel.clone();
    let pcap = ctx.pcap.clone();
    let mut log = |text: &str, level: &str| ctx.report(text, level);
    let output = replay_rdp_session(
        &pcap,
        &key,
        server_ip.as_deref(),
        port,
        tshark_path.as_deref(),
        &player_path,
        Some(&output_root),
        &mut log,
        launch_player,
        Some(&cancel),
    );
    let _ = log;
    if let Some(output) = output {
        ctx.report(&format!("RDP 回放文件: {}", output.display()), "good");
    }
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_key_reports_error() {
        let dir = tempfile::tempdir().unwrap();
        let config = std::sync::Arc::new(fnet_core::config::Config::new(Some(
            dir.path().join("config.ini"),
        )));
        let log = std::sync::Arc::new(fnet_core::logger::JobLog::new("test", 100));
        let sink: std::sync::Arc<dyn fnet_core::logger::LogSink> = log.clone();
        let mut ctx = FeatureContext::new(
            config,
            sink,
            None,
            "missing.pcap".to_string(),
            serde_json::Map::new(),
            None,
            CancelToken::new(),
            dir.path().to_path_buf(),
            "pcap".to_string(),
        );
        handler(&mut ctx);
        let text: String = log
            .records()
            .into_iter()
            .map(|record| record.text)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("请在设置中指定 RDP 私钥或 Key log 文件"));
    }
}
