//! Oracle parity checks for the W1f crypto / decryption handlers.
//!
//! Expected values were captured from ``python3 -m fnet -C <capture>
//! --features ... --json`` on the tracked sample captures.  The tests skip
//! when ``tshark`` is unavailable.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use fnet_core::config::Config;
use fnet_core::job::{Job, JobManager};
use fnet_core::tshark::ToolBox;
use fnet_features::handler_registry;
use parking_lot::Mutex;
use serde_json::{json, Map, Value};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
}

fn make_manager(dir: &Path) -> (JobManager, ToolBox) {
    let config = Arc::new(Config::new(Some(dir.join("config.ini"))));
    let toolbox = ToolBox::new(config.clone());
    let jobs = JobManager::with_handlers(
        config,
        toolbox.clone(),
        Arc::new(handler_registry()),
    )
    .with_cache_dir(dir.join("cache"));
    (jobs, toolbox)
}

fn wait_done(job: &Arc<Mutex<Job>>) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let status = job.lock().status.clone();
        if matches!(status.as_str(), "done" | "error" | "cancelled" | "paused") {
            assert_eq!(status, "done");
            return;
        }
        if Instant::now() > deadline {
            panic!("job did not finish in time (status={status})");
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn run_features(
    manager: &JobManager,
    capture: &PathBuf,
    features: &[&str],
) -> (Value, Value, String) {
    let selected: Vec<String> = features.iter().map(|s| s.to_string()).collect();
    let job = manager
        .submit(&capture.to_string_lossy(), &selected, Map::new(), 1)
        .expect("job created");
    wait_done(&job);
    let job_id = job.lock().id.clone();
    let found = manager
        .findings_for(&job_id, "", "", "", 5000)
        .expect("findings available");
    let job_dict = job.lock().as_dict();
    let report = std::fs::read_to_string(job_dict["report"].as_str().unwrap()).unwrap_or_default();
    (job_dict, found, report)
}

fn artifact_names(job: &Value) -> Vec<String> {
    let output_dir = Path::new(job["output_dir"].as_str().unwrap_or(""));
    let mut names = Vec::new();
    if let Ok(entries) = std::fs::read_dir(output_dir) {
        for entry in entries.flatten() {
            if entry.path().is_file() {
                names.push(entry.file_name().to_string_lossy().to_string());
            }
        }
    }
    names.sort();
    names
}

#[test]
fn quic_capture_matches_python_oracle() {
    let root = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let (manager, toolbox) = make_manager(temp.path());
    if toolbox.path("tshark").is_none() {
        eprintln!("skipping oracle test: tshark not available");
        return;
    }
    let capture = root.join("tests/data/quic.pcap");
    let (job, found, _report) = run_features(&manager, &capture, &["checkBox_24"]);
    assert_eq!(found["total"], 6);
    assert_eq!(
        found["kinds"],
        json!({"tls_fingerprint": 4, "protocol": 2})
    );
    let items = found["findings"].as_array().unwrap();
    let tls_fp = items
        .iter()
        .find(|item| item["extra"]["protocol"] == "tls")
        .unwrap();
    assert_eq!(tls_fp["frame"], "1");
    assert_eq!(
        tls_fp["summary"],
        "TLS 指纹 quic.example.org · JA4 t13d0103h3_0f2cb44170f4_b9a491fefe05"
    );
    assert_eq!(tls_fp["extra"]["sni"], "quic.example.org");
    assert_eq!(tls_fp["extra"]["ja3"], "9cd3a3df22ead6ac1977bf836d6ea964");
    let quic_conn = items
        .iter()
        .find(|item| item["summary"] == "QUIC 连接 quic.example.org")
        .unwrap();
    assert_eq!(
        quic_conn["detail"],
        "10.2.2.10:51000 → 10.2.2.20:443 · QUIC v1 (RFC 9000) (0x00000001) · ALPN h3 · 1 帧"
    );
    let initial = items
        .iter()
        .find(|item| item["extra"]["protocol"] == "quic")
        .unwrap();
    assert_eq!(initial["extra"]["dcid"], "0102030405060708");
    assert_eq!(
        initial["extra"]["ja4"],
        "q13d0103h3_0f2cb44170f4_b9a491fefe05"
    );
    let names = artifact_names(&job);
    for expected in [
        "quic_connections.csv",
        "quic_initial_fingerprints.csv",
        "tls_fingerprints.csv",
    ] {
        assert!(names.contains(&expected.to_string()), "{names:?}");
    }
    let csv = std::fs::read_to_string(
        Path::new(job["output_dir"].as_str().unwrap()).join("quic_connections.csv"),
    )
    .unwrap();
    assert!(csv.starts_with("客户端\t服务端\t版本\tSNI\tALPN\t帧\t字节\t包类型\n"));
    assert!(csv.contains("QUIC v1 (RFC 9000) (0x00000001)"));
}

#[test]
fn tls_deep_capture_matches_python_oracle() {
    let root = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let (manager, toolbox) = make_manager(temp.path());
    if toolbox.path("tshark").is_none() {
        eprintln!("skipping oracle test: tshark not available");
        return;
    }
    let capture = root.join("tests/data/tls_deep.pcap");
    let (job, found, report) = run_features(&manager, &capture, &["checkBox_24"]);
    assert_eq!(found["total"], 3);
    assert_eq!(found["kinds"], json!({"protocol": 2, "tls_fingerprint": 1}));
    let items = found["findings"].as_array().unwrap();
    let fp = &items[0];
    assert_eq!(fp["kind"], "tls_fingerprint");
    assert_eq!(fp["frame"], "4");
    assert_eq!(
        fp["summary"],
        "TLS 指纹 test.example.org · JA4 t13d0103h2_0f2cb44170f4_b9a491fefe05"
    );
    assert_eq!(
        fp["detail"],
        "10.1.1.1:40000 -> 10.1.1.2:443\nSNI: test.example.org\nJA3: 9cd3a3df22ead6ac1977bf836d6ea964\nJA4: t13d0103h2_0f2cb44170f4_b9a491fefe05\nJA4S: t120000_1301_000000000000\nJA3S: e8c07683aecf9b16e8e33f10a5161e4e"
    );
    assert_eq!(fp["extra"]["ja4s"], "t120000_1301_000000000000");
    assert_eq!(fp["extra"]["ja3s"], "e8c07683aecf9b16e8e33f10a5161e4e");
    let cert = items
        .iter()
        .find(|item| item["summary"] == "TLS 证书 test.example.org")
        .unwrap();
    assert_eq!(
        cert["detail"],
        "10.1.1.2:443 · 颁发者 test.example.org · SAN test.example.org, alt.example.org · 有效期 2026-11-17~2026-12-17"
    );
    let update = items
        .iter()
        .find(|item| item["summary"] == "TLS 1.3 KeyUpdate ×1")
        .unwrap();
    assert_eq!(update["level"], "warn");
    assert!(report.contains("未配置 TLS keylog 或私钥。"));
    assert!(report.contains("抓包中未出现 QUIC 协议，跳过"));
    let names = artifact_names(&job);
    assert!(names.contains(&"tls_fingerprints.csv".to_string()));
    let csv = std::fs::read_to_string(
        Path::new(job["output_dir"].as_str().unwrap()).join("tls_fingerprints.csv"),
    )
    .unwrap();
    assert!(csv.contains("4\t10.1.1.1:40000\t10.1.1.2:443\ttest.example.org"));
    assert!(csv.contains("t120000_1301_000000000000\te8c07683aecf9b16e8e33f10a5161e4e"));
}

#[test]
fn wifi_eapol_capture_matches_python_oracle() {
    let root = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let (manager, toolbox) = make_manager(temp.path());
    if toolbox.path("tshark").is_none() {
        eprintln!("skipping oracle test: tshark not available");
        return;
    }
    let capture = root.join("tests/data/wifi_eapol.pcap");
    let (job, found, _report) = run_features(&manager, &capture, &["checkBox_18"]);
    assert_eq!(found["total"], 3);
    assert_eq!(found["kinds"], json!({"protocol": 2, "hash": 1}));
    let items = found["findings"].as_array().unwrap();
    let handshake = &items[0];
    assert_eq!(
        handshake["summary"],
        "WPA 握手 aa:bb:cc:dd:ee:ff / 11:22:33:44:55:66: 完整握手 (M1-M4)"
    );
    assert!(handshake["detail"]
        .as_str()
        .unwrap()
        .contains("22000: WPA*02*33333333333333333333333333333333*aabbccddeeff*112233445566*746573746e6574*"));
    let pmkid = items
        .iter()
        .find(|item| item["kind"] == "hash")
        .unwrap();
    assert_eq!(pmkid["summary"], "WPA PMKID aabbccddeeff testnet");
    assert_eq!(
        pmkid["detail"],
        "WPA*01*00112233445566778899aabbccddeeff*aabbccddeeff*112233445566*746573746e6574***"
    );
    let sae = items
        .iter()
        .find(|item| item["summary"] == "WPA3/SAE 认证")
        .unwrap();
    assert_eq!(sae["level"], "warn");
    assert_eq!(sae["extra"]["akm"], "8");
    let names = artifact_names(&job);
    for expected in [
        "wifi.hc22000",
        "wifi_handshake.hc22000",
        "wifi_hashcat.txt",
        "wifi_pmkid.hc22000",
        "wifi_summary.txt",
    ] {
        assert!(names.contains(&expected.to_string()), "{names:?}");
    }
    let output_dir = Path::new(job["output_dir"].as_str().unwrap());
    let summary = std::fs::read_to_string(output_dir.join("wifi_summary.txt")).unwrap();
    assert!(summary.contains("PMKID 数量: 1"));
    assert!(summary.contains("可破解 EAPOL 握手: 1"));
    assert!(summary.contains("AKM: SAE"));
    let hashcat = std::fs::read_to_string(output_dir.join("wifi_hashcat.txt")).unwrap();
    assert!(hashcat.contains("# 未找到 hcxpcapngtool/hcxpcaptool；安装 hcxtools 后执行："));
    assert!(hashcat.contains("hashcat -m 22000 -a 0 wifi.hc22000"));
}

#[test]
fn rdp_and_openssl_report_missing_configuration() {
    let root = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let (manager, toolbox) = make_manager(temp.path());
    if toolbox.path("tshark").is_none() {
        eprintln!("skipping oracle test: tshark not available");
        return;
    }
    let rdp = root.join("tests/data/rdp.pcap");
    let (_job, found, report) = run_features(&manager, &rdp, &["checkBox_47"]);
    assert_eq!(found["total"], 0);
    assert!(report.contains("请在设置中指定 RDP 私钥或 Key log 文件"));

    let ntlm = root.join("tests/data/http_ntlm.pcap");
    let (_job, found, report) =
        run_features(&manager, &ntlm, &["checkBox_15", "checkBox_59"]);
    assert_eq!(found["total"], 0);
    assert!(report.contains("未配置 .cobaltstrike.beacon_keys，已保存候选密文；请在设置中指定密钥后重新分析"));
    assert!(report.contains("已跳过 1 个生成/明文工件（job.json）"));
    assert!(report.contains("未找到可分析的二进制文件"));
}
