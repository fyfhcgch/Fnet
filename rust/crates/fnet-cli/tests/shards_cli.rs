//! CLI smoke test for `--shards 4`.

use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

#[test]
fn cli_shards_four_runs_sharded_job() {
    let tshark_ok = Command::new("tshark")
        .arg("-v")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false);
    if !tshark_ok {
        eprintln!("skipping CLI shard test: tshark not available");
        return;
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..");
    let capture = root.join("tests/data/http_ntlm.pcap");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let home = std::env::temp_dir().join(format!(
        "fnet-cli-shards-{}-{stamp}",
        std::process::id()
    ));
    let output = Command::new(env!("CARGO_BIN_EXE_fnet"))
        .current_dir(&root)
        .env("FNET_HOME", &home)
        .args([
            "-C",
            capture.to_str().unwrap(),
            "--features",
            "checkBox_10,checkBox_30",
            "--shards",
            "4",
            "--json",
        ])
        .output()
        .expect("fnet binary runs");
    assert!(
        output.status.success(),
        "fnet failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let payload: Value = serde_json::from_slice(&output.stdout).expect("valid JSON output");
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["job"]["status"], "done");
    assert_eq!(payload["job"]["shards"], 4);
    assert_eq!(payload["job"]["succeeded"], 2);
    assert_eq!(payload["count"], 26);
    assert_eq!(
        payload["kinds"],
        serde_json::json!({"other": 22, "flag": 2, "credential": 1, "http": 1})
    );
    let report_path = payload["job"]["report"].as_str().expect("report path");
    let report = std::fs::read_to_string(report_path).expect("report readable");
    assert!(report.contains("分片执行：无状态功能按 4 个帧区间并行切片"));
    assert!(report.contains("关键字检测: 36 帧，按 4 片执行"));
    assert!(report.contains("[1/4] 帧 1-9"));
    assert!(report.contains("[4/4] 帧 28-36"));
    assert!(report.contains("HTTP数据提取: 36 帧，按 4 片执行"));
    let _ = std::fs::remove_dir_all(&home);
}
