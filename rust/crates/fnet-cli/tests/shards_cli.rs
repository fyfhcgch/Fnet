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
    let run = |shards: &str, label: &str| -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_fnet"))
            .current_dir(&root)
            .env("FNET_HOME", home.join(label))
            .args([
                "-C",
                capture.to_str().unwrap(),
                "--features",
                "checkBox_10,checkBox_30",
                "--shards",
                shards,
                "--json",
            ])
            .output()
            .expect("fnet binary runs");
        assert!(
            output.status.success(),
            "fnet failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("valid JSON output")
    };
    let single = run("1", "single");
    let payload = run("4", "sharded");
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["job"]["status"], "done");
    assert_eq!(payload["job"]["shards"], 4);
    assert_eq!(payload["job"]["succeeded"], 2);
    // Sharding must not change findings vs a single-shard run. Exact totals
    // are pinned only on tshark 5+: tshark 4.x (Ubuntu 24.04) emits fewer
    // keyword rows for this fixture, matching the Python oracle.
    assert_eq!(payload["count"], single["count"]);
    assert_eq!(payload["kinds"], single["kinds"]);
    let tshark_major = Command::new("tshark")
        .arg("-v")
        .output()
        .ok()
        .and_then(|output| {
            let text = String::from_utf8_lossy(&output.stdout);
            let first = text.lines().next().unwrap_or("").to_string();
            let pos = first.find("(Wireshark)")?;
            first[pos + "(Wireshark)".len()..]
                .trim()
                .split(|ch: char| !ch.is_ascii_digit())
                .next()
                .and_then(|digits| digits.parse::<u32>().ok())
        })
        .unwrap_or(0);
    if tshark_major >= 5 {
        assert_eq!(payload["count"], 26);
        assert_eq!(
            payload["kinds"],
            serde_json::json!({"other": 22, "flag": 2, "credential": 1, "http": 1})
        );
    }
    let report_path = payload["job"]["report"].as_str().expect("report path");
    let report = std::fs::read_to_string(report_path).expect("report readable");
    assert!(report.contains("分片执行：无状态功能按 4 个帧区间并行切片"));
    assert!(report.contains("关键字检测: 36 帧，按 4 片执行"));
    assert!(report.contains("[1/4] 帧 1-9"));
    assert!(report.contains("[4/4] 帧 28-36"));
    // HTTP extraction pairs requests with responses across frames, so it
    // stays whole-capture rather than being split across shards.
    assert!(!report.contains("HTTP数据提取: 36 帧，按 4 片执行"));
    let _ = std::fs::remove_dir_all(&home);
}
