//! Oracle parity checks against the Python implementation's outputs.
//!
//! Expected values were captured from ``python3 -m fnet -C <capture>
//! --features ... --json`` on the tracked sample captures.  The tests skip
//! when ``tshark`` is unavailable.

use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use fnet_core::config::Config;
use fnet_core::job::{JobManager, Job};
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

fn make_manager(dir: &std::path::Path) -> (JobManager, ToolBox) {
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
) -> (Value, Value) {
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
    (job_dict, found)
}

fn tshark_major(toolbox: &ToolBox) -> u32 {
    let Some(path) = toolbox.path("tshark") else {
        return 0;
    };
    let Ok(output) = std::process::Command::new(path).arg("-v").output() else {
        return 0;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let first = text.lines().next().unwrap_or("");
    let Some(pos) = first.find("(Wireshark)") else {
        return 0;
    };
    first[pos + "(Wireshark)".len()..]
        .trim()
        .split(|ch: char| !ch.is_ascii_digit())
        .next()
        .and_then(|digits| digits.parse().ok())
        .unwrap_or(0)
}

fn summary(item: &Value) -> &str {
    item["summary"].as_str().unwrap_or("")
}

fn frame(item: &Value) -> &str {
    item["frame"].as_str().unwrap_or("")
}

#[test]
fn dns_capture_keyword_scan_matches_python_oracle() {
    let root = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let (manager, toolbox) = make_manager(temp.path());
    if toolbox.path("tshark").is_none() {
        eprintln!("skipping oracle test: tshark not available");
        return;
    }
    let capture = root.join("tests/data/dns_arp_icmp.pcap");
    let (job, found) = run_features(&manager, &capture, &["checkBox_10"]);
    assert_eq!(job["status"], "done");
    assert_eq!(found["total"], 11);
    assert_eq!(found["kinds"], json!({"other": 9, "flag": 2}));
    let items = found["findings"].as_array().unwrap();
    let flags: Vec<(&str, &str)> = items
        .iter()
        .filter(|item| item["kind"] == "flag")
        .map(|item| (frame(item), summary(item)))
        .collect();
    assert_eq!(
        flags,
        vec![("1", "flag{dns_tunnel}"), ("7", "flag{icmp_payload}")]
    );
    assert_eq!(
        summary(&items[0]),
        r"命中 (Zmxh[\w+/\=]+|TVpXR0[\w+/\=]+|MZWGCZ[\w+/\=]+)"
    );
    assert_eq!(frame(&items[0]), "1");
    assert_eq!(items[0]["detail"], "[DNS] (raw) …\u{1}\u{1}\u{1}\u{16}ZmxhZ3tkbnNfdHVubmVsfQ\u{7}example\u{3}com\u{1}\u{1}…");
    assert_eq!(
        summary(&items[1]),
        r"命中 (flag\{.+?\}|ctfshow\{.+?\}|hgame\{.+?\}|begin\{.+?\}|ctf\{.+?\})"
    );
    assert_eq!(items[1]["detail"], "[DNS] (base64) …flag{dns_tunnel}\u{7}±jjeyÊ&…");
    assert_eq!(items[3]["detail"], "[DNS] base64");
    let log_text = std::fs::read_to_string(job["report"].as_str().unwrap()).unwrap();
    assert!(log_text.contains("关键字检测：95 条规则"));
    assert!(log_text.contains("关键字检测完成，共 9 处命中"));
}

#[test]
fn http_capture_extract_matches_python_oracle() {
    let root = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let (manager, toolbox) = make_manager(temp.path());
    if toolbox.path("tshark").is_none() {
        eprintln!("skipping oracle test: tshark not available");
        return;
    }
    let capture = root.join("tests/data/http_ntlm.pcap");
    let (job, found) = run_features(&manager, &capture, &["checkBox_30"]);
    assert_eq!(job["status"], "done");
    assert_eq!(found["total"], 2);
    assert_eq!(found["kinds"], json!({"credential": 1, "http": 1}));
    let items = found["findings"].as_array().unwrap();
    assert_eq!(items[0]["kind"], "credential");
    assert_eq!(items[0]["frame"], "4");
    assert_eq!(items[0]["summary"], "Basic 认证 admin:P@ssw0rd");
    assert_eq!(items[0]["detail"], "GET http://ctf.local/admin/");
    assert_eq!(items[0]["extra"]["account"], "admin");
    assert_eq!(items[0]["extra"]["secret"], "P@ssw0rd");
    assert_eq!(items[0]["extra"]["host"], "ctf.local");
    assert_eq!(items[0]["extra"]["protocol"], "http");
    assert_eq!(items[1]["kind"], "http");
    assert_eq!(items[1]["frame"], "24");
    assert_eq!(items[1]["summary"], "POST http://ctf.local/shell.php");
    assert_eq!(items[1]["extra"]["host"], "ctf.local");
    assert_eq!(items[1]["extra"]["success"], "0");
    let log_text = std::fs::read_to_string(job["report"].as_str().unwrap()).unwrap();
    assert!(log_text.contains("HTTP 请求 6 条，响应 6 条"));
    assert!(log_text.contains("帧 4 admin:P@ssw0rd"));
    assert!(log_text.contains("帧 24 [200] http://ctf.local/shell.php pass="));
}

#[test]
fn default_pcap_features_match_python_oracle() {
    let root = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let (manager, toolbox) = make_manager(temp.path());
    if toolbox.path("tshark").is_none() {
        eprintln!("skipping oracle test: tshark not available");
        return;
    }
    let capture = root.join("tests/data/http_ntlm.pcap");
    let (job, found) = run_features(&manager, &capture, &["checkBox_10", "checkBox_30"]);
    assert_eq!(job["status"], "done");
    // Snapshot totals were captured with tshark 5.x; tshark 4.x (Ubuntu 24.04)
    // emits fewer keyword rows for this capture while Python produces the same
    // reduced set, so only pin the exact totals on tshark 5+.
    if tshark_major(&toolbox) >= 5 {
        assert_eq!(found["total"], 26);
        assert_eq!(
            found["kinds"],
            json!({"other": 22, "flag": 2, "credential": 1, "http": 1})
        );
    } else {
        assert!(found["total"].as_u64().unwrap_or(0) >= 4, "{found}");
    }
    let items = found["findings"].as_array().unwrap();
    let flags: Vec<(&str, &str)> = items
        .iter()
        .filter(|item| item["kind"] == "flag")
        .map(|item| (frame(item), summary(item)))
        .collect();
    assert_eq!(
        flags,
        vec![
            ("5", "flag{http_basic_auth}"),
            ("24", "flag{webshell_plain}")
        ]
    );
    assert_eq!(items[last(&items, "http")]["summary"], "POST http://ctf.local/shell.php");
}

fn last<'a>(items: &'a [Value], kind: &str) -> usize {
    items
        .iter()
        .rposition(|item| item["kind"] == kind)
        .expect("finding kind present")
}
