//! Log-handler robustness tests: empty, binary/non-UTF-8, mixed-ending,
//! over-long and malformed logs must finish without panicking or failing.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use fnet_core::config::Config;
use fnet_core::job::{Job, JobManager};
use fnet_core::logfile;
use fnet_core::tshark::ToolBox;
use fnet_features::handler_registry;
use fnet_features::logs;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{Map, Value};

fn isolate_home() -> PathBuf {
    static HOME: OnceLock<tempfile::TempDir> = OnceLock::new();
    let dir = HOME.get_or_init(|| {
        let dir = tempfile::tempdir().expect("temp home");
        std::env::set_var("FNET_HOME", dir.path());
        dir
    });
    dir.path().to_path_buf()
}

fn make_manager(dir: &std::path::Path) -> JobManager {
    isolate_home();
    let config = Arc::new(Config::new(Some(dir.join("config.ini"))));
    let toolbox = ToolBox::new(config.clone());
    JobManager::with_handlers(config, toolbox, Arc::new(handler_registry()))
        .with_cache_dir(dir.join("cache"))
}

fn wait_done(job: &Arc<Mutex<Job>>) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let status = job.lock().status.clone();
        if matches!(status.as_str(), "done" | "error" | "cancelled" | "paused") {
            assert_eq!(status, "done", "job failed: {}", job.lock().error);
            return job.lock().as_dict();
        }
        if Instant::now() > deadline {
            panic!("job did not finish in time (status={status})");
        }
        thread::sleep(Duration::from_millis(15));
    }
}

fn run_log(manager: &JobManager, path: &std::path::Path, features: &[&str]) -> (Value, Value) {
    let selected: Vec<String> = features.iter().map(|item| item.to_string()).collect();
    let job = manager
        .submit(&path.to_string_lossy(), &selected, Map::new(), 1)
        .expect("log job created");
    let dict = wait_done(&job);
    let job_id = dict["id"].as_str().unwrap().to_string();
    let findings = manager
        .findings_for(&job_id, "", "", "", 5000)
        .expect("findings available");
    (dict, findings)
}

fn read_report(dict: &Value) -> String {
    let path = dict["report"].as_str().unwrap_or("");
    assert!(!path.is_empty(), "report path missing: {dict}");
    fs::read_to_string(path).expect("report readable")
}

#[test]
fn log_handlers_survive_empty_and_malformed_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let manager = make_manager(dir.path());

    let empty = dir.path().join("empty.log");
    fs::write(&empty, b"").unwrap();
    let (dict, findings) = run_log(
        &manager,
        &empty,
        &["checkBox_61", "checkBox_62", "checkBox_63", "checkBox_64"],
    );
    assert_eq!(dict["status"], "done");
    assert_eq!(dict["succeeded"], 4);
    assert_eq!(dict["failed"], 0);
    assert_eq!(findings["total"], 0);
    let report = read_report(&dict);
    assert!(report.contains("日志中没有可解析的记录"), "{report}");

    let blank = dir.path().join("blank.log");
    fs::write(&blank, b"\xef\xbb\xbf\n \n\t\n").unwrap();
    let (dict, findings) = run_log(
        &manager,
        &blank,
        &["checkBox_61", "checkBox_62", "checkBox_63", "checkBox_64"],
    );
    assert_eq!(dict["succeeded"], 4);
    assert_eq!(dict["failed"], 0);
    assert_eq!(findings["total"], 0);

    let malformed = dir.path().join("malformed.log");
    let mut bytes: Vec<u8> = Vec::new();
    bytes.extend_from_slice(b"\xff\xfe broken bytes\r\n");
    bytes.extend_from_slice(b"999.1.1.1 256.1.1.1 1.2.3.4.5\r\n");
    bytes.extend_from_slice(b"password=secret user=alice flag{malformed_log_ok} ");
    bytes.extend_from_slice(&vec![b'x'; 30_000]);
    bytes.extend_from_slice(b"\r\n2026-02-30T99:99:99Z error impossible date\n");
    bytes.extend_from_slice(b"Jan  2 03:04:05 host sshd[1]: Failed password for root from 10.0.0.7 port 22 ssh2\n");
    fs::write(&malformed, &bytes).unwrap();
    let (dict, findings) = run_log(
        &manager,
        &malformed,
        &["checkBox_61", "checkBox_62", "checkBox_63", "checkBox_64"],
    );
    assert_eq!(dict["status"], "done");
    assert_eq!(dict["succeeded"], 4);
    assert_eq!(dict["failed"], 0);
    assert!(findings["total"].as_u64().unwrap() >= 1, "{findings}");
    let kinds = findings["kinds"].as_object().unwrap();
    assert!(kinds.contains_key("flag"), "{findings}");
    assert!(kinds.contains_key("credential"), "{findings}");
    let report = read_report(&dict);
    assert!(report.contains("日志格式"), "{report}");

    // The full default log feature set (including audit.correlate) also runs.
    let (dict, _) = run_log(
        &manager,
        &malformed,
        &[
            "checkBox_61",
            "checkBox_62",
            "checkBox_63",
            "checkBox_64",
            "checkBox_65",
        ],
    );
    assert_eq!(dict["status"], "done");
    assert_eq!(dict["succeeded"], 5);
    assert_eq!(dict["failed"], 0);

    // Single-record log: entity statistics must not divide by zero.
    let single = dir.path().join("single.log");
    fs::write(&single, b"hello\n").unwrap();
    let (dict, findings) = run_log(
        &manager,
        &single,
        &["checkBox_61", "checkBox_62", "checkBox_63", "checkBox_64"],
    );
    assert_eq!(dict["succeeded"], 4);
    assert_eq!(dict["failed"], 0);
    assert!(findings["findings"].is_array());

    // Wide CSV and deeply nested JSONL still finish cleanly.
    let headers: Vec<String> = (1..=200).map(|index| format!("c{index}")).collect();
    let row: Vec<String> = (1..=200).map(|index| index.to_string()).collect();
    let wide = dir.path().join("wide.csv");
    fs::write(&wide, format!("{}\n{}\n", headers.join(","), row.join(","))).unwrap();
    let (dict, _) = run_log(
        &manager,
        &wide,
        &["checkBox_61", "checkBox_62", "checkBox_63", "checkBox_64"],
    );
    assert_eq!(dict["succeeded"], 4);
    assert_eq!(dict["failed"], 0);

    let deep = dir.path().join("deep.jsonl");
    fs::write(
        &deep,
        concat!(
            "{\"time\":\"2026-01-02T03:04:05Z\",\"level\":\"error\",\"message\":\"boom\",\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":{\"g\":1}}}}}}}\n",
            "{\"message\":\"ok\",\"client_ip\":\"10.0.0.5\"}\n",
            "not json\n"
        ),
    )
    .unwrap();
    let (dict, findings) = run_log(
        &manager,
        &deep,
        &["checkBox_61", "checkBox_62", "checkBox_63", "checkBox_64"],
    );
    assert_eq!(dict["succeeded"], 4);
    assert_eq!(dict["failed"], 0);
    assert!(findings["findings"].is_array());
}

#[test]
fn entity_stats_boundaries_are_finite() {
    let empty = logfile::parse_text("", "empty.log");
    assert!(logs::entity_stats(&empty, "ip", None, None, 24, None).is_empty());

    let single = logfile::parse_text("hello\n", "single.log");
    let entries = logs::entity_stats(&single, "ip", None, None, 24, Some(10));
    for entry in &entries {
        assert!(entry.share.is_finite() && (0.0..=1.0).contains(&entry.share));
        assert!(entry.fail_rate.is_finite() && (0.0..=1.0).contains(&entry.fail_rate));
        assert!(entry.success_rate.is_finite() && (0.0..=1.0).contains(&entry.success_rate));
    }

    let text = concat!(
        "Jan  2 03:04:05 host sshd[1]: Failed password for root from 10.0.0.7 port 22 ssh2\n",
        "Jan  2 03:04:06 host sshd[1]: Failed password for admin from 10.0.0.7 port 22 ssh2\n",
        "Jan  2 03:04:07 host sshd[1]: Accepted password for admin from 10.0.0.8 port 22 ssh2\n",
        "Jan  2 03:04:08 host sshd[1]: Accepted password for guest from 10.0.0.8 port 22 ssh2\n",
    );
    let log = logfile::parse_text(text, "auth.log");
    let limited = logs::entity_stats(&log, "ip", None, None, 24, Some(1));
    assert!(limited.len() <= 1);
    for entry in &limited {
        assert!(entry.count >= 1);
        assert!(entry.share.is_finite() && entry.share <= 1.0);
        assert!(entry.fail_rate.is_finite() && entry.fail_rate <= 1.0);
        assert!(entry.success_rate.is_finite() && entry.success_rate <= 1.0);
    }
    assert!(logs::entity_stats(&log, "ip", None, None, 24, Some(0)).is_empty());

    let fail_re = Regex::new("Failed").unwrap();
    let success_re = Regex::new("Accepted").unwrap();
    let entries = logs::entity_stats(
        &log,
        "ip",
        Some(&fail_re),
        Some(&success_re),
        24,
        None,
    );
    assert!(!entries.is_empty());
    for entry in &entries {
        assert!(entry.share.is_finite() && entry.share <= 1.0);
        assert!(entry.fail_rate.is_finite() && entry.fail_rate <= 1.0);
        assert!(entry.success_rate.is_finite() && entry.success_rate <= 1.0);
    }
}
