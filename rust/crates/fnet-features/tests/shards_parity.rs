//! Sharding parity checks: `--shards N` must not change findings or kinds.

use std::path::PathBuf;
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
    shards: u32,
) -> (Value, Value, String) {
    let selected: Vec<String> = features.iter().map(|s| s.to_string()).collect();
    let job = manager
        .submit(&capture.to_string_lossy(), &selected, Map::new(), shards)
        .expect("job created");
    wait_done(&job);
    let job_id = job.lock().id.clone();
    let found = manager
        .findings_for(&job_id, "", "", "", 5000)
        .expect("findings available");
    let job_dict = job.lock().as_dict();
    let report = job_dict["report"]
        .as_str()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .unwrap_or_default();
    (job_dict, found, report)
}

fn normalised_findings(found: &Value) -> Vec<String> {
    let mut rows: Vec<String> = found["findings"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    json!({
                        "kind": item["kind"],
                        "level": item["level"],
                        "frame": item["frame"],
                        "summary": item["summary"],
                        "detail": item["detail"],
                        "extra": item["extra"],
                    })
                    .to_string()
                })
                .collect()
        })
        .unwrap_or_default();
    rows.sort();
    rows
}

fn frames_of(found: &Value) -> Vec<String> {
    let mut frames: Vec<String> = found["findings"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item["frame"].as_str())
                .filter(|frame| !frame.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    frames.sort();
    frames
}

#[test]
fn http_ntlm_shards_preserve_findings_and_use_shards() {
    let root = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let (manager, toolbox) = make_manager(temp.path());
    if toolbox.path("tshark").is_none() {
        eprintln!("skipping shard parity test: tshark not available");
        return;
    }
    let capture = root.join("tests/data/http_ntlm.pcap");
    for feature in ["checkBox_10", "checkBox_30"] {
        let (single_job, single_found, single_report) =
            run_features(&manager, &capture, &[feature], 1);
        let (shared_job, shared_found, shared_report) =
            run_features(&manager, &capture, &[feature], 4);
        assert_eq!(single_job["status"], "done");
        assert_eq!(shared_job["status"], "done");
        assert_eq!(single_job["shards"], 1);
        assert_eq!(shared_job["shards"], 4);
        assert_eq!(single_job["succeeded"], 1);
        assert_eq!(shared_job["succeeded"], 1);
        assert_eq!(shared_found["total"], single_found["total"], "{feature}");
        assert_eq!(shared_found["kinds"], single_found["kinds"], "{feature}");
        assert_eq!(
            normalised_findings(&shared_found),
            normalised_findings(&single_found),
            "{feature} findings differ between shards 1 and 4"
        );
        assert_eq!(
            frames_of(&shared_found),
            frames_of(&single_found),
            "{feature} frames differ between shards 1 and 4"
        );
        assert!(!single_report.contains("帧，按 4 片执行"), "{feature}");
        if feature == "checkBox_10" {
            assert!(shared_report.contains("帧，按 4 片执行"), "{feature}");
            assert!(shared_report.contains("[1/4] 帧 1-9"), "{feature}");
            assert!(shared_report.contains("[2/4] 帧 10-18"), "{feature}");
            assert!(shared_report.contains("[3/4] 帧 19-27"), "{feature}");
            assert!(shared_report.contains("[4/4] 帧 28-36"), "{feature}");
        } else {
            // Cross-frame correlation handlers (HTTP request/response pairing)
            // stay whole-capture until their state is preserved per shard.
            assert!(!shared_report.contains("帧，按 4 片执行"), "{feature}");
        }
    }
}

#[test]
fn keyword_scan_max_hits_counts_duplicate_matches_in_frame() {
    let root = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let (manager, toolbox) = make_manager(temp.path());
    if toolbox.path("tshark").is_none() {
        eprintln!("skipping shard parity test: tshark not available");
        return;
    }
    let capture = root.join("tests/data/http_ntlm.pcap");
    let mut params = Map::new();
    params.insert("max_hits".into(), json!(2));
    params.insert("auto_regex".into(), json!(false));
    params.insert("keywords".into(), json!("[A-Za-z]+"));
    let run = |shards: u32| {
        let job = manager
            .submit(
                &capture.to_string_lossy(),
                &["checkBox_10".to_string()],
                params.clone(),
                shards,
            )
            .expect("job created");
        wait_done(&job);
        let job_id = job.lock().id.clone();
        manager.findings_for(&job_id, "", "", "", 5000).unwrap()
    };
    let single = run(1);
    let shared = run(4);
    assert_eq!(single["total"], 1, "{single}");
    assert_eq!(shared["total"], single["total"]);
    assert_eq!(normalised_findings(&shared), normalised_findings(&single));
}

#[test]
fn keyword_scan_max_hits_is_global_across_shards() {
    let root = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let (manager, toolbox) = make_manager(temp.path());
    if toolbox.path("tshark").is_none() {
        eprintln!("skipping shard parity test: tshark not available");
        return;
    }
    let capture = root.join("tests/data/http_ntlm.pcap");
    let mut params = Map::new();
    params.insert("max_hits".into(), json!(1));
    let run = |shards: u32| {
        let job = manager
            .submit(
                &capture.to_string_lossy(),
                &["checkBox_10".to_string()],
                params.clone(),
                shards,
            )
            .expect("job created");
        wait_done(&job);
        let job_id = job.lock().id.clone();
        manager.findings_for(&job_id, "", "", "", 5000).unwrap()
    };
    let single = run(1);
    let shared = run(4);
    assert_eq!(shared["total"], single["total"]);
    assert!(single["total"].as_u64().unwrap_or(0) <= 1, "{single}");
    assert_eq!(normalised_findings(&shared), normalised_findings(&single));
}

#[test]
fn dns_arp_icmp_native_keyword_scan_shards_preserve_findings() {
    let root = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let (manager, toolbox) = make_manager(temp.path());
    if toolbox.path("tshark").is_none() {
        eprintln!("skipping shard parity test: tshark not available");
        return;
    }
    let capture = root.join("tests/data/dns_arp_icmp.pcap");
    let (single_job, single_found, _) = run_features(&manager, &capture, &["checkBox_10"], 1);
    let (shared_job, shared_found, shared_report) =
        run_features(&manager, &capture, &["checkBox_10"], 4);
    assert_eq!(single_job["status"], "done");
    assert_eq!(shared_job["status"], "done");
    assert_eq!(shared_job["shards"], 4);
    assert_eq!(single_found["total"], 11);
    assert_eq!(shared_found["total"], 11);
    assert_eq!(shared_found["kinds"], json!({"other": 9, "flag": 2}));
    assert_eq!(
        normalised_findings(&shared_found),
        normalised_findings(&single_found)
    );
    assert_eq!(frames_of(&shared_found), frames_of(&single_found));
    assert!(shared_report.contains("关键字检测: 8 帧，按 4 片执行"));
    assert!(shared_report.contains("[1/4] 帧 1-2"));
    assert!(shared_report.contains("[4/4] 帧 7-8"));
}

#[test]
fn smb2_deep_shards_deduplicate_flags() {
    let root = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let (manager, toolbox) = make_manager(temp.path());
    if toolbox.path("tshark").is_none() {
        eprintln!("skipping shard parity test: tshark not available");
        return;
    }
    let capture = root.join("tests/data/smb2_deep.pcap");
    let (single_job, single_found, _) = run_features(&manager, &capture, &["checkBox_10"], 1);
    let (shared_job, shared_found, shared_report) =
        run_features(&manager, &capture, &["checkBox_10"], 4);
    assert_eq!(single_job["status"], "done");
    assert_eq!(shared_job["status"], "done");
    assert_eq!(shared_found["total"], single_found["total"]);
    assert_eq!(shared_found["kinds"], single_found["kinds"]);
    assert_eq!(
        normalised_findings(&shared_found),
        normalised_findings(&single_found)
    );
    assert_eq!(frames_of(&shared_found), frames_of(&single_found));
    assert!(shared_report.contains("关键字检测: 20 帧，按 4 片执行"));
}

#[test]
fn non_shardable_feature_ignores_shards() {
    let root = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let (manager, toolbox) = make_manager(temp.path());
    if toolbox.path("tshark").is_none() {
        eprintln!("skipping shard parity test: tshark not available");
        return;
    }
    let capture = root.join("tests/data/dns_arp_icmp.pcap");
    let (single_job, single_found, single_report) =
        run_features(&manager, &capture, &["checkBox_20"], 1);
    let (shared_job, shared_found, shared_report) =
        run_features(&manager, &capture, &["checkBox_20"], 4);
    assert_eq!(single_job["status"], "done");
    assert_eq!(shared_job["status"], "done");
    assert_eq!(shared_job["shards"], 4);
    assert_eq!(shared_job["succeeded"], 1);
    assert_eq!(shared_found["total"], single_found["total"]);
    assert_eq!(shared_found["kinds"], single_found["kinds"]);
    assert_eq!(
        normalised_findings(&shared_found),
        normalised_findings(&single_found)
    );
    assert!(!single_report.contains("帧，按 4 片执行"));
    assert!(!shared_report.contains("帧，按 4 片执行"));
    assert!(shared_report.contains("分片执行：无状态功能按 4 个帧区间并行切片"));
}
