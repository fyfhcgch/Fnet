//! Micro-benchmark for the WebUI backend endpoints.
//!
//! Usage: `backend_perf --case <name> [--iterations N]`
//!
//! Each run builds an isolated job fixture (large findings list, 64 MiB
//! historical report, 32 MiB artifact), calls one endpoint repeatedly through
//! the real router and reports cold/warm latency, response bytes and peak RSS
//! (so `backend_perf` can be wrapped in `/usr/bin/time -v` or compared across
//! revisions).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use fnet_core::config::Config;
use fnet_core::findings::{self, Finding};
use fnet_core::job::JobManager;
use fnet_core::logger::LogSink;
use fnet_core::tshark::ToolBox;
use fnet_features::handler_registry;
use fnet_web::{build_router, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Map, Value};
use tower::ServiceExt;

const TOKEN: &str = "bench-token";
const FINDINGS: usize = 5_000;
const LOG_LINES: usize = 2_000;
const REPORT_BYTES: usize = 64 * 1024 * 1024;
const ARTIFACT_BYTES: usize = 32 * 1024 * 1024;

fn rss_kb() -> (u64, u64) {
    let text = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut rss = 0u64;
    let mut hwm = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    (rss, hwm)
}

fn make_findings() -> Vec<Finding> {
    let mut out = Vec::with_capacity(FINDINGS);
    for index in 0..FINDINGS {
        let mut extra = BTreeMap::new();
        extra.insert("protocol".to_string(), "http".to_string());
        extra.insert("account".to_string(), format!("user{index}@lab"));
        extra.insert("stream".to_string(), format!("{}", index % 500));
        extra.insert("hash".to_string(), format!("{:064x}", index));
        let detail = format!(
            "request line {} GET /path/{}?q=needle-{} HTTP/1.1\r\nHost: example.test\r\nUser-Agent: bench\r\n{}",
            index,
            index,
            index,
            "x".repeat(240)
        );
        out.push(findings::make(
            "credential",
            &format!("bench finding {index} token=needle-{index}"),
            &(index + 1).to_string(),
            &detail,
            "good",
            "Benchmark",
            "checkBox_10",
            "",
            Some(extra),
        ));
    }
    out
}

fn write_history_job(root: &PathBuf, id: &str, findings: &[Finding], report_bytes: usize) {
    let dir = root.join(id);
    fs::create_dir_all(&dir).unwrap();
    let snapshot = json!({
        "id": id,
        "pcap": "/tmp/bench.pcapng",
        "pcap_name": "bench.pcapng",
        "kind": "pcap",
        "features": ["checkBox_10"],
        "feature_titles": ["关键字检测"],
        "params": {},
        "status": "done",
        "progress": 100,
        "created": "2026-01-01T00:00:00",
        "started": "2026-01-01T00:00:00",
        "finished": "2026-01-01T00:00:05",
        "succeeded": 1,
        "failed": 0,
        "completed": ["checkBox_10"],
        "feature_status": {"checkBox_10": "done"},
        "shards": 1,
        "report": dir.join("report.txt").to_string_lossy(),
        "report_markdown": dir.join("report.md").to_string_lossy(),
        "report_html": dir.join("report.html").to_string_lossy(),
        "findings": dir.join("findings.json").to_string_lossy(),
        "findings_csv": dir.join("findings.csv").to_string_lossy(),
        "findings_count": findings.len(),
    });
    fs::write(
        dir.join("job.json"),
        serde_json::to_string_pretty(&snapshot).unwrap(),
    )
    .unwrap();
    let payload = json!({
        "job": id,
        "count": findings.len(),
        "findings": findings.iter().map(findings::to_json).collect::<Vec<_>>(),
    });
    fs::write(
        dir.join("findings.json"),
        serde_json::to_string(&payload).unwrap(),
    )
    .unwrap();
    let mut annotations = Map::new();
    for index in (0..findings.len()).step_by(100) {
        annotations.insert(
            (index + 1).to_string(),
            json!({"status": "confirmed", "note": "bench note", "updated": "2026-01-01T00:00:00"}),
        );
    }
    fs::write(
        dir.join("annotations.json"),
        serde_json::to_string(&Value::Object(annotations)).unwrap(),
    )
    .unwrap();
    let mut report = fs::File::create(dir.join("report.txt")).unwrap();
    report.write_all(b"Fnet analysis report\n").unwrap();
    report.write_all(&vec![b'='; 60]).unwrap();
    report.write_all(b"\n").unwrap();
    let line = b"12:00:00 [*] bench log line padding padding padding padding padding padding\n";
    let mut written = 0usize;
    while written < report_bytes {
        let chunk = line.repeat(512);
        let take = chunk.len().min(report_bytes - written);
        report.write_all(&chunk[..take]).unwrap();
        written += take;
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    state: AppState,
    live_id: String,
    hist_id: String,
}

fn setup() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("FNET_HOME", dir.path().join("home"));
    let config = Arc::new(Config::new(Some(dir.path().join("config.ini"))));
    let toolbox = ToolBox::new(config.clone());
    let cache = dir.path().join("cache");
    let jobs = JobManager::with_handlers(
        config.clone(),
        toolbox.clone(),
        Arc::new(handler_registry()),
    )
    .with_cache_dir(cache.clone());
    let capture = dir.path().join("bench.log");
    fs::write(&capture, "hello\n").unwrap();
    let job = jobs
        .create(
            &capture.to_string_lossy(),
            &["checkBox_10".to_string()],
            Map::new(),
            1,
        )
        .unwrap();
    let live_id = job.lock().id.clone();
    let live_items = make_findings();
    {
        let guard = job.lock();
        for index in 0..LOG_LINES {
            guard.log.info(&format!(
                "bench log line {index} padding padding padding padding padding"
            ));
        }
        drop(guard);
        let mut guard = job.lock();
        guard.findings = live_items.clone();
        guard.status = "done".into();
        guard.progress = 100;
        guard.succeeded = 1;
        guard.finished = Some("2026-01-01T00:00:05".into());
    }
    let output = job.lock().output_dir.clone();
    {
        let mut artifact = fs::File::create(output.join("artifact-32mb.bin")).unwrap();
        let chunk = vec![0u8; 1024 * 1024];
        for _ in 0..(ARTIFACT_BYTES / chunk.len()) {
            artifact.write_all(&chunk).unwrap();
        }
    }
    let hist_id = "0123456789abcdef".to_string();
    let hist_items = make_findings();
    write_history_job(&cache.join("jobs"), &hist_id, &hist_items, REPORT_BYTES);
    for index in 0..30u32 {
        let id = format!("{:016x}", 0x1000 + index);
        let small = vec![hist_items[0].clone()];
        write_history_job(&cache.join("jobs"), &id, &small, 512);
    }
    let state = AppState::new(config, toolbox, jobs).with_token(TOKEN);
    Fixture {
        _dir: dir,
        state,
        live_id,
        hist_id,
    }
}

async fn drain_response(response: axum::response::Response) -> usize {
    let mut total = 0usize;
    let mut stream = response.into_body().into_data_stream();
    while let Some(chunk) = futures_util::StreamExt::next(&mut stream).await {
        if let Ok(bytes) = chunk {
            total += bytes.len();
        } else {
            break;
        }
    }
    total
}

fn main() {
    let mut case = String::new();
    let mut iterations = 8usize;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--case" => case = args.next().unwrap_or_default(),
            "--iterations" | "-n" => {
                iterations = args.next().and_then(|v| v.parse().ok()).unwrap_or(8).max(1)
            }
            other => {
                if case.is_empty() {
                    case = other.to_string();
                }
            }
        }
    }
    if case.is_empty() {
        eprintln!("usage: backend_perf --case <findings-live|findings-hist|findings-filter|report-live-md|report-live-html|report-hist-html|jobs-poll|jobs-poll-cursor|history-list|history-detail-64mb|download-32mb|download-zip-32mb> [--iterations N]");
        std::process::exit(2);
    }
    let fixture = setup();
    let router = build_router(fixture.state.clone());
    let uri = match case.as_str() {
        "findings-live" => format!("/api/findings?job={}", fixture.live_id),
        "findings-hist" => format!("/api/findings?job={}", fixture.hist_id),
        "findings-filter" => format!("/api/findings?job={}&q=needle-4321", fixture.live_id),
        "report-live-md" => format!("/api/report?job={}&format=md", fixture.live_id),
        "report-live-html" => format!("/api/report?job={}&format=html", fixture.live_id),
        "report-hist-html" => format!("/api/report?job={}&format=html", fixture.hist_id),
        "jobs-poll" => format!("/api/jobs/{}?cursor=0", fixture.live_id),
        "jobs-poll-cursor" => format!("/api/jobs/{}?cursor=1990", fixture.live_id),
        "history-list" => "/api/history".to_string(),
        "history-detail-64mb" => format!("/api/history/{}", fixture.hist_id),
        "download-32mb" => format!(
            "/api/download?job={}&path=artifact-32mb.bin",
            fixture.live_id
        ),
        "download-zip-32mb" => format!("/api/download?job={}", fixture.live_id),
        other => {
            eprintln!("unknown case: {other}");
            std::process::exit(2);
        }
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut samples = Vec::with_capacity(iterations);
        let mut response_bytes = 0usize;
        let mut status = StatusCode::OK;
        for index in 0..=iterations {
            let started = Instant::now();
            let request = Request::builder()
                .uri(&uri)
                .header("X-Fnet-Token", TOKEN)
                .body(Body::empty())
                .unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            status = response.status();
            let bytes = drain_response(response).await;
            let elapsed = started.elapsed().as_secs_f64() * 1000.0;
            if index == 0 {
                response_bytes = bytes;
            } else {
                samples.push(elapsed);
            }
        }
        samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let median = samples[samples.len() / 2];
        let min = samples[0];
        let (rss, hwm) = rss_kb();
        println!(
            "{}",
            serde_json::to_string(&json!({
                "case": case,
                "uri": uri,
                "status": status.as_u16(),
                "iterations": iterations,
                "median_ms": (median * 1000.0).round() / 1000.0,
                "min_ms": (min * 1000.0).round() / 1000.0,
                "response_bytes": response_bytes,
                "rss_kb": rss,
                "hwm_kb": hwm,
            }))
            .unwrap()
        );
    });
}
