//! WebUI `/api/stream` (follow TCP/UDP stream) contract tests.

mod common;

use axum::http::StatusCode;
use common::*;
use fnet_core::tshark::find_tool;
use fnet_web::build_router;
use serde_json::Value;
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("tests")
        .join("data")
        .join(name)
}

fn tshark_available() -> bool {
    find_tool("tshark", "").is_some()
}

#[tokio::test]
async fn stream_endpoint_follows_tcp_and_udp_streams() {
    if !tshark_available() {
        return;
    }
    let (dir, state) = test_state();
    let router = build_router(state);

    let http_capture = dir.path().join("http_ntlm.pcap");
    std::fs::copy(fixture("http_ntlm.pcap"), &http_capture).unwrap();
    let http_job = analyze(&router, &http_capture, &["checkBox_10"]).await;

    let (status, headers, bytes) = get(
        &router,
        &format!("/api/stream?job={http_job}&frame=1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&bytes));
    assert!(header(&headers, "content-type").contains("application/json"));
    assert_eq!(header(&headers, "cache-control"), "no-store");
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(body["job"], http_job);
    assert_eq!(body["frame"], 1);
    assert_eq!(body["protocol"], "tcp");
    assert_eq!(body["stream"], 0);
    assert_eq!(body["format"], "ascii");
    assert_eq!(body["encoding"], "utf-8");
    assert_eq!(body["truncated"], false);
    assert_eq!(body["limit"], 4 * 1024 * 1024);
    let text = body["text"].as_str().unwrap();
    assert_eq!(body["bytes"], text.len() as u64);
    assert!(text.contains("Follow: tcp,ascii"), "{text}");
    assert!(text.contains("Node 0: 10.0.0.5:40001"), "{text}");
    assert!(text.contains("GET /admin/ HTTP/1.1"), "{text}");
    assert!(text.contains("HTTP/1.1 200 OK"), "{text}");
    assert!(text.contains("flag{http_basic_auth}"), "{text}");

    let (status, second) = get_json(&router, &format!("/api/stream?job={http_job}&frame=9")).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["protocol"], "tcp");
    assert_eq!(second["stream"], 1);
    assert!(second["text"]
        .as_str()
        .unwrap()
        .contains("Follow: tcp,ascii"));

    let (status, raw) =
        get_json(&router, &format!("/api/stream?job={http_job}&frame=1&format=raw")).await;
    assert_eq!(status, StatusCode::OK, "{raw}");
    assert_eq!(raw["protocol"], "tcp");
    assert_eq!(raw["stream"], 0);
    assert_eq!(raw["format"], "raw");
    assert_eq!(raw["encoding"], "hex");
    assert_eq!(raw["truncated"], false);
    let raw_text = raw["text"].as_str().unwrap();
    assert!(raw_text.contains("Follow: tcp,raw"), "{raw_text}");
    assert!(raw_text.contains("474554202f61646d696e2f"), "{raw_text}");

    let dns_capture = dir.path().join("dns_arp_icmp.pcap");
    std::fs::copy(fixture("dns_arp_icmp.pcap"), &dns_capture).unwrap();
    let dns_job = analyze(&router, &dns_capture, &["checkBox_10"]).await;
    let (status, udp) = get_json(&router, &format!("/api/stream?job={dns_job}&frame=1")).await;
    assert_eq!(status, StatusCode::OK, "{udp}");
    assert_eq!(udp["ok"], true);
    assert_eq!(udp["protocol"], "udp");
    assert_eq!(udp["stream"], 0);
    assert_eq!(udp["format"], "ascii");
    let udp_text = udp["text"].as_str().unwrap();
    assert!(udp_text.contains("Follow: udp,ascii"), "{udp_text}");
    assert!(udp_text.contains("Node 0: 10.0.0.5:5353"), "{udp_text}");

    // A frame that carries neither TCP nor UDP (ARP in this fixture).
    let (status, non_stream) =
        get_json(&router, &format!("/api/stream?job={dns_job}&frame=4")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(non_stream["ok"], false);
    let message = non_stream["error"].as_str().unwrap();
    assert!(message.contains("不是 TCP/UDP"), "{message}");

    let (status, icmp) =
        get_json(&router, &format!("/api/stream?job={dns_job}&frame=7")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(icmp["ok"], false);
    assert!(icmp["error"].as_str().unwrap().contains("不是 TCP/UDP"));
}

#[tokio::test]
async fn stream_endpoint_validates_params_auth_and_jobs() {
    if !tshark_available() {
        return;
    }
    let (dir, state) = test_state();
    let router = build_router(state);
    let capture = dir.path().join("http_ntlm.pcap");
    std::fs::copy(fixture("http_ntlm.pcap"), &capture).unwrap();
    let job_id = analyze(&router, &capture, &["checkBox_10"]).await;

    let (status, body) = get_json(&router, &format!("/api/stream?job={job_id}&frame=abc")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "帧号无效");

    let (status, body) = get_json(&router, &format!("/api/stream?job={job_id}")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "帧号无效");

    let (status, body) = get_json(&router, &format!("/api/stream?job={job_id}&frame=0")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "帧号无效");

    let (status, body) =
        get_json(&router, &format!("/api/stream?job={job_id}&frame=1&format=hex")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "format 仅支持 ascii 或 raw");

    let (status, body) =
        get_json(&router, &format!("/api/stream?job={job_id}&frame=99999")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "抓包中没有帧 99999");

    let (status, body) =
        get_json(&router, "/api/stream?job=0123456789abcdef&frame=1").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "任务不存在或流量包已被删除");

    for job in ["../../etc/passwd", "..%2F..%2Fetc%2Fpasswd", "not-hex", ""] {
        let (status, body) =
            get_json(&router, &format!("/api/stream?job={job}&frame=1")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "job={job}: {body}");
        assert_eq!(body["ok"], false);
        assert_eq!(body["error"], "任务不存在或流量包已被删除");
    }

    let (status, body) = get_json_no_token(
        &router,
        &format!("/api/stream?job={job_id}&frame=1"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "无效的访问令牌，请刷新页面");

    let (status, body) = get_json_no_token(
        &router,
        &format!("/api/stream?job={job_id}&frame=1&token={TOKEN}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["protocol"], "tcp");

    // A log job has an input path but tshark cannot read it as a capture.
    let log = write_log(dir.path(), "stream.log", "2026-01-02T03:04:05Z info hello\n");
    let log_job = analyze(&router, &log, &["checkBox_61"]).await;
    let (status, body) = get_json(&router, &format!("/api/stream?job={log_job}&frame=1")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["ok"], false);
    let message = body["error"].as_str().unwrap();
    assert!(message.contains("无法读取抓包"), "{message}");
}
