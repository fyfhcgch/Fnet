//! Shared helpers for the `fnet-web` integration tests.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::Router;
use fnet_core::config::Config;
use fnet_core::job::JobManager;
use fnet_core::tshark::ToolBox;
use fnet_features::handler_registry;
use fnet_web::AppState;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

pub const TOKEN: &str = "test-token";

pub fn isolate_home() -> PathBuf {
    static HOME: OnceLock<tempfile::TempDir> = OnceLock::new();
    let dir = HOME.get_or_init(|| {
        let dir = tempfile::tempdir().expect("temp home");
        std::env::set_var("FNET_HOME", dir.path());
        dir
    });
    dir.path().to_path_buf()
}

pub fn test_state() -> (tempfile::TempDir, AppState) {
    isolate_home();
    let dir = tempfile::tempdir().unwrap();
    let config = Arc::new(Config::new(Some(dir.path().join("config.ini"))));
    let toolbox = ToolBox::new(config.clone());
    let jobs = JobManager::with_handlers(
        config.clone(),
        toolbox.clone(),
        Arc::new(handler_registry()),
    )
    .with_cache_dir(dir.path().join("cache"));
    let state = AppState::new(config, toolbox, jobs).with_token(TOKEN);
    (dir, state)
}

pub async fn send(
    router: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Vec<u8>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("X-Fnet-Token", token);
    }
    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
    }
    let response = router
        .clone()
        .oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, bytes)
}

pub async fn get(router: &Router, uri: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
    send(router, "GET", uri, Some(TOKEN), &[], Vec::new()).await
}

pub async fn get_no_token(router: &Router, uri: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
    send(router, "GET", uri, None, &[], Vec::new()).await
}

pub async fn get_json_no_token(router: &Router, uri: &str) -> (StatusCode, Value) {
    let (status, _headers, bytes) = get_no_token(router, uri).await;
    let value = serde_json::from_slice(&bytes).unwrap_or_else(|err| {
        panic!(
            "GET {uri} returned non-JSON ({err}): {}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, value)
}

pub async fn get_json(router: &Router, uri: &str) -> (StatusCode, Value) {
    let (status, _headers, bytes) = get(router, uri).await;
    let value = serde_json::from_slice(&bytes).unwrap_or_else(|err| {
        panic!(
            "GET {uri} returned non-JSON ({err}): {}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, value)
}

pub async fn post_json(router: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    post_raw(
        router,
        uri,
        Some("application/json"),
        body.to_string().into_bytes(),
    )
    .await
}

pub async fn post_raw(
    router: &Router,
    uri: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    let headers: Vec<(&str, &str)> = content_type
        .map(|value| vec![("Content-Type", value)])
        .unwrap_or_default();
    let (status, _headers, bytes) = send(router, "POST", uri, Some(TOKEN), &headers, body).await;
    let value = serde_json::from_slice(&bytes).unwrap_or_else(|err| {
        panic!(
            "POST {uri} returned non-JSON ({err}): {}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, value)
}

pub async fn post_json_no_token(router: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let (status, _headers, bytes) = send(
        router,
        "POST",
        uri,
        None,
        &[("Content-Type", "application/json")],
        body.to_string().into_bytes(),
    )
    .await;
    let value = serde_json::from_slice(&bytes).unwrap_or_else(|err| {
        panic!(
            "POST {uri} returned non-JSON ({err}): {}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, value)
}

pub fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
}

pub fn assert_security_headers(headers: &HeaderMap) {
    assert_eq!(header(headers, "x-content-type-options"), "nosniff");
    assert_eq!(header(headers, "referrer-policy"), "no-referrer");
    assert_eq!(header(headers, "x-frame-options"), "DENY");
    assert_eq!(
        header(headers, "permissions-policy"),
        "camera=(), microphone=(), geolocation=()"
    );
    assert_eq!(
        header(headers, "cross-origin-resource-policy"),
        "same-origin"
    );
    assert_eq!(header(headers, "cross-origin-opener-policy"), "same-origin");
    assert_eq!(
        header(headers, "x-permitted-cross-domain-policies"),
        "none"
    );
}

pub fn assert_no_store(headers: &HeaderMap) {
    assert_eq!(header(headers, "cache-control"), "no-store");
}

pub fn write_log(dir: &Path, name: &str, content: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, content).unwrap();
    path
}

pub async fn wait_done(router: &Router, job_id: &str) -> Value {
    for _ in 0..500 {
        let (status, body) = get_json(router, &format!("/api/jobs/{job_id}?cursor=0")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let state = body["job"]["status"].as_str().unwrap_or("");
        if matches!(state, "done" | "error" | "cancelled" | "paused") {
            return body;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("job {job_id} did not finish");
}

pub async fn analyze(router: &Router, capture: &Path, features: &[&str]) -> String {
    let payload = serde_json::json!({
        "pcap": capture.to_string_lossy(),
        "features": features,
    });
    let (status, body) = post_json(router, "/api/analyze", payload).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true, "{body}");
    let job_id = body["job"]["id"].as_str().expect("job id").to_string();
    let detail = wait_done(router, &job_id).await;
    assert_eq!(detail["job"]["status"], "done", "{detail}");
    job_id
}
