//! Response hardening contract tests: baseline security headers on every
//! response class, JSON body limit, decode text limit and upload sizing.

mod common;

use axum::http::StatusCode;
use common::*;
use fnet_web::{build_router, MAX_DECODE_TEXT, MAX_JSON};
use serde_json::json;

static UPLOAD_DIR_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn security_headers_cover_api_static_downloads_and_errors() {
    let (dir, state) = test_state();
    let router = build_router(state);
    let log = write_log(dir.path(), "headers.log", "2026-01-02T03:04:05Z info hello\n");
    let job_id = analyze(&router, &log, &["checkBox_61"]).await;

    let (status, headers, _) = get_no_token(&router, "/api/health").await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, _) = get_no_token(&router, "/api/meta").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, _) = get(&router, "/api/nope").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, _) = get(&router, "/nope").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_security_headers(&headers);

    let (status, headers, _) =
        send(&router, "POST", "/api/health", Some(TOKEN), &[], Vec::new()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, _) = get_no_token(&router, "/static/app.js").await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    let etag = header(&headers, "etag").to_string();
    let (status, headers, bytes) = send(
        &router,
        "GET",
        "/static/app.js",
        None,
        &[("If-None-Match", &etag)],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(bytes.is_empty());
    assert_security_headers(&headers);

    let (status, headers, _) = get_no_token(&router, "/").await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, _) = get(&router, &format!("/api/download?job={job_id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, _) =
        get(&router, &format!("/api/download?job={job_id}&path=report.txt")).await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, _) =
        get(&router, &format!("/api/report?job={job_id}&format=html")).await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, _) = send(
        &router,
        "GET",
        "/api/health",
        None,
        &[("Host", "evil.example")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, _) = send(
        &router,
        "POST",
        "/api/config",
        Some(TOKEN),
        &[
            ("Host", "127.0.0.1:8765"),
            ("Origin", "http://evil.example"),
            ("Content-Type", "application/json"),
        ],
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, bytes) = send(
        &router,
        "POST",
        "/api/config",
        Some(TOKEN),
        &[
            ("Content-Type", "application/json"),
            ("Content-Length", "5000000"),
        ],
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_security_headers(&headers);
    assert_no_store(&headers);
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "请求体过大");

    let mut oversized = Vec::with_capacity(MAX_JSON + 32);
    oversized.extend_from_slice(b"{\"text\":\"");
    oversized.extend(std::iter::repeat(b'a').take(MAX_JSON));
    oversized.extend_from_slice(b"\"}");
    let (status, headers, bytes) = send(
        &router,
        "POST",
        "/api/decode",
        Some(TOKEN),
        &[("Content-Type", "application/json")],
        oversized,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_security_headers(&headers);
    assert_no_store(&headers);
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "请求体过大");

    let _guard = UPLOAD_DIR_LOCK.lock().await;
    let cache = fnet_core::paths::cache_dir();
    std::fs::create_dir_all(&cache).unwrap();
    let uploads = cache.join("uploads");
    let backup = cache.join("uploads-response-hardening-backup");
    let had_uploads = uploads.is_dir();
    if backup.exists() {
        if backup.is_dir() {
            std::fs::remove_dir_all(&backup).unwrap();
        } else {
            std::fs::remove_file(&backup).unwrap();
        }
    }
    if had_uploads {
        std::fs::rename(&uploads, &backup).unwrap();
    } else if uploads.exists() {
        std::fs::remove_file(&uploads).unwrap();
    }
    std::fs::write(&uploads, b"not a directory").unwrap();
    let (status, headers, bytes) = send(
        &router,
        "POST",
        "/api/upload",
        Some(TOKEN),
        &[("X-Filename", "boom.log")],
        b"hello\n".to_vec(),
    )
    .await;
    let _ = std::fs::remove_file(&uploads);
    if had_uploads {
        let _ = std::fs::rename(&backup, &uploads);
    } else {
        let _ = std::fs::create_dir_all(&uploads);
    }
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_security_headers(&headers);
    assert_no_store(&headers);
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["ok"], false);
}

#[tokio::test]
async fn upload_over_4_mib_still_succeeds_under_max_upload_mb() {
    let _guard = UPLOAD_DIR_LOCK.lock().await;
    let (_dir, state) = test_state();
    let router = build_router(state);
    let payload = vec![b'a'; 5 * 1024 * 1024 + 123];
    assert!(payload.len() > MAX_JSON);

    let (status, headers, bytes) = send(
        &router,
        "POST",
        "/api/upload",
        Some(TOKEN),
        &[("X-Filename", "big.log")],
        payload.clone(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    assert_security_headers(&headers);
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["size"], payload.len());
    let path = body["path"].as_str().unwrap().to_string();
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        payload.len() as u64
    );
    std::fs::remove_file(&path).unwrap();

    let boundary = "----fnetbigboundary";
    let mut multipart = Vec::with_capacity(payload.len() + 256);
    multipart.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big-multi.log\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    multipart.extend_from_slice(&payload);
    multipart.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let (status, headers, bytes) = send(
        &router,
        "POST",
        "/api/upload",
        Some(TOKEN),
        &[(
            "Content-Type",
            "multipart/form-data; boundary=----fnetbigboundary",
        )],
        multipart,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    assert_security_headers(&headers);
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["name"], "big-multi.log");
    assert_eq!(body["size"], payload.len());
    let path = body["path"].as_str().unwrap().to_string();
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        payload.len() as u64
    );
    std::fs::remove_file(&path).unwrap();

    let leftovers: Vec<_> = std::fs::read_dir(fnet_core::paths::cache_dir().join("uploads"))
        .unwrap()
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".part"))
        .collect();
    assert!(leftovers.is_empty());
}

#[tokio::test]
async fn decode_text_limit_is_2_mib_in_bytes() {
    let (_dir, state) = test_state();
    let router = build_router(state);

    let boundary = "!".repeat(MAX_DECODE_TEXT);
    let (status, headers, bytes) = send(
        &router,
        "POST",
        "/api/decode",
        Some(TOKEN),
        &[("Content-Type", "application/json")],
        json!({"text": boundary}).to_string().into_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    assert_security_headers(&headers);
    assert_no_store(&headers);
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["ok"], true);

    let over = "a".repeat(MAX_DECODE_TEXT + 1);
    let (status, body) = post_json(&router, "/api/decode", json!({"text": over})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "文本过长（上限 2 MiB）");

    let multibyte = "中".repeat(1_000_000);
    assert!(multibyte.len() > MAX_DECODE_TEXT);
    assert!(multibyte.chars().count() < 2_000_000);
    let (status, body) = post_json(&router, "/api/decode", json!({"text": multibyte})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "文本过长（上限 2 MiB）");
}
