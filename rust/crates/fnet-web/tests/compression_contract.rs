//! HTTP gzip compression contract tests: static assets, index page, JSON API
//! threshold/exclusions, Vary/ETag negotiation and security headers.

mod common;

use std::io::Read;
use std::path::{Path, PathBuf};

use axum::http::{HeaderMap, StatusCode};
use common::*;
use flate2::read::GzDecoder;
use fnet_core::tshark::find_tool;
use fnet_web::build_router;
use serde_json::Value;

fn static_asset(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("rust")
        .join("webui")
        .join("static")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("tests")
        .join("data")
        .join(name)
}

fn gunzip(bytes: &[u8]) -> Vec<u8> {
    let mut decoder = GzDecoder::new(bytes);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .expect("gzip body must decompress");
    out
}

fn has_header_token(headers: &HeaderMap, name: &str, token: &str) -> bool {
    header(headers, name)
        .split(',')
        .any(|item| item.trim().eq_ignore_ascii_case(token))
}

fn assert_gzip_headers(headers: &HeaderMap) {
    assert_eq!(header(headers, "content-encoding"), "gzip");
    assert!(
        has_header_token(headers, "vary", "accept-encoding"),
        "vary={}",
        header(headers, "vary")
    );
    assert_security_headers(headers);
}

fn assert_identity_headers(headers: &HeaderMap) {
    assert_eq!(header(headers, "content-encoding"), "");
}

fn expected_gzip_etag(identity_etag: &str) -> String {
    format!("{}-gzip\"", identity_etag.trim_end_matches('"'))
}

#[tokio::test]
async fn static_assets_gzip_roundtrip_etag_vary_and_304() {
    let (_dir, state) = test_state();
    let router = build_router(state);

    for (name, uri) in [
        ("app.js", "/static/app.js"),
        ("style.css", "/static/style.css"),
        ("index.html", "/static/index.html"),
    ] {
        let raw = static_asset(name);

        let (status, identity_headers, identity_body) =
            send(&router, "GET", uri, None, &[], Vec::new()).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_identity_headers(&identity_headers);
        assert_eq!(identity_body, raw, "{uri} identity bytes changed");
        assert_eq!(header(&identity_headers, "cache-control"), "no-cache");
        assert!(
            has_header_token(&identity_headers, "vary", "accept-encoding"),
            "{uri} identity vary={}",
            header(&identity_headers, "vary")
        );
        assert_security_headers(&identity_headers);
        let identity_etag = header(&identity_headers, "etag").to_string();
        assert!(
            identity_etag.starts_with('"') && identity_etag.ends_with('"'),
            "{identity_etag}"
        );
        assert!(!identity_etag.ends_with("-gzip\""), "{identity_etag}");

        let (status, gzip_headers, gzip_body) = send(
            &router,
            "GET",
            uri,
            None,
            &[("Accept-Encoding", "gzip")],
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_gzip_headers(&gzip_headers);
        assert_eq!(header(&gzip_headers, "cache-control"), "no-cache");
        assert_eq!(
            header(&gzip_headers, "content-type"),
            header(&identity_headers, "content-type"),
            "{uri} content-type must be preserved"
        );
        let gzip_etag = header(&gzip_headers, "etag").to_string();
        assert_eq!(gzip_etag, expected_gzip_etag(&identity_etag), "{uri}");
        assert_ne!(gzip_etag, identity_etag, "{uri}");
        assert_eq!(
            header(&gzip_headers, "content-length"),
            gzip_body.len().to_string(),
            "{uri} content-length must match compressed body"
        );
        assert!(
            gzip_body.len() < raw.len(),
            "{uri}: gzip {} >= raw {}",
            gzip_body.len(),
            raw.len()
        );
        assert_eq!(gunzip(&gzip_body), raw, "{uri} decompressed bytes differ");

        // The gzip ETag revalidates with a gzip request, including weak form.
        let (status, headers, body) = send(
            &router,
            "GET",
            uri,
            None,
            &[("Accept-Encoding", "gzip"), ("If-None-Match", &gzip_etag)],
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED, "{uri}");
        assert!(body.is_empty(), "{uri}");
        assert_eq!(header(&headers, "etag"), gzip_etag);
        assert!(has_header_token(&headers, "vary", "accept-encoding"));
        assert_eq!(header(&headers, "cache-control"), "no-cache");
        assert_security_headers(&headers);

        let weak = format!("W/{gzip_etag}");
        let (status, _, body) = send(
            &router,
            "GET",
            uri,
            None,
            &[("Accept-Encoding", "gzip"), ("If-None-Match", &weak)],
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED, "{uri} weak");
        assert!(body.is_empty());

        // Cross-encoding revalidation must not return 304 for the wrong body.
        let (status, headers, body) = send(
            &router,
            "GET",
            uri,
            None,
            &[
                ("Accept-Encoding", "gzip"),
                ("If-None-Match", &identity_etag),
            ],
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_eq!(header(&headers, "etag"), gzip_etag);
        assert_eq!(gunzip(&body), raw);

        let (status, headers, body) = send(
            &router,
            "GET",
            uri,
            None,
            &[("If-None-Match", &gzip_etag)],
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_identity_headers(&headers);
        assert_eq!(header(&headers, "etag"), identity_etag);
        assert_eq!(body, raw);
    }
}

#[tokio::test]
async fn favicon_gzip_roundtrip_vary_and_etag_when_beneficial() {
    let (_dir, state) = test_state();
    let router = build_router(state);
    let raw = static_asset("favicon.ico");

    let (status, identity_headers, identity_body) =
        send(&router, "GET", "/favicon.ico", None, &[], Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert_identity_headers(&identity_headers);
    assert_eq!(identity_body, raw);
    assert_eq!(header(&identity_headers, "content-type"), "image/x-icon");
    assert_eq!(header(&identity_headers, "cache-control"), "no-cache");
    assert!(has_header_token(&identity_headers, "vary", "accept-encoding"));
    assert_security_headers(&identity_headers);
    let identity_etag = header(&identity_headers, "etag").to_string();

    let (status, gzip_headers, gzip_body) = send(
        &router,
        "GET",
        "/favicon.ico",
        None,
        &[("Accept-Encoding", "gzip")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&gzip_headers, "content-type"), "image/x-icon");
    assert_eq!(header(&gzip_headers, "cache-control"), "no-cache");
    assert!(has_header_token(&gzip_headers, "vary", "accept-encoding"));
    assert_security_headers(&gzip_headers);

    let selected_etag = if header(&gzip_headers, "content-encoding") == "gzip" {
        let gzip_etag = header(&gzip_headers, "etag").to_string();
        assert_eq!(gzip_etag, expected_gzip_etag(&identity_etag));
        assert_eq!(
            header(&gzip_headers, "content-length"),
            gzip_body.len().to_string()
        );
        assert!(gzip_body.len() < raw.len());
        assert_eq!(gunzip(&gzip_body), raw);
        gzip_etag
    } else {
        assert_eq!(gzip_body, raw);
        identity_etag.clone()
    };

    let (status, headers, body) = send(
        &router,
        "GET",
        "/favicon.ico",
        None,
        &[
            ("Accept-Encoding", "gzip"),
            ("If-None-Match", &selected_etag),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(body.is_empty());
    assert_eq!(header(&headers, "etag"), selected_etag);
    assert!(has_header_token(&headers, "vary", "accept-encoding"));
    assert_security_headers(&headers);
}

#[tokio::test]
async fn index_gzip_keeps_csp_nonce_token_and_no_store() {
    let (_dir, state) = test_state();
    let router = build_router(state);

    let (status, headers, bytes) = send(
        &router,
        "GET",
        "/",
        None,
        &[("Accept-Encoding", "gzip")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_gzip_headers(&headers);
    assert_eq!(header(&headers, "cache-control"), "no-store");
    assert!(header(&headers, "content-type").contains("text/html"));
    assert_eq!(
        header(&headers, "content-length"),
        bytes.len().to_string()
    );
    let csp = header(&headers, "content-security-policy").to_string();
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert!(csp.contains("script-src 'self' 'nonce-"), "{csp}");
    let script_src = csp
        .split(';')
        .map(str::trim)
        .find(|directive| directive.starts_with("script-src"))
        .expect("script-src directive");
    assert!(
        !script_src.contains("unsafe-inline"),
        "script-src must rely on the nonce only: {script_src}"
    );
    let nonce = csp
        .split("'nonce-")
        .nth(1)
        .and_then(|rest| rest.split('\'').next())
        .expect("nonce in CSP")
        .to_string();
    assert_eq!(nonce.len(), 36, "nonce should be 18 random bytes in hex");

    let html = String::from_utf8(gunzip(&bytes)).expect("index html must be UTF-8");
    assert!(html.contains(&format!("<script nonce=\"{nonce}\">")), "{nonce}");
    assert!(html.contains(&format!("window.FNET_TOKEN = \"{TOKEN}\"")));
    assert!(!html.contains("__NONCE__"));
    assert!(!html.contains("__TOKEN__"));

    let (status, headers, bytes) = send(
        &router,
        "GET",
        "/index.html",
        None,
        &[("Accept-Encoding", "gzip")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_gzip_headers(&headers);
    assert_eq!(header(&headers, "cache-control"), "no-store");
    let html = String::from_utf8(gunzip(&bytes)).expect("index html must be UTF-8");
    assert!(html.contains(&format!("window.FNET_TOKEN = \"{TOKEN}\"")));

    let (status, headers, bytes) =
        send(&router, "GET", "/", None, &[], Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert_identity_headers(&headers);
    assert_eq!(header(&headers, "cache-control"), "no-store");
    assert!(has_header_token(&headers, "vary", "accept-encoding"));
    assert_security_headers(&headers);
    let html = String::from_utf8(bytes).unwrap();
    assert!(html.contains(&format!("window.FNET_TOKEN = \"{TOKEN}\"")));

    let (status, headers, bytes) = send(
        &router,
        "GET",
        "/",
        None,
        &[("Accept-Encoding", "gzip;q=0")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_identity_headers(&headers);
    assert!(String::from_utf8(bytes)
        .unwrap()
        .contains(&format!("window.FNET_TOKEN = \"{TOKEN}\"")));
}

#[tokio::test]
async fn accept_encoding_negotiation_rules() {
    let (_dir, state) = test_state();
    let router = build_router(state);
    let raw = static_asset("app.js");

    let cases: &[(&[(&str, &str)], bool)] = &[
        (&[], false),
        (&[("Accept-Encoding", "")], false),
        (&[("Accept-Encoding", "identity")], false),
        (&[("Accept-Encoding", "br")], false),
        (&[("Accept-Encoding", "br, deflate")], false),
        (&[("Accept-Encoding", "gzip")], true),
        (&[("Accept-Encoding", "GZIP")], true),
        (&[("Accept-Encoding", "gzip, deflate, br")], true),
        (&[("Accept-Encoding", "br;q=1.0, gzip;q=0.5")], true),
        (&[("Accept-Encoding", "deflate, x-gzip")], true),
        (&[("Accept-Encoding", "*")], true),
        (&[("Accept-Encoding", "gzip;q=0.001")], true),
        (&[("Accept-Encoding", "gzip ; q = 0.5")], true),
        (
            &[("Accept-Encoding", "deflate"), ("Accept-Encoding", "gzip")],
            true,
        ),
        (&[("Accept-Encoding", "gzip;q=0")], false),
        (&[("Accept-Encoding", "gzip;q=0.0")], false),
        (&[("Accept-Encoding", "gzip;q=0.000")], false),
        (&[("Accept-Encoding", "GZIP;Q=0")], false),
        (&[("Accept-Encoding", "gzip ; q = 0")], false),
        (&[("Accept-Encoding", "gzip;q=0, *;q=1")], false),
        (&[("Accept-Encoding", "br, gzip;q=0")], false),
        (&[("Accept-Encoding", "*;q=0")], false),
        (&[("Accept-Encoding", "x-gzip;q=0")], false),
        (&[("Accept-Encoding", "gzip;q=bogus")], false),
    ];

    for (headers, expect_gzip) in cases {
        let (status, response_headers, body) = send(
            &router,
            "GET",
            "/static/app.js",
            None,
            headers,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{headers:?}");
        assert!(
            has_header_token(&response_headers, "vary", "accept-encoding"),
            "{headers:?} vary={}",
            header(&response_headers, "vary")
        );
        assert_security_headers(&response_headers);
        if *expect_gzip {
            assert_gzip_headers(&response_headers);
            assert_eq!(gunzip(&body), raw, "{headers:?}");
        } else {
            assert_identity_headers(&response_headers);
            assert_eq!(body, raw, "{headers:?}");
        }
    }
}

#[tokio::test]
async fn api_json_gzip_roundtrip_small_errors_and_download_exclusions() {
    let (dir, state) = test_state();
    let router = build_router(state);

    let (status, identity_headers, identity_body) =
        send(&router, "GET", "/api/meta", Some(TOKEN), &[], Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert_identity_headers(&identity_headers);
    assert_eq!(header(&identity_headers, "cache-control"), "no-store");
    assert!(header(&identity_headers, "content-type").contains("application/json"));
    assert!(
        has_header_token(&identity_headers, "vary", "accept-encoding"),
        "large JSON identity responses should still advertise Vary"
    );
    assert_security_headers(&identity_headers);
    assert!(
        identity_body.len() >= 1024,
        "/api/meta body unexpectedly small: {}",
        identity_body.len()
    );
    let identity_json: Value = serde_json::from_slice(&identity_body).unwrap();

    let (status, gzip_headers, gzip_body) = send(
        &router,
        "GET",
        "/api/meta",
        Some(TOKEN),
        &[("Accept-Encoding", "gzip")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_gzip_headers(&gzip_headers);
    assert_eq!(header(&gzip_headers, "cache-control"), "no-store");
    assert_eq!(
        header(&gzip_headers, "content-type"),
        "application/json; charset=utf-8"
    );
    assert_eq!(
        header(&gzip_headers, "content-length"),
        gzip_body.len().to_string()
    );
    assert!(
        gzip_body.len() < identity_body.len(),
        "gzip {} >= identity {}",
        gzip_body.len(),
        identity_body.len()
    );
    let decoded = gunzip(&gzip_body);
    let gzip_json: Value = serde_json::from_slice(&decoded).unwrap();
    assert_eq!(gzip_json, identity_json);
    assert_eq!(decoded, identity_body, "/api/meta body must be stable");

    let (status, q0_headers, q0_body) = send(
        &router,
        "GET",
        "/api/meta",
        Some(TOKEN),
        &[("Accept-Encoding", "gzip;q=0")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_identity_headers(&q0_headers);
    assert!(has_header_token(&q0_headers, "vary", "accept-encoding"));
    assert_eq!(q0_body, identity_body);

    // Small JSON responses stay identity even when gzip is accepted.
    let (status, small_headers, small_body) = send(
        &router,
        "GET",
        "/api/health",
        Some(TOKEN),
        &[("Accept-Encoding", "gzip")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_identity_headers(&small_headers);
    assert_eq!(header(&small_headers, "cache-control"), "no-store");
    assert_security_headers(&small_headers);
    assert!(small_body.len() < 1024);
    let health: Value = serde_json::from_slice(&small_body).unwrap();
    assert_eq!(health["ok"], true);

    // Error responses are never compressed and keep their headers.
    let (status, error_headers, error_body) = send(
        &router,
        "GET",
        "/api/meta",
        None,
        &[("Accept-Encoding", "gzip")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_identity_headers(&error_headers);
    assert_eq!(header(&error_headers, "cache-control"), "no-store");
    assert_security_headers(&error_headers);
    let error: Value = serde_json::from_slice(&error_body).unwrap();
    assert_eq!(error["ok"], false);

    let (status, error_headers, error_body) = send(
        &router,
        "GET",
        "/api/nope?token=test-token",
        None,
        &[("Accept-Encoding", "gzip")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_identity_headers(&error_headers);
    assert_security_headers(&error_headers);
    let error: Value = serde_json::from_slice(&error_body).unwrap();
    assert_eq!(error["error"], "未找到");

    // Large findings JSON compresses and decompresses to the exact identity payload.
    let mut log_text = String::new();
    for i in 0..120 {
        log_text.push_str(&format!(
            "Jan  2 03:{:02}:{:02} host app[{}]: INFO user=user{} src=8.8.{}.{} flag{{web_gzip_{}}} password=Secret{}!\n",
            (i / 60) % 60,
            i % 60,
            i,
            i,
            8 + (i / 60),
            i % 200,
            i,
            i
        ));
    }
    let log = write_log(dir.path(), "gzip_findings.log", &log_text);
    let job_id = analyze(&router, &log, &["checkBox_61", "checkBox_64"]).await;

    let findings_uri = format!("/api/findings?job={job_id}");
    let (status, identity_headers, identity_body) =
        send(&router, "GET", &findings_uri, Some(TOKEN), &[], Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert_identity_headers(&identity_headers);
    assert_eq!(header(&identity_headers, "cache-control"), "no-store");
    assert!(
        identity_body.len() >= 1024,
        "findings payload unexpectedly small: {}",
        identity_body.len()
    );
    let findings_json: Value = serde_json::from_slice(&identity_body).unwrap();
    assert_eq!(findings_json["ok"], true);

    let (status, gzip_headers, gzip_body) = send(
        &router,
        "GET",
        &findings_uri,
        Some(TOKEN),
        &[("Accept-Encoding", "gzip")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_gzip_headers(&gzip_headers);
    assert_eq!(header(&gzip_headers, "cache-control"), "no-store");
    assert_eq!(
        header(&gzip_headers, "content-length"),
        gzip_body.len().to_string()
    );
    assert!(gzip_body.len() < identity_body.len());
    let decoded = gunzip(&gzip_body);
    assert_eq!(decoded, identity_body, "findings gzip payload differs");
    let decoded_json: Value = serde_json::from_slice(&decoded).unwrap();
    assert_eq!(decoded_json, findings_json);

    // Downloads/reports (binary or file downloads) are never re-encoded.
    let (status, download_headers, download_body) = send(
        &router,
        "GET",
        &format!("/api/download?job={job_id}"),
        Some(TOKEN),
        &[("Accept-Encoding", "gzip")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_identity_headers(&download_headers);
    assert_eq!(
        header(&download_headers, "content-type"),
        "application/octet-stream"
    );
    assert_security_headers(&download_headers);
    assert!(download_body.starts_with(b"PK\x03\x04"));

    let (status, csv_headers, csv_body) = send(
        &router,
        "GET",
        &format!("/api/findings?job={job_id}&format=csv"),
        Some(TOKEN),
        &[("Accept-Encoding", "gzip")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_identity_headers(&csv_headers);
    assert!(header(&csv_headers, "content-type").contains("text/csv"));
    assert_security_headers(&csv_headers);
    assert!(String::from_utf8(csv_body).unwrap().contains(','));

    let (status, report_headers, report_body) = send(
        &router,
        "GET",
        &format!("/api/report?job={job_id}&format=html"),
        Some(TOKEN),
        &[("Accept-Encoding", "gzip")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_identity_headers(&report_headers);
    assert!(header(&report_headers, "content-type").contains("text/html"));
    assert!(header(&report_headers, "content-security-policy").contains("default-src 'none'"));
    assert_security_headers(&report_headers);
    assert!(String::from_utf8(report_body).unwrap().contains("<!doctype html>"));
}

#[tokio::test]
async fn stream_endpoint_is_never_compressed() {
    if find_tool("tshark", "").is_none() {
        return;
    }
    let (dir, state) = test_state();
    let router = build_router(state);
    let capture = dir.path().join("http_ntlm.pcap");
    std::fs::copy(fixture("http_ntlm.pcap"), &capture).unwrap();
    let job_id = analyze(&router, &capture, &["checkBox_10"]).await;

    let uri = format!("/api/stream?job={job_id}&frame=12&format=raw");
    let (status, identity_headers, identity_body) =
        send(&router, "GET", &uri, Some(TOKEN), &[], Vec::new()).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&identity_body)
    );
    assert_identity_headers(&identity_headers);
    assert!(header(&identity_headers, "content-type").contains("application/json"));
    assert_eq!(header(&identity_headers, "cache-control"), "no-store");
    assert!(
        identity_body.len() >= 1024,
        "stream payload must exceed the JSON gzip threshold to prove exclusion: {}",
        identity_body.len()
    );
    let identity_json: Value = serde_json::from_slice(&identity_body).unwrap();
    assert_eq!(identity_json["ok"], true);

    let (status, gzip_headers, gzip_body) = send(
        &router,
        "GET",
        &uri,
        Some(TOKEN),
        &[("Accept-Encoding", "gzip")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_identity_headers(&gzip_headers);
    assert_eq!(header(&gzip_headers, "cache-control"), "no-store");
    assert_security_headers(&gzip_headers);
    assert_eq!(gzip_body, identity_body);
    let gzip_json: Value = serde_json::from_slice(&gzip_body).unwrap();
    assert_eq!(gzip_json["ok"], true);
    assert!(gzip_json["text"].as_str().unwrap().contains("Follow: tcp,raw"));
}
