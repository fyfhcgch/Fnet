//! Host / Origin guard contract tests for the WebUI router.

mod common;

use axum::http::StatusCode;
use common::*;
use fnet_web::{build_router, HostPolicy};

#[tokio::test]
async fn loopback_host_policy_allows_loopback_and_rejects_rebinding_hosts() {
    let (_dir, state) = test_state();
    let router = build_router(state);

    for host in [
        "localhost",
        "localhost:8765",
        "127.0.0.1",
        "127.0.0.1:8765",
        "[::1]",
        "[::1]:8765",
    ] {
        let (status, headers, body) = send(
            &router,
            "GET",
            "/",
            None,
            &[("Host", host)],
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{host}");
        assert_security_headers(&headers);
        assert_no_store(&headers);
        assert!(String::from_utf8_lossy(&body).contains(TOKEN), "{host}");
    }

    for uri in ["/", "/api/health", "/static/app.js"] {
        let (status, headers, body) = send(
            &router,
            "GET",
            uri,
            Some(TOKEN),
            &[("Host", "evil.com:8765")],
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
        assert_security_headers(&headers);
        assert_no_store(&headers);
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["ok"], false, "{uri}");
        assert!(!String::from_utf8_lossy(&body).contains(TOKEN), "{uri}");
    }

    // Requests without a Host header (HTTP/1.0, in-process router tests) stay allowed.
    let (status, headers, _) =
        send(&router, "GET", "/api/health", None, &[], Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);
}

#[tokio::test]
async fn allowed_hosts_and_non_loopback_bind_behavior() {
    let (_dir, state) = test_state();
    let router = build_router(state.with_allowed_hosts("fnet.lan, 10.0.0.5:8765"));
    for host in [
        "localhost:8765",
        "127.0.0.1:8765",
        "[::1]:8765",
        "fnet.lan:8765",
        "FNET.LAN",
        "10.0.0.5",
    ] {
        let (status, _, _) = send(
            &router,
            "GET",
            "/api/health",
            None,
            &[("Host", host)],
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{host}");
    }
    let (status, headers, _) = send(
        &router,
        "GET",
        "/api/health",
        None,
        &[("Host", "evil.com")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (_dir2, state2) = test_state();
    let open = build_router(state2.with_host_policy(HostPolicy::from_bind(false, "")));
    for host in [
        "evil.com",
        "evil.com:8765",
        "192.168.1.20:8765",
        "[fd00::1]:8765",
    ] {
        let (status, _, _) = send(
            &open,
            "GET",
            "/api/health",
            None,
            &[("Host", host)],
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{host}");
    }

    let (_dir3, state3) = test_state();
    let restricted = build_router(
        state3.with_host_policy(HostPolicy::from_bind(false, "fnet.example, 10.0.0.5")),
    );
    let (status, _, _) = send(
        &restricted,
        "GET",
        "/api/health",
        None,
        &[("Host", "fnet.example:8765")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, headers, _) = send(
        &restricted,
        "GET",
        "/api/health",
        None,
        &[("Host", "evil.com")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (_dir4, state4) = test_state();
    let wildcard = build_router(state4.with_host_policy(HostPolicy::from_bind(true, "*")));
    let (status, _, _) = send(
        &wildcard,
        "GET",
        "/api/health",
        None,
        &[("Host", "anything.test")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn origin_guard_enforces_same_host_on_state_changing_requests() {
    let (_dir, state) = test_state();
    let router = build_router(state);
    let body = b"{\"values\":{}}".to_vec();
    let host = ("Host", "127.0.0.1:8765");
    let content_type = ("Content-Type", "application/json");

    let (status, headers, bytes) = send(
        &router,
        "POST",
        "/api/config",
        Some(TOKEN),
        &[
            host,
            content_type,
            ("Origin", "http://127.0.0.1:8765"),
        ],
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&bytes));
    assert_security_headers(&headers);
    assert_no_store(&headers);

    // Non-browser clients (curl) do not send Origin.
    let (status, _, _) = send(
        &router,
        "POST",
        "/api/config",
        Some(TOKEN),
        &[host, content_type],
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    for origin in [
        "http://evil.com",
        "https://evil.com:8765",
        "http://localhost:8765",
        "null",
    ] {
        let (status, headers, bytes) = send(
            &router,
            "POST",
            "/api/config",
            Some(TOKEN),
            &[host, content_type, ("Origin", origin)],
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{origin}");
        assert_security_headers(&headers);
        assert_no_store(&headers);
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["ok"], false, "{origin}");
    }

    // Sec-Fetch-Site: cross-site blocks writes even without Origin.
    let (status, _, _) = send(
        &router,
        "POST",
        "/api/config",
        Some(TOKEN),
        &[host, content_type, ("Sec-Fetch-Site", "cross-site")],
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // GET/HEAD are not blocked by Origin/Sec-Fetch-Site (only Host applies).
    let (status, _, _) = send(
        &router,
        "GET",
        "/api/health",
        None,
        &[host, ("Sec-Fetch-Site", "cross-site")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // IPv6 Host + Origin host match.
    let host6 = ("Host", "[::1]:8765");
    let (status, _, _) = send(
        &router,
        "POST",
        "/api/config",
        Some(TOKEN),
        &[host6, content_type, ("Origin", "http://[::1]:8765")],
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}
