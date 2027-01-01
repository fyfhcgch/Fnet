//! HTTP extraction, login correlation and file export.
//!
//! Port of ``fnet/features/http.py``: ``http.extract`` (``checkBox_30``)
//! uses the tshark runner with the same 17 fields, request/response pairing,
//! summaries and structured findings as the Python handler.

use std::collections::HashMap;
use std::sync::OnceLock;

use fnet_core::context::FeatureContext;
use fnet_core::pcap::{hex_to_bytes, printable_ratio};
use regex::Regex;

use crate::common::clean_cell;
use crate::query_cache;

pub const FIELDS: &[&str] = &[
    "frame.number",
    "tcp.stream",
    "http.request.method",
    "http.host",
    "http.request.uri",
    "http.request.full_uri",
    "http.user_agent",
    "http.cookie",
    "http.authorization",
    "http.response.code",
    "http.content_type",
    "http.referer",
    "http.response_in",
    "http.request_in",
    "http.file_data",
    "urlencoded-form.key",
    "urlencoded-form.value",
];

fn login_hints() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(user(name)?|account|login|pass(word)?|pwd|email|token|session|admin)")
            .unwrap()
    })
}

fn success_hints() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(success|登录成功|welcome|dashboard|logout|退出|token|set-cookie|index)")
            .unwrap()
    })
}

#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
struct HttpRow {
    frame: String,
    stream: String,
    method: String,
    host: String,
    uri: String,
    full_uri: String,
    user_agent: String,
    cookie: String,
    authorization: String,
    response_code: String,
    content_type: String,
    referer: String,
    response_in: String,
    request_in: String,
    file_data: String,
    form_key: String,
    form_value: String,
}

impl HttpRow {
    fn from_row(row: &[String]) -> Self {
        let get = |index: usize| row.get(index).cloned().unwrap_or_default();
        HttpRow {
            frame: get(0),
            stream: get(1),
            method: get(2),
            host: get(3),
            uri: get(4),
            full_uri: get(5),
            user_agent: get(6),
            cookie: get(7),
            authorization: get(8),
            response_code: get(9),
            content_type: get(10),
            referer: get(11),
            response_in: get(12),
            request_in: get(13),
            file_data: get(14),
            form_key: get(15),
            form_value: get(16),
        }
    }
}

struct Pairing {
    requests: Vec<HttpRow>,
    responses: HashMap<String, HttpRow>,
    by_request: HashMap<String, HttpRow>,
}

fn pair(rows: &[Vec<String>]) -> Pairing {
    let mut requests = Vec::new();
    let mut responses = HashMap::new();
    let mut by_request = HashMap::new();
    for raw in rows {
        let item = HttpRow::from_row(raw);
        if !item.response_code.is_empty() {
            if !item.request_in.is_empty() {
                by_request.insert(item.request_in.clone(), item.clone());
            }
            responses.insert(item.frame.clone(), item);
        } else if !item.method.is_empty() || !item.uri.is_empty() {
            requests.push(item);
        }
    }
    Pairing {
        requests,
        responses,
        by_request,
    }
}

fn response_for<'a>(request: &HttpRow, pairing: &'a Pairing) -> Option<&'a HttpRow> {
    if !request.response_in.is_empty() {
        if let Some(resp) = pairing.responses.get(&request.response_in) {
            return Some(resp);
        }
    }
    pairing.by_request.get(&request.frame)
}

fn form_credentials(form: &str) -> (String, String) {
    let mut account = String::new();
    let mut secret = String::new();
    for part in form.split('&') {
        let (key, value) = part.split_once('=').unwrap_or((part, ""));
        let key = key.trim().to_lowercase();
        if key.is_empty() || value.is_empty() {
            continue;
        }
        if account.is_empty()
            && matches!(
                key.as_str(),
                "user" | "username" | "login" | "account" | "email" | "uname"
            )
        {
            account = value.to_string();
        } else if secret.is_empty()
            && matches!(key.as_str(), "pass" | "password" | "pwd" | "passwd")
        {
            secret = value.to_string();
        }
    }
    (account, secret)
}

struct Counter {
    items: Vec<(String, usize)>,
}

impl Counter {
    fn new() -> Self {
        Counter { items: Vec::new() }
    }

    fn inc(&mut self, key: &str) {
        if let Some((_, count)) = self.items.iter_mut().find(|(name, _)| name == key) {
            *count += 1;
        } else {
            self.items.push((key.to_string(), 1));
        }
    }

    fn most_common(&self, limit: Option<usize>) -> Vec<(String, usize)> {
        let mut sorted = self.items.clone();
        sorted.sort_by(|a, b| b.1.cmp(&a.1));
        if let Some(limit) = limit {
            sorted.truncate(limit);
        }
        sorted
    }
}

fn join_counts(items: &[(String, usize)]) -> String {
    items
        .iter()
        .map(|(key, count)| format!("{key}={count}"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[derive(Clone)]
struct Login {
    frame: String,
    uri: String,
    form: String,
    code: String,
    success: bool,
    body: String,
}

fn truncate_chars(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

fn skip_when_no_http(ctx: &mut FeatureContext) -> bool {
    if ctx.tshark.is_none() {
        return false;
    }
    if ctx.check_cancel().is_err() {
        ctx.report("未发现 HTTP 流量", "warn");
        return true;
    }
    let Some(scan) = fnet_core::pcap::scan_transport(&ctx.pcap) else {
        return false;
    };
    if scan.any_tcp || scan.ambiguous {
        return false;
    }
    if let Some(tshark) = ctx.tshark.as_ref() {
        if tshark.protocol_prefilter {
            let names = ["http".to_string()];
            ctx.report(
                &format!(
                    "抓包中未出现 {} 协议，跳过",
                    fnet_core::tshark::protocol_label(&names)
                ),
                "info",
            );
        }
    }
    ctx.report("未发现 HTTP 流量", "warn");
    true
}

pub fn extract(ctx: &mut FeatureContext) {
    if skip_when_no_http(ctx) {
        return;
    }
    let field_list: Vec<String> = FIELDS.iter().map(|s| s.to_string()).collect();
    let rows = query_cache::rows(ctx, &field_list, "http", 100_000, None);
    if rows.is_empty() {
        ctx.report("未发现 HTTP 流量", "warn");
        return;
    }
    let pairing = pair(&rows);
    let requests = &pairing.requests;
    let mut methods = Counter::new();
    let mut hosts = Counter::new();
    let mut codes = Counter::new();
    let mut uris: Vec<String> = Vec::new();
    let mut logins: Vec<Login> = Vec::new();
    let mut basic_auth: Vec<String> = Vec::new();
    let mut cookies = Counter::new();
    let mut successes: Vec<Login> = Vec::new();

    for (index, req) in requests.iter().enumerate() {
        if index % 200 == 0 {
            ctx.set_progress((index as f64 / requests.len().max(1) as f64 * 85.0) as i32);
            if ctx.check_cancel().is_err() {
                return;
            }
        }
        let resp = response_for(req, &pairing);
        let method = req.method.to_uppercase();
        let uri = if !req.full_uri.is_empty() {
            req.full_uri.clone()
        } else {
            req.uri.clone()
        };
        if !method.is_empty() {
            methods.inc(&method);
        }
        if !req.host.is_empty() {
            hosts.inc(&req.host);
        }
        if let Some(resp) = resp {
            if !resp.response_code.is_empty() {
                codes.inc(&resp.response_code);
            }
        }
        if !uri.is_empty() {
            uris.push(uri.clone());
        }
        if !req.cookie.is_empty() {
            for part in req.cookie.split(';') {
                let name = part.split('=').next().unwrap_or("").trim();
                if !name.is_empty() {
                    cookies.inc(name);
                }
            }
        }
        let auth = req.authorization.clone();
        if auth.to_lowercase().starts_with("basic ") {
            let decoded_bytes = auth
                .split_whitespace()
                .nth(1)
                .and_then(crate::pyutil::b64_decode_str);
            match decoded_bytes {
                Some(bytes) => {
                    let decoded = String::from_utf8_lossy(&bytes).to_string();
                    basic_auth.push(format!("帧 {} {}", req.frame, decoded));
                    let (account, secret) = decoded
                        .split_once(':')
                        .map(|(a, s)| (a.to_string(), s.to_string()))
                        .unwrap_or_else(|| (decoded.clone(), String::new()));
                    let mut extra = std::collections::BTreeMap::new();
                    extra.insert("protocol".into(), "http".into());
                    extra.insert("account".into(), account);
                    extra.insert("secret".into(), secret);
                    extra.insert("host".into(), req.host.clone());
                    ctx.add_finding(
                        "credential",
                        &format!("Basic 认证 {decoded}"),
                        &req.frame,
                        &format!("{method} {uri}"),
                        "good",
                        Some(extra),
                    );
                }
                None => {
                    basic_auth.push(format!("帧 {} {}", req.frame, auth));
                    ctx.add_finding(
                        "credential",
                        "Basic 认证（未能解码）",
                        &req.frame,
                        &auth,
                        "warn",
                        None,
                    );
                }
            }
        }
        let mut body = String::new();
        if let Some(resp) = resp {
            if !resp.file_data.is_empty() {
                body = crate::text_decode::payload_text(&hex_to_bytes(&resp.file_data));
            }
        }
        let mut form = String::new();
        if !req.file_data.is_empty() {
            let data = hex_to_bytes(&req.file_data);
            let raw_req = crate::text_decode::payload_text(&data);
            if printable_ratio(&data) > 0.6 {
                let cleaned = raw_req.trim().replace('\r', "");
                let first_line = cleaned.split('\n').next().unwrap_or("");
                form = truncate_chars(first_line, 400);
            }
        }
        if form.is_empty() && !req.form_key.is_empty() {
            let keys: Vec<&str> = req
                .form_key
                .split(',')
                .filter(|part| !part.is_empty())
                .collect();
            let values: Vec<&str> = req
                .form_value
                .split(',')
                .filter(|part| !part.is_empty())
                .collect();
            let pairs: Vec<String> = keys
                .iter()
                .zip(values.iter())
                .map(|(key, value)| format!("{key}={value}"))
                .collect();
            form = truncate_chars(&pairs.join("&"), 400);
        }
        let body_preview: String = body.chars().take(2000).collect();
        let hint_text = format!("{uri} {form} {body_preview}");
        if (method == "POST" || method == "PUT") && login_hints().is_match(&hint_text) {
            let code = resp.map(|r| r.response_code.clone()).unwrap_or_default();
            let success = resp.is_some()
                && (code.starts_with('2') || code.starts_with('3'))
                && (body.is_empty() || success_hints().is_match(&body));
            let login = Login {
                frame: req.frame.clone(),
                uri: uri.clone(),
                form: form.clone(),
                code: if resp.is_some() {
                    code.clone()
                } else {
                    String::new()
                },
                success,
                body: truncate_chars(&body, 600),
            };
            logins.push(login.clone());
            let (form_user, form_secret) = form_credentials(&form);
            let status_text = if resp.is_some() { code.as_str() } else { "-" };
            let mut detail = format!("表单: {form}\n状态: {status_text}");
            if !body.is_empty() {
                detail.push_str(&format!("\n响应: {}", truncate_chars(&body, 400)));
            }
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "http".into());
            extra.insert("account".into(), form_user);
            extra.insert("secret".into(), form_secret);
            extra.insert("host".into(), req.host.clone());
            extra.insert("success".into(), if success { "1" } else { "0" }.into());
            ctx.add_finding(
                if success { "credential" } else { "http" },
                &format!("{method} {uri}"),
                &req.frame,
                &detail,
                if success { "good" } else { "warn" },
                Some(extra),
            );
            if success {
                successes.push(login);
            }
        }
    }

    ctx.report(
        &format!(
            "HTTP 请求 {} 条，响应 {} 条",
            requests.len(),
            pairing.responses.len()
        ),
        "good",
    );
    ctx.report(
        &format!("方法: {}", join_counts(&methods.most_common(None))),
        "info",
    );
    ctx.report(
        &format!("状态码: {}", join_counts(&codes.most_common(None))),
        "info",
    );
    for (host, count) in hosts.most_common(Some(30)) {
        ctx.report(&format!("Host {host} ({count})"), "info");
    }
    let mut seen_uris: Vec<String> = Vec::new();
    for uri in &uris {
        if seen_uris.contains(uri) {
            continue;
        }
        seen_uris.push(uri.clone());
        ctx.report(&format!("URI {}", clean_cell(uri, 300)), "info");
    }
    if !basic_auth.is_empty() {
        ctx.report("===== Basic 认证 =====", "good");
        for line in basic_auth.iter().take(100) {
            ctx.report(line, "good");
        }
    }
    if !cookies.items.is_empty() {
        let names = cookies
            .most_common(Some(30))
            .iter()
            .map(|(key, count)| format!("{key}({count})"))
            .collect::<Vec<_>>()
            .join(", ");
        ctx.report(&format!("Cookie 名称: {names}"), "info");
    }
    if !logins.is_empty() {
        ctx.report("===== 疑似登录请求 =====", "warn");
        for item in logins.iter().take(100) {
            ctx.report(
                &format!(
                    "帧 {} [{}] {} {}",
                    item.frame, item.code, item.uri, item.form
                ),
                if item.success { "good" } else { "warn" },
            );
            if item.success && !item.body.is_empty() {
                ctx.report(
                    &format!("    响应: {}", clean_cell(&item.body, 300)),
                    "good",
                );
            }
        }
    }
    if !successes.is_empty() {
        ctx.report(
            &format!("识别到 {} 个可能登录成功的账号密码：", successes.len()),
            "good",
        );
        for item in &successes {
            ctx.report(&format!("  {}  {}", item.uri, item.form), "good");
        }
    }
    ctx.set_progress(100);
}

/// ``flows.http_login`` (extra handler without a checkbox): announce the
/// focused task and reuse the HTTP extraction report.
pub fn http_login(ctx: &mut FeatureContext) {
    ctx.report("专项功能：识别 HTTP 登录成功的账号密码", "good");
    extract(ctx);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_credentials_extracts_pairs() {
        assert_eq!(
            form_credentials("user=admin&pass=s3cret&x=1"),
            ("admin".to_string(), "s3cret".to_string())
        );
        assert_eq!(
            form_credentials("username=a&password=b"),
            ("a".to_string(), "b".to_string())
        );
        assert_eq!(
            form_credentials("pass=only"),
            (String::new(), "only".to_string())
        );
        assert_eq!(form_credentials(""), (String::new(), String::new()));
    }

    #[test]
    fn pairing_matches_requests_and_responses() {
        let make = |frame: &str, method: &str, uri: &str, code: &str, request_in: &str| -> Vec<String> {
            let mut row = vec![String::new(); FIELDS.len()];
            row[0] = frame.to_string();
            row[2] = method.to_string();
            row[4] = uri.to_string();
            row[9] = code.to_string();
            row[13] = request_in.to_string();
            row
        };
        let rows = vec![
            make("1", "GET", "/a", "", ""),
            make("2", "", "", "200", "1"),
            make("3", "POST", "/login", "", ""),
            make("4", "", "", "302", "3"),
        ];
        let pairing = pair(&rows);
        assert_eq!(pairing.requests.len(), 2);
        assert_eq!(pairing.responses.len(), 2);
        let resp = response_for(&pairing.requests[0], &pairing).unwrap();
        assert_eq!(resp.response_code, "200");
        let resp = response_for(&pairing.requests[1], &pairing).unwrap();
        assert_eq!(resp.response_code, "302");
    }

    #[test]
    fn counters_keep_insertion_order_for_ties() {
        let mut counter = Counter::new();
        counter.inc("GET");
        counter.inc("POST");
        counter.inc("GET");
        let sorted = counter.most_common(None);
        assert_eq!(sorted[0], ("GET".to_string(), 2));
        assert_eq!(sorted[1], ("POST".to_string(), 1));
    }

    struct CollectLogs(std::sync::Mutex<Vec<(String, String)>>);

    impl fnet_core::logger::LogSink for CollectLogs {
        fn log(&self, text: &str, level: &str) {
            self.0
                .lock()
                .unwrap()
                .push((level.to_string(), text.to_string()));
        }
    }

    fn write_udp_capture(path: &std::path::Path, sport: u16, dport: u16, payload: &[u8]) {
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let ip_total = (20 + 8 + payload.len()) as u16;
        frame.extend_from_slice(&[0x45, 0]);
        frame.extend_from_slice(&ip_total.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
        frame.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        frame.extend_from_slice(&sport.to_be_bytes());
        frame.extend_from_slice(&dport.to_be_bytes());
        frame.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(payload);
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&0xA1B2C3D4u32.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&65535u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        buf.extend_from_slice(&frame);
        std::fs::write(path, buf).unwrap();
    }

    fn run_extract_without_tshark(
        dir: &tempfile::TempDir,
        capture: &std::path::Path,
    ) -> (
        Vec<(String, String)>,
        Vec<fnet_core::findings::Finding>,
    ) {
        let logs = std::sync::Arc::new(CollectLogs(std::sync::Mutex::new(Vec::new())));
        let config = std::sync::Arc::new(fnet_core::config::Config::new(Some(
            dir.path().join("config.ini"),
        )));
        let mut ctx = FeatureContext::new(
            config,
            logs.clone(),
            Some(fnet_core::tshark::TShark::new("/nonexistent/tshark")),
            capture.to_string_lossy().to_string(),
            serde_json::Map::new(),
            None,
            fnet_core::context::CancelToken::new(),
            dir.path().join("out"),
            "pcap".to_string(),
        );
        extract(&mut ctx);
        let lines = logs.0.lock().unwrap().clone();
        (lines, ctx.findings)
    }

    #[test]
    fn extract_skips_tshark_when_capture_has_no_tcp() {
        let dir = tempfile::tempdir().unwrap();
        let capture = dir.path().join("udp.pcap");
        write_udp_capture(&capture, 0x9c40, 0x0035, b"hi");
        let (lines, findings) = run_extract_without_tshark(&dir, &capture);
        assert!(lines
            .iter()
            .any(|(level, text)| level == "info" && text.contains("抓包中未出现 HTTP 协议，跳过")));
        assert!(lines
            .iter()
            .any(|(level, text)| level == "warn" && text == "未发现 HTTP 流量"));
        assert!(findings.is_empty());
    }

    #[test]
    fn extract_skips_tshark_for_unknown_udp_plaintext_payload() {
        let dir = tempfile::tempdir().unwrap();
        let capture = dir.path().join("unknown_udp.pcap");
        write_udp_capture(
            &capture,
            40001,
            40002,
            b"GET / HTTP/1.1\r\nHost: bench.local\r\n\r\n",
        );
        let (lines, findings) = run_extract_without_tshark(&dir, &capture);
        assert!(lines
            .iter()
            .any(|(level, text)| level == "info" && text.contains("抓包中未出现 HTTP 协议，跳过")));
        assert!(lines
            .iter()
            .any(|(level, text)| level == "warn" && text == "未发现 HTTP 流量"));
        assert!(findings.is_empty());
    }
}
