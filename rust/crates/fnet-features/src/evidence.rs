//! Log-evidence import and correlation (Suricata ``eve.json`` / Zeek logs).
//!
//! Port of ``fnet/utils/evidence.py`` plus the ``forensics.log_import``
//! handler (``checkBox_54``) from ``fnet/features/forensics.py``.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime};
use fnet_core::context::FeatureContext;
use fnet_core::findings;
use regex::{Regex, RegexBuilder};
use serde_json::{Map, Value};

use crate::common::clean_cell;
use crate::logs::{csv_line, py_repr_value};

pub const MAX_EVENTS: usize = 20_000;
pub const MAX_PAIRS: usize = 2_000;
pub const DEFAULT_WINDOW: f64 = 300.0;
pub const DEFAULT_LOG_MIN_SCORE: i64 = 1;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Event {
    pub time: String,
    pub epoch: Option<f64>,
    pub src_ip: String,
    pub src_port: Option<i64>,
    pub dst_ip: String,
    pub dst_port: Option<i64>,
    pub proto: String,
    pub source: String,
    pub event_type: String,
    pub summary: String,
    pub category: String,
    pub severity: Option<i64>,
    pub signature: String,
    pub reference: String,
}

#[derive(Debug, Clone)]
pub struct Pair {
    pub finding_index: usize,
    pub event_index: usize,
    pub score: i64,
    pub reasons: Vec<String>,
    pub ip_score: i64,
    pub port_overlap: bool,
    pub time_delta: Option<f64>,
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn split_lines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'\n' {
            let mut end = index;
            if end > start && bytes[end - 1] == b'\r' {
                end -= 1;
            }
            out.push(&text[start..end]);
            start = index + 1;
        } else if bytes[index] == b'\r' {
            out.push(&text[start..index]);
            if index + 1 < bytes.len() && bytes[index + 1] == b'\n' {
                index += 1;
            }
            start = index + 1;
        }
        index += 1;
    }
    if start < bytes.len() {
        out.push(&text[start..]);
    }
    out
}

fn json_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().map(|f| f != 0.0).unwrap_or(true),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    }
}

fn json_str(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(flag)) => {
            if *flag {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Some(Value::Number(number)) => {
            if let Some(int) = number.as_i64() {
                int.to_string()
            } else if let Some(float) = number.as_f64() {
                crate::logs::py_float_repr(float)
            } else {
                number.to_string()
            }
        }
        Some(other) => py_repr_value(other),
    }
}

fn clean_value(value: Option<&Value>) -> String {
    clean_text(&json_str(value))
}

fn clean_text(text: &str) -> String {
    let trimmed = text.trim();
    let lowered = trimmed.to_lowercase();
    if matches!(lowered.as_str(), "" | "-" | "(empty)" | "(unknown)") {
        String::new()
    } else {
        trimmed.to_string()
    }
}

fn or_value<'a>(first: Option<&'a Value>, second: Option<&'a Value>) -> Option<&'a Value> {
    if json_truthy(first) {
        first
    } else {
        second
    }
}

fn py_str_value(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".to_string(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(flag)) => {
            if *flag {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Some(Value::Number(number)) => {
            if let Some(int) = number.as_i64() {
                int.to_string()
            } else if let Some(float) = number.as_f64() {
                crate::logs::py_float_repr(float)
            } else {
                number.to_string()
            }
        }
        Some(other) => py_repr_value(other),
    }
}

fn as_port(value: Option<&Value>) -> Option<i64> {
    let text = py_str_value(value);
    let port = text.trim().parse::<i64>().ok()?;
    if (0..=65535).contains(&port) {
        Some(port)
    } else {
        None
    }
}

fn as_port_text(text: &str) -> Option<i64> {
    let port = text.trim().parse::<i64>().ok()?;
    if (0..=65535).contains(&port) {
        Some(port)
    } else {
        None
    }
}

fn int_lenient(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_f64().filter(|f| f.is_finite()).map(|f| f.trunc() as i64)),
        Value::Bool(flag) => Some(if *flag { 1 } else { 0 }),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn naive_epoch(stamp: NaiveDateTime) -> f64 {
    let utc = stamp.and_utc();
    utc.timestamp() as f64 + utc.timestamp_subsec_nanos() as f64 / 1e9
}

fn aware_epoch(stamp: DateTime<chrono::FixedOffset>) -> f64 {
    stamp.timestamp() as f64 + stamp.timestamp_subsec_nanos() as f64 / 1e9
}

fn compact_offset_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([+-])(\d{2})(\d{2})$").unwrap())
}

fn hour_offset_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([+-])(\d{2})$").unwrap())
}

pub fn parse_timestamp(value: Option<&Value>) -> Option<f64> {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(_)) => None,
        Some(Value::Number(number)) => number.as_f64(),
        Some(Value::String(text)) => parse_timestamp_str(text),
        _ => None,
    }
}

pub fn parse_timestamp_str(text: &str) -> Option<f64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(number) = trimmed.parse::<f64>() {
        return Some(number);
    }
    let mut candidate = trimmed.to_string();
    if candidate.ends_with('Z') || candidate.ends_with('z') {
        candidate.truncate(candidate.len() - 1);
        candidate.push_str("+00:00");
    }
    if candidate.contains(':') {
        candidate = compact_offset_re()
            .replace(&candidate, "${1}${2}:${3}")
            .to_string();
        candidate = hour_offset_re()
            .replace(&candidate, "${1}${2}:00")
            .to_string();
    }
    if let Ok(stamp) = DateTime::parse_from_rfc3339(&candidate) {
        return Some(aware_epoch(stamp));
    }
    let aware_formats = [
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%.f%:z",
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%d %H:%M:%S%.f%z",
    ];
    for format in aware_formats {
        if let Ok(stamp) = DateTime::parse_from_str(&candidate, format) {
            return Some(aware_epoch(stamp));
        }
    }
    let naive_formats = [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ];
    for format in naive_formats {
        if let Ok(stamp) = NaiveDateTime::parse_from_str(&candidate, format) {
            return Some(naive_epoch(stamp));
        }
    }
    if let Ok(date) = NaiveDate::parse_from_str(&candidate, "%Y-%m-%d") {
        if let Some(stamp) = date.and_hms_opt(0, 0, 0) {
            return Some(naive_epoch(stamp));
        }
    }
    if let Ok(stamp) = NaiveDateTime::parse_from_str(&candidate, "%Y/%m/%d %H:%M:%S") {
        return Some(naive_epoch(stamp));
    }
    let time_candidate = candidate.split(' ').next().unwrap_or(&candidate);
    for format in ["%H:%M:%S%.f", "%H:%M:%S"] {
        if let Ok(time) = NaiveTime::parse_from_str(time_candidate, format) {
            let date = NaiveDate::from_ymd_opt(1900, 1, 1)?;
            let stamp = NaiveDateTime::new(date, time);
            return Some(naive_epoch(stamp));
        }
    }
    None
}

fn ipv4_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:\d{1,3}\.){3}\d{1,3}").unwrap())
}

fn valid_ipv4(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|part| {
        !part.is_empty()
            && part.chars().all(|ch| ch.is_ascii_digit())
            && part.parse::<u32>().map(|n| n <= 255).unwrap_or(false)
    })
}

pub fn extract_ips(text: &str) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    let mut known: HashSet<String> = HashSet::new();
    let bytes = text.as_bytes();
    for matched in ipv4_re().find_iter(text) {
        let start = matched.start();
        let end = matched.end();
        if start > 0 {
            let prev = bytes[start - 1];
            if prev.is_ascii_digit() || prev == b'.' {
                continue;
            }
        }
        if end < bytes.len() {
            let next = bytes[end];
            if next.is_ascii_digit() || next == b'.' {
                continue;
            }
        }
        let ip = matched.as_str();
        if valid_ipv4(ip) && known.insert(ip.to_string()) {
            seen.push(ip.to_string());
        }
    }
    seen
}

fn port_pattern_1() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(r"(\d{1,5})/(?:tcp|udp)")
            .case_insensitive(true)
            .build()
            .unwrap()
    })
}

fn port_pattern_2() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(r"(?:端口|port)[=:：\s]+(\d{1,5})")
            .case_insensitive(true)
            .build()
            .unwrap()
    })
}

fn port_pattern_3() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})").unwrap())
}

pub fn extract_ports(text: &str) -> Vec<i64> {
    let mut ports: Vec<i64> = Vec::new();
    let bytes = text.as_bytes();
    for captures in port_pattern_1().captures_iter(text) {
        let whole = captures.get(0).unwrap();
        if whole.start() > 0 {
            let prev = bytes[whole.start() - 1];
            if prev.is_ascii_digit() || prev == b'.' {
                continue;
            }
        }
        if let Some(raw) = captures.get(1) {
            if let Some(port) = as_port_text(raw.as_str()) {
                if port != 0 && !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
    }
    for captures in port_pattern_2().captures_iter(text) {
        if let Some(raw) = captures.get(1) {
            if let Some(port) = as_port_text(raw.as_str()) {
                if port != 0 && !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
    }
    for captures in port_pattern_3().captures_iter(text) {
        let whole = captures.get(0).unwrap();
        if whole.end() < bytes.len() {
            let next = bytes[whole.end()];
            if next.is_ascii_digit() || next == b'.' {
                continue;
            }
        }
        if let Some(raw) = captures.get(2) {
            if let Some(port) = as_port_text(raw.as_str()) {
                if port != 0 && !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
    }
    ports
}

pub fn finding_epoch(finding: &Value) -> Option<f64> {
    let object = finding.as_object()?;
    let capture = object.get("capture");
    if let Some(stamp) = parse_timestamp(capture) {
        return Some(stamp);
    }
    let extra_time = object
        .get("extra")
        .and_then(|value| value.as_object())
        .and_then(|map| map.get("time"));
    if let Some(stamp) = parse_timestamp(extra_time) {
        return Some(stamp);
    }
    let time_field = match object.get("time") {
        Some(value) if json_truthy(Some(value)) => json_str(Some(value)),
        _ => String::new(),
    };
    if time_field.contains('-') || time_field.contains('/') {
        if let Some(stamp) = parse_timestamp_str(&time_field) {
            return Some(stamp);
        }
    }
    None
}

fn finding_endpoints(finding: &Value) -> (Vec<String>, Vec<i64>) {
    let object = match finding.as_object() {
        Some(object) => object,
        None => return (Vec::new(), Vec::new()),
    };
    let empty = Map::new();
    let extra = object
        .get("extra")
        .and_then(|value| value.as_object())
        .unwrap_or(&empty);
    let mut ips: Vec<String> = Vec::new();
    let mut ports: Vec<i64> = Vec::new();
    let raw_ips = or_value(object.get("ips"), extra.get("ips"));
    let raw_ports = or_value(object.get("ports"), extra.get("ports"));
    if json_truthy(raw_ips) {
        if let Some(Value::Array(items)) = raw_ips {
            for item in items {
                let text = json_str(Some(item)).trim().to_string();
                if !text.is_empty() {
                    ips.push(text);
                }
            }
        } else if let Some(value) = raw_ips {
            for part in json_str(Some(value)).split(',') {
                let text = part.trim();
                if !text.is_empty() {
                    ips.push(text.to_string());
                }
            }
        }
    }
    if json_truthy(raw_ports) {
        match raw_ports {
            Some(Value::Array(items)) => {
                for item in items {
                    if let Some(port) = as_port(Some(item)) {
                        if port != 0 {
                            ports.push(port);
                        }
                    }
                }
            }
            Some(value) => {
                for part in json_str(Some(value))
                    .split(|ch: char| ch == ',' || ch.is_whitespace())
                    .filter(|part| !part.is_empty())
                {
                    if let Some(port) = as_port_text(part) {
                        if port != 0 {
                            ports.push(port);
                        }
                    }
                }
            }
            None => {}
        }
    }
    let mut text_parts: Vec<String> = Vec::new();
    for key in ["summary", "detail", "frame", "feature"] {
        let value = object.get(key);
        if json_truthy(value) {
            text_parts.push(json_str(value));
        } else {
            text_parts.push(String::new());
        }
    }
    let text = text_parts.join(" ");
    if ips.is_empty() {
        ips = extract_ips(&text);
    }
    if ports.is_empty() {
        ports = extract_ports(&text);
    }
    (ips, ports)
}

// ---------------------------------------------------------------------------
// Suricata eve.json
// ---------------------------------------------------------------------------

pub fn parse_suricata_eve(text: &str, event_types: Option<&[String]>) -> Vec<Event> {
    let wanted: Option<HashSet<String>> = event_types.map(|items| {
        items
            .iter()
            .map(|item| item.trim().to_lowercase())
            .filter(|item| !item.is_empty())
            .collect()
    });
    let mut events: Vec<Event> = Vec::new();
    for raw_line in split_lines(text) {
        if events.len() >= MAX_EVENTS {
            break;
        }
        let line = raw_line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(data) = value.as_object() else {
            continue;
        };
        let event_type = clean_value(data.get("event_type")).to_lowercase();
        if let Some(wanted) = &wanted {
            if !wanted.contains(&event_type) {
                continue;
            }
        }
        let alert = data.get("alert").and_then(|item| item.as_object());
        let signature = clean_value(alert.and_then(|map| map.get("signature")));
        let category = clean_value(alert.and_then(|map| map.get("category")));
        let severity = alert
            .and_then(|map| map.get("severity"))
            .filter(|value| !value.is_null())
            .and_then(int_lenient);
        let summary = if event_type == "alert" {
            let mut summary = if signature.is_empty() {
                "alert".to_string()
            } else {
                signature.clone()
            };
            if !category.is_empty() {
                summary = format!("{summary} [{category}]");
            }
            if let Some(severity) = severity {
                summary = format!("{summary} (severity {severity})");
            }
            summary
        } else if event_type == "dns" {
            let dns = data.get("dns").and_then(|item| item.as_object());
            let target = clean_value(or_value(
                dns.and_then(|map| map.get("rrname")),
                dns.and_then(|map| map.get("query")),
            ));
            if target.is_empty() {
                "DNS 事件".to_string()
            } else {
                format!("DNS 查询 {target}")
            }
        } else if event_type == "http" {
            let http = data.get("http").and_then(|item| item.as_object());
            let method = clean_value(http.and_then(|map| map.get("http_method")));
            let hostname = clean_value(http.and_then(|map| map.get("hostname")));
            let url = clean_value(http.and_then(|map| map.get("url")));
            let target = if !hostname.is_empty() || !url.is_empty() {
                format!("{hostname}{url}")
            } else {
                String::new()
            };
            let parts: Vec<String> = [method, target]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect();
            if parts.is_empty() {
                "HTTP 请求".to_string()
            } else {
                parts.join(" ")
            }
        } else if event_type == "fileinfo" {
            let info = data.get("fileinfo").and_then(|item| item.as_object());
            let filename = clean_value(info.and_then(|map| map.get("filename")));
            if filename.is_empty() {
                "文件事件".to_string()
            } else {
                format!("文件 {filename}")
            }
        } else {
            format!(
                "{} 事件",
                if event_type.is_empty() {
                    "event"
                } else {
                    &event_type
                }
            )
        };
        let timestamp = data.get("timestamp");
        let time = if json_truthy(timestamp) {
            json_str(timestamp)
        } else {
            String::new()
        };
        events.push(Event {
            time,
            epoch: parse_timestamp(timestamp),
            src_ip: clean_value(data.get("src_ip")),
            src_port: as_port(data.get("src_port")),
            dst_ip: clean_value(data.get("dest_ip")),
            dst_port: as_port(data.get("dest_port")),
            proto: clean_value(data.get("proto")).to_lowercase(),
            source: "suricata:eve".to_string(),
            event_type: if event_type.is_empty() {
                "event".to_string()
            } else {
                event_type
            },
            summary,
            category,
            severity,
            signature,
            reference: clean_value(data.get("flow_id")),
        });
    }
    events
}

// ---------------------------------------------------------------------------
// Zeek logs (TSV with #headers and JSON streaming)
// ---------------------------------------------------------------------------

fn first_value(value: Option<&Value>) -> String {
    let text = clean_value(value);
    if text.is_empty() {
        return String::new();
    }
    text.split(|ch: char| ch == ',' || ch.is_whitespace())
        .next()
        .unwrap_or("")
        .to_string()
}

fn zeek_endpoints(record: &Value) -> (String, Option<i64>, String, Option<i64>) {
    let identifiers = record.get("id").and_then(|item| item.as_object());
    let first = or_value(
        identifiers.and_then(|map| map.get("orig_h")),
        record.get("id.orig_h"),
    );
    let mut src_ip = clean_value(first);
    if src_ip.is_empty() {
        src_ip = first_value(or_value(
            record.get("tx_hosts"),
            record.get("id.orig_h6"),
        ));
    }
    let second = or_value(
        identifiers.and_then(|map| map.get("resp_h")),
        record.get("id.resp_h"),
    );
    let mut dst_ip = clean_value(second);
    if dst_ip.is_empty() {
        dst_ip = first_value(or_value(
            record.get("rx_hosts"),
            record.get("id.resp_h6"),
        ));
    }
    let src_port = as_port(or_value(
        identifiers.and_then(|map| map.get("orig_p")),
        record.get("id.orig_p"),
    ));
    let dst_port = as_port(or_value(
        identifiers.and_then(|map| map.get("resp_p")),
        record.get("id.resp_p"),
    ));
    (src_ip, src_port, dst_ip, dst_port)
}

fn zeek_summary(log_type: &str, record: &Value, event: &Event) -> String {
    if log_type == "http" {
        let host = clean_value(record.get("host"));
        let uri = clean_value(record.get("uri"));
        let method = clean_value(record.get("method"));
        let target = if !host.is_empty() || !uri.is_empty() {
            format!("{host}{uri}")
        } else {
            String::new()
        };
        let parts: Vec<String> = [method, target]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect();
        let mut summary = if parts.is_empty() {
            "http 请求".to_string()
        } else {
            parts.join(" ")
        };
        let status = clean_value(record.get("status_code"));
        if !status.is_empty() {
            summary.push_str(&format!(" -> {status}"));
        }
        return summary;
    }
    if log_type == "dns" {
        let rcode = clean_value(record.get("rcode_name"));
        let query = clean_value(record.get("query"));
        let mut summary = format!(
            "DNS 查询 {}",
            if query.is_empty() { "?" } else { &query }
        );
        if !rcode.is_empty() {
            summary.push_str(&format!(" ({rcode})"));
        }
        return summary;
    }
    if log_type == "ssl" {
        let sni = clean_value(record.get("server_name"));
        let version = clean_value(record.get("version"));
        let mut summary = "TLS 会话".to_string();
        if !sni.is_empty() {
            summary.push_str(&format!(" SNI={sni}"));
        }
        if !version.is_empty() {
            summary.push_str(&format!(" ({version})"));
        }
        return summary;
    }
    if log_type == "notice" {
        let note = clean_value(record.get("note"));
        let message = clean_value(record.get("msg"));
        if !note.is_empty() && !message.is_empty() {
            return format!("{note}: {message}");
        }
        if !note.is_empty() {
            return note;
        }
        if !message.is_empty() {
            return message;
        }
        return "notice".to_string();
    }
    if log_type.is_empty() || log_type == "conn" {
        let service = clean_value(record.get("service"));
        let src = if event.src_ip.is_empty() {
            "?"
        } else {
            &event.src_ip
        };
        let dst = if event.dst_ip.is_empty() {
            "?"
        } else {
            &event.dst_ip
        };
        let sport = event
            .src_port
            .filter(|port| *port != 0)
            .map(|port| port.to_string())
            .unwrap_or_else(|| "?".to_string());
        let dport = event
            .dst_port
            .filter(|port| *port != 0)
            .map(|port| port.to_string())
            .unwrap_or_else(|| "?".to_string());
        let mut summary = format!("连接 {src}:{sport} -> {dst}:{dport}");
        let tail_parts: Vec<String> = [event.proto.clone(), service]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect();
        if !tail_parts.is_empty() {
            summary.push_str(&format!(" ({})", tail_parts.join("/")));
        }
        return summary;
    }
    format!(
        "{} 事件",
        if log_type.is_empty() { "event" } else { log_type }
    )
}

fn zeek_event(log_type: &str, record: &Value, source: &str) -> Event {
    let (src_ip, src_port, dst_ip, dst_port) = zeek_endpoints(record);
    let epoch = parse_timestamp(record.get("ts"));
    let ts = record.get("ts");
    let time = if json_truthy(ts) {
        json_str(ts)
    } else {
        String::new()
    };
    let category = if log_type == "notice" {
        clean_value(record.get("note"))
    } else {
        clean_value(record.get("category"))
    };
    let mut event = Event {
        time,
        epoch,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        proto: clean_value(record.get("proto")).to_lowercase(),
        source: source.to_string(),
        event_type: if log_type.is_empty() {
            "event".to_string()
        } else {
            log_type.to_string()
        },
        summary: String::new(),
        category,
        severity: None,
        signature: clean_value(record.get("signature")),
        reference: clean_value(or_value(record.get("uid"), record.get("flow_id"))),
    };
    event.summary = zeek_summary(log_type, record, &event);
    event
}

fn zeek_json_event(record: &Value) -> Event {
    let log_type = clean_value(record.get("_path")).to_lowercase();
    let source = if log_type.is_empty() {
        "zeek".to_string()
    } else {
        format!("zeek:{log_type}")
    };
    zeek_event(&log_type, record, &source)
}

fn zeek_tsv_type(field_names: &HashSet<String>) -> String {
    let has = |name: &str| field_names.iter().any(|item| item == name);
    if has("uri") || has("host") {
        return "http".to_string();
    }
    if has("query") {
        return "dns".to_string();
    }
    if has("server_name") {
        return "ssl".to_string();
    }
    if has("note") {
        return "notice".to_string();
    }
    if has("id.orig_h") || has("uid") {
        return "conn".to_string();
    }
    "event".to_string()
}

fn zeek_fields(line: &str, fields: &mut HashMap<usize, String>) {
    if !line.starts_with("#fields") {
        return;
    }
    for (index, name) in line.split('\t').skip(1).enumerate() {
        fields.insert(index, name.trim().to_string());
    }
}

fn zeek_tsv_event(line: &str, fields: &HashMap<usize, String>) -> Option<Event> {
    let mut row: Map<String, Value> = Map::new();
    for (index, value) in line.split('\t').enumerate() {
        let key = fields
            .get(&index)
            .cloned()
            .unwrap_or_else(|| format!("col{index}"));
        row.insert(key, Value::String(value.to_string()));
    }
    if !row.contains_key("ts") && !row.contains_key("id.orig_h") && !row.contains_key("uid") {
        return None;
    }
    let row_value = Value::Object(row);
    let has_ts = parse_timestamp(row_value.get("ts")).is_some();
    let has_endpoints = !clean_value(row_value.get("id.orig_h")).is_empty()
        || !clean_value(row_value.get("id.resp_h")).is_empty()
        || !clean_value(row_value.get("uid")).is_empty();
    if !(has_ts || has_endpoints) {
        return None;
    }
    let names: HashSet<String> = fields.values().cloned().collect();
    let log_type = zeek_tsv_type(&names);
    let mut event = zeek_event(&log_type, &row_value, "zeek:tsv");
    if log_type.is_empty() || log_type == "event" {
        event.event_type = "event".to_string();
    }
    Some(event)
}

pub fn parse_zeek(text: &str) -> Vec<Event> {
    let mut fields: HashMap<usize, String> = HashMap::new();
    let mut events: Vec<Event> = Vec::new();
    for raw_line in split_lines(text) {
        if events.len() >= MAX_EVENTS {
            break;
        }
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            zeek_fields(line, &mut fields);
            continue;
        }
        if line.trim_start().starts_with('{') {
            if let Ok(record) = serde_json::from_str::<Value>(line) {
                if record.is_object() {
                    events.push(zeek_json_event(&record));
                }
            }
            continue;
        }
        if let Some(event) = zeek_tsv_event(line, &fields) {
            events.push(event);
        }
    }
    events
}

// ---------------------------------------------------------------------------
// Unified entry point
// ---------------------------------------------------------------------------

pub fn detect_format(text: &str) -> Option<&'static str> {
    for raw_line in split_lines(text) {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if ["#separator", "#fields", "#path", "#types"]
            .iter()
            .any(|prefix| line.starts_with(prefix))
        {
            return Some("zeek");
        }
        if !line.starts_with('{') {
            continue;
        }
        let Ok(record) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(object) = record.as_object() else {
            continue;
        };
        if object.contains_key("timestamp") || object.contains_key("event_type") {
            return Some("suricata");
        }
        if object.contains_key("_path") {
            return Some("zeek");
        }
    }
    None
}

pub fn parse_events(text: &str) -> Vec<Event> {
    let mut fields: HashMap<usize, String> = HashMap::new();
    let mut events: Vec<Event> = Vec::new();
    for raw_line in split_lines(text) {
        if events.len() >= MAX_EVENTS {
            break;
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            zeek_fields(line, &mut fields);
            continue;
        }
        if !line.starts_with('{') {
            if let Some(event) = zeek_tsv_event(line, &fields) {
                events.push(event);
            }
            continue;
        }
        let Ok(record) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if !record.is_object() {
            continue;
        }
        let object = record.as_object().unwrap();
        if object.contains_key("timestamp") || object.contains_key("event_type") {
            events.extend(parse_suricata_eve(line, None));
        } else {
            events.push(zeek_json_event(&record));
        }
    }
    events
}

pub fn parse_file<P: AsRef<std::path::Path>>(path: P) -> Vec<Event> {
    match std::fs::read(path) {
        Ok(bytes) => parse_events(&String::from_utf8_lossy(&bytes)),
        Err(_) => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Correlation
// ---------------------------------------------------------------------------

struct Prepared {
    index: usize,
    ips: HashSet<String>,
    ports: HashSet<i64>,
    time: Option<f64>,
}

pub fn correlate(
    events: &[Event],
    findings: &[Value],
    window: f64,
    min_score: i64,
) -> Vec<Pair> {
    let mut prepared: Vec<Prepared> = Vec::new();
    for (index, finding) in findings.iter().enumerate() {
        if !finding.is_object() {
            continue;
        }
        let (ips, ports) = finding_endpoints(finding);
        prepared.push(Prepared {
            index,
            ips: ips.into_iter().collect(),
            ports: ports.into_iter().collect(),
            time: finding_epoch(finding),
        });
    }
    if prepared.is_empty() {
        return Vec::new();
    }
    let mut by_ip: HashMap<String, Vec<usize>> = HashMap::new();
    for (position, entry) in prepared.iter().enumerate() {
        for ip in &entry.ips {
            by_ip.entry(ip.clone()).or_default().push(position);
        }
    }
    let mut pairs: Vec<Pair> = Vec::new();
    for (event_index, event) in events.iter().enumerate() {
        let mut event_ips: HashSet<String> = HashSet::new();
        if !event.src_ip.is_empty() {
            event_ips.insert(event.src_ip.clone());
        }
        if !event.dst_ip.is_empty() {
            event_ips.insert(event.dst_ip.clone());
        }
        let mut event_ports: HashSet<i64> = HashSet::new();
        if let Some(port) = event.src_port {
            event_ports.insert(port);
        }
        if let Some(port) = event.dst_port {
            event_ports.insert(port);
        }
        let event_epoch = match event.epoch {
            Some(epoch) => Some(epoch),
            None => parse_timestamp_str(&event.time),
        };
        let mut candidate_positions: HashSet<usize> = HashSet::new();
        for ip in &event_ips {
            if let Some(entries) = by_ip.get(ip) {
                for position in entries {
                    candidate_positions.insert(*position);
                }
            }
        }
        let mut candidates: Vec<usize> = candidate_positions.into_iter().collect();
        candidates.sort_unstable();
        for position in candidates {
            let entry = &prepared[position];
            let mut matched_ips: Vec<&String> = event_ips
                .iter()
                .filter(|ip| entry.ips.contains(*ip))
                .collect();
            if matched_ips.is_empty() {
                continue;
            }
            let ip_score = if matched_ips.len() >= 2 && event_ips.len() >= 2 {
                2
            } else {
                1
            };
            let mut reasons: Vec<String> = Vec::new();
            if ip_score == 2 {
                reasons.push("ip:both".to_string());
            } else {
                matched_ips.sort();
                reasons.push(format!("ip:{}", matched_ips[0]));
            }
            let port_hit = !entry.ports.is_empty()
                && event_ports.iter().any(|port| entry.ports.contains(port));
            if port_hit {
                reasons.push("port".to_string());
            }
            let mut time_delta: Option<f64> = None;
            if let (Some(event_time), Some(finding_time)) = (event_epoch, entry.time) {
                let delta = (event_time - finding_time).abs();
                if delta > window {
                    continue;
                }
                time_delta = Some(delta);
                reasons.push("time".to_string());
            }
            let score = ip_score
                + if port_hit { 1 } else { 0 }
                + if time_delta.is_some() { 2 } else { 0 };
            if score < min_score {
                continue;
            }
            pairs.push(Pair {
                finding_index: entry.index,
                event_index,
                score,
                reasons,
                ip_score,
                port_overlap: port_hit,
                time_delta,
            });
            if pairs.len() >= MAX_PAIRS {
                break;
            }
        }
        if pairs.len() >= MAX_PAIRS {
            break;
        }
    }
    pairs.sort_by(|a, b| {
        (-b.score)
            .cmp(&(-a.score))
            .then_with(|| a.finding_index.cmp(&b.finding_index))
            .then_with(|| a.event_index.cmp(&b.event_index))
    });
    pairs.truncate(MAX_PAIRS);
    pairs
}

// ---------------------------------------------------------------------------
// forensics.log_import (checkBox_54)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct MappedEvent {
    pub time: String,
    pub format: String,
    pub event_type: String,
    pub src: String,
    pub sport: String,
    pub dst: String,
    pub dport: String,
    pub proto: String,
    pub severity: String,
    pub summary: String,
    pub signature: String,
}

fn is_numeric_text(text: &str) -> bool {
    let mut parts = text.split('.');
    let first = parts.next().unwrap_or("");
    if first.is_empty() || !first.chars().all(|ch| ch.is_ascii_digit()) {
        return false;
    }
    match parts.next() {
        None => true,
        Some(second) => {
            !second.is_empty()
                && second.chars().all(|ch| ch.is_ascii_digit())
                && parts.next().is_none()
        }
    }
}

fn event_time(event: &Event) -> String {
    let text = event.time.clone();
    if is_numeric_text(&text) {
        if let Ok(seconds) = text.parse::<f64>() {
            if seconds.is_finite() {
                if let Some(stamp) = DateTime::from_timestamp(seconds.trunc() as i64, 0) {
                    return stamp.format("%Y-%m-%d %H:%M:%S").to_string();
                }
            }
        }
    }
    text
}

fn severity_label(event: &Event) -> String {
    if event.event_type != "alert" {
        return "info".to_string();
    }
    match event.severity {
        Some(1) => "high".to_string(),
        Some(2) => "medium".to_string(),
        _ => "low".to_string(),
    }
}

fn port_text(port: Option<i64>) -> String {
    match port {
        None => String::new(),
        Some(value) => value.to_string(),
    }
}

pub fn map_event(event: &Event) -> MappedEvent {
    let source = event.source.clone();
    let format = source.split(':').next().unwrap_or("").to_string();
    MappedEvent {
        time: event_time(event),
        format,
        event_type: if event.event_type.is_empty() {
            "event".to_string()
        } else {
            event.event_type.clone()
        },
        src: event.src_ip.clone(),
        sport: port_text(event.src_port),
        dst: event.dst_ip.clone(),
        dport: port_text(event.dst_port),
        proto: event.proto.clone(),
        severity: severity_label(event),
        summary: event.summary.clone(),
        signature: event.signature.clone(),
    }
}

fn forensics_int_param(value: Option<&Value>, default: i64) -> i64 {
    let parsed = match value {
        None | Some(Value::Null) => None,
        Some(Value::Bool(flag)) => Some(if *flag { 1 } else { 0 }),
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_f64().filter(|f| f.is_finite()).map(|f| f.trunc() as i64)),
        Some(Value::String(text)) => text.trim().parse::<i64>().ok(),
        _ => None,
    };
    match parsed {
        Some(value) => value.max(0),
        None => default,
    }
}

fn forensics_float_param(value: Option<&Value>, default: f64) -> f64 {
    let parsed = match value {
        None | Some(Value::Null) => None,
        Some(Value::Bool(flag)) => Some(if *flag { 1.0 } else { 0.0 }),
        Some(Value::Number(number)) => number.as_f64(),
        Some(Value::String(text)) => text.trim().parse::<f64>().ok(),
        _ => None,
    };
    match parsed {
        Some(number) => {
            if number.is_nan() {
                0.0
            } else {
                number.max(0.0)
            }
        }
        None => default,
    }
}

pub fn read_log_source(ctx: &FeatureContext) -> Option<String> {
    let raw_path = crate::logs::py_truthy_str(ctx.param("log_path"));
    let raw_path = raw_path.trim();
    if !raw_path.is_empty() {
        let target = fnet_core::paths::expanduser(raw_path);
        let path_buf = std::path::PathBuf::from(&target);
        if !path_buf.is_file() {
            ctx.report(
                &format!("日志文件不存在: {}", crate::audit::py_path_str(&path_buf)),
                "error",
            );
            return None;
        }
        match std::fs::read(&path_buf) {
            Ok(bytes) => return Some(String::from_utf8_lossy(&bytes).to_string()),
            Err(err) => {
                ctx.report(&format!("读取日志文件失败: {err}"), "error");
                return None;
            }
        }
    }
    let text = crate::logs::py_truthy_str(ctx.param("log_text"));
    if text.trim().is_empty() {
        ctx.report(
            "未提供日志：请在参数中填写 log_path（eve.json / Zeek 日志文件路径）或直接粘贴 log_text",
            "error",
        );
        return None;
    }
    Some(text)
}

fn event_csv(events: &[MappedEvent], related: &HashSet<usize>) -> String {
    let headers = [
        "序号",
        "时间",
        "格式",
        "事件类型",
        "源IP",
        "源端口",
        "目的IP",
        "目的端口",
        "协议",
        "严重级别",
        "摘要",
        "与流量发现相关",
    ];
    let mut out = String::new();
    let header_cells: Vec<String> = headers.iter().map(|item| item.to_string()).collect();
    out.push_str(&csv_line(&header_cells));
    for (index, event) in events.iter().enumerate() {
        let row = vec![
            (index + 1).to_string(),
            event.time.clone(),
            event.format.clone(),
            event.event_type.clone(),
            event.src.clone(),
            event.sport.clone(),
            event.dst.clone(),
            event.dport.clone(),
            event.proto.clone(),
            event.severity.clone(),
            clean_cell(&event.summary, 240),
            if related.contains(&index) {
                "是".to_string()
            } else {
                String::new()
            },
        ];
        out.push_str(&csv_line(&row));
    }
    out
}

pub fn log_import(ctx: &mut FeatureContext) {
    let Some(text) = read_log_source(ctx) else {
        return;
    };
    let Some(fmt) = detect_format(&text) else {
        ctx.report(
            "无法识别日志格式：请提供 Suricata eve.json（JSON Lines，含 timestamp/event_type 字段）或 Zeek TSV 日志（conn.log/dns.log/http.log 等，带 #fields 头）",
            "error",
        );
        return;
    };
    let cem_events = parse_events(&text);
    let mut events: Vec<MappedEvent> = Vec::new();
    for event in &cem_events {
        if ctx.check_cancel().is_err() {
            return;
        }
        events.push(map_event(event));
    }
    ctx.report(
        &format!(
            "日志格式识别为 {fmt}，共归一化 {} 条事件",
            events.len()
        ),
        "good",
    );
    if events.is_empty() {
        ctx.report("日志中没有可归一化的事件", "warn");
        ctx.set_progress(100);
        return;
    }
    let window = forensics_float_param(ctx.param("log_window"), DEFAULT_WINDOW);
    let min_score = forensics_int_param(ctx.param("log_min_score"), DEFAULT_LOG_MIN_SCORE);
    let findings_json: Vec<Value> = ctx.findings.iter().map(findings::to_json).collect();
    let pairs = correlate(&cem_events, &findings_json, window, min_score);
    let related: HashSet<usize> = pairs.iter().map(|pair| pair.event_index).collect();
    let rows: Vec<Vec<String>> = events
        .iter()
        .enumerate()
        .map(|(index, event)| {
            vec![
                event.time.clone(),
                format!(
                    "{}:{}",
                    event.src,
                    if event.sport.is_empty() {
                        "-"
                    } else {
                        &event.sport
                    }
                ),
                format!(
                    "{}:{}",
                    event.dst,
                    if event.dport.is_empty() {
                        "-"
                    } else {
                        &event.dport
                    }
                ),
                if event.proto.is_empty() {
                    "-".to_string()
                } else {
                    event.proto.clone()
                },
                event.event_type.clone(),
                event.severity.clone(),
                clean_cell(&event.summary, 180),
                if related.contains(&index) {
                    "是".to_string()
                } else {
                    String::new()
                },
            ]
        })
        .collect();
    crate::common::table(
        ctx,
        "日志事件（统一事件模型）",
        &[
            "时间".to_string(),
            "源".to_string(),
            "目的".to_string(),
            "协议".to_string(),
            "类型".to_string(),
            "级别".to_string(),
            "摘要".to_string(),
            "相关".to_string(),
        ],
        &rows,
        100,
        160,
    );
    if ctx.findings.is_empty() {
        ctx.report(
            "当前任务没有流量发现（findings），仅输出日志归一化结果",
            "info",
        );
    } else if !related.is_empty() {
        ctx.report(
            &format!("===== 与流量发现相关的事件（{} 条）=====", related.len()),
            "good",
        );
        let mut ordered: Vec<usize> = related.iter().copied().collect();
        ordered.sort_unstable();
        for index in ordered.into_iter().take(100) {
            let event = &events[index];
            ctx.report(
                &format!(
                    "[{}] {} -> {} {}",
                    if event.time.is_empty() {
                        "-"
                    } else {
                        &event.time
                    },
                    event.src,
                    event.dst,
                    clean_cell(&event.summary, 180)
                ),
                "warn",
            );
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("log_format".to_string(), fmt.to_string());
            extra.insert("event_type".to_string(), event.event_type.clone());
            extra.insert("src".to_string(), event.src.clone());
            extra.insert("dst".to_string(), event.dst.clone());
            ctx.add_finding(
                "rule",
                &format!("日志证据: {}", clean_cell(&event.summary, 160)),
                "",
                &format!(
                    "来源 {fmt} 日志 时间 {} {}:{} -> {}:{} 级别 {}",
                    event.time,
                    event.src,
                    event.sport,
                    event.dst,
                    event.dport,
                    event.severity
                ),
                "warn",
                Some(extra),
            );
        }
    } else {
        ctx.report("日志事件与当前任务的流量发现没有 IP/端口交集", "warn");
    }
    let mut signatures: Vec<(String, usize)> = Vec::new();
    let mut signature_index: HashMap<String, usize> = HashMap::new();
    for event in &events {
        if event.signature.is_empty() {
            continue;
        }
        if let Some(position) = signature_index.get(&event.signature) {
            signatures[*position].1 += 1;
        } else {
            signature_index.insert(event.signature.clone(), signatures.len());
            signatures.push((event.signature.clone(), 1));
        }
    }
    if !signatures.is_empty() {
        ctx.report(
            &format!("===== 日志告警签名（{} 种）=====", signatures.len()),
            "good",
        );
        let mut sorted = signatures;
        sorted.sort_by(|a, b| b.1.cmp(&a.1));
        for (signature, count) in sorted.into_iter().take(50) {
            ctx.report(&format!("{signature} x{count}"), "warn");
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("log_format".to_string(), fmt.to_string());
            extra.insert("signature".to_string(), signature.clone());
            extra.insert("count".to_string(), count.to_string());
            ctx.add_finding(
                "rule",
                &format!("日志告警签名 {signature}（{count} 次）"),
                "",
                &format!("来源 {fmt} 日志"),
                "warn",
                Some(extra),
            );
        }
    }
    let csv = event_csv(&events, &related);
    let _ = ctx.write_output_text("log_import_events.csv", &csv);
    ctx.report("事件明细已写入 log_import_events.csv", "info");
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const EVE_TEXT: &str = "{\"timestamp\":\"2026-01-01T10:00:00.000000+0000\",\"event_type\":\"alert\",\"src_ip\":\"192.168.1.50\",\"src_port\":49213,\"dest_ip\":\"10.0.0.8\",\"dest_port\":80,\"proto\":\"TCP\",\"alert\":{\"action\":\"allowed\",\"gid\":1,\"signature_id\":2010000,\"rev\":1,\"signature\":\"ET MALWARE Suspicious C2\",\"severity\":1}}\n{\"timestamp\":\"2026-01-01T10:00:01.000000+0000\",\"event_type\":\"http\",\"src_ip\":\"192.168.1.50\",\"src_port\":49213,\"dest_ip\":\"93.184.216.34\",\"dest_port\":80,\"proto\":\"TCP\",\"http\":{\"http_method\":\"GET\",\"hostname\":\"example.com\",\"url\":\"/\"}}\n{\"timestamp\":\"2026-01-01T10:00:02.000000+0000\",\"event_type\":\"dns\",\"src_ip\":\"192.168.1.50\",\"dest_ip\":\"8.8.8.8\",\"proto\":\"UDP\",\"dns\":{\"rrname\":\"evil.example.net\"}}\nnot a json line\n";

    const ZEEK_TEXT: &str = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tconn\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\tconn_state\n#types\ttime\tstring\taddr\tport\taddr\tport\tenumerated\tstring\tinterval\tstring\n1700000000.000000\tCXWfTK3LR9u2S8B1a\t192.168.1.50\t49213\t10.0.0.8\t80\ttcp\thttp\t0.001\tSF\n1700000001.000000\tCXWfTK3LR9u2S8B1b\t192.168.1.51\t51000\t8.8.8.8\t53\tudp\tdns\t0.02\tSF\n";

    #[test]
    fn detects_and_parses_eve_and_zeek() {
        assert_eq!(detect_format(EVE_TEXT), Some("suricata"));
        assert_eq!(detect_format(ZEEK_TEXT), Some("zeek"));
        assert_eq!(detect_format("2026-01-01 INFO something\n"), None);
        let events = parse_events(EVE_TEXT);
        assert_eq!(events.len(), 3);
        let alert = map_event(&events[0]);
        assert_eq!(alert.format, "suricata");
        assert_eq!(alert.event_type, "alert");
        assert_eq!(alert.severity, "high");
        assert_eq!(alert.signature, "ET MALWARE Suspicious C2");
        assert_eq!(alert.src, "192.168.1.50");
        assert_eq!(alert.sport, "49213");
        assert_eq!(alert.dst, "10.0.0.8");
        assert_eq!(alert.dport, "80");
        let dns = map_event(&events[2]);
        assert!(dns.summary.contains("evil.example.net"));
        assert_eq!(dns.severity, "info");
        assert_eq!(dns.dport, "");

        let zeek = parse_events(ZEEK_TEXT);
        assert_eq!(zeek.len(), 2);
        let row = map_event(&zeek[0]);
        assert_eq!(row.format, "zeek");
        assert_eq!(row.src, "192.168.1.50");
        assert_eq!(row.sport, "49213");
        assert_eq!(row.dport, "80");
        assert_eq!(row.proto, "tcp");
        assert_eq!(row.event_type, "conn");
        assert_eq!(row.time, "2023-11-14 22:13:20");
        assert_eq!(row.severity, "info");
    }

    #[test]
    fn timestamps_ips_ports() {
        assert_eq!(parse_timestamp_str("2026-01-01T10:00:00Z"), Some(1767261600.0));
        assert_eq!(parse_timestamp_str("1700000000.000000"), Some(1700000000.0));
        assert_eq!(parse_timestamp_str("2026-01-01 10:00:01"), Some(1767261601.0));
        assert_eq!(parse_timestamp_str("garbage"), None);
        assert_eq!(
            extract_ips("版本 999.1.2.3 与 192.168.1.50 和 192.168.1.50"),
            vec!["192.168.1.50"]
        );
        assert_eq!(extract_ports("10.0.0.1:80 and port 443 and 53/udp"), vec![53, 443, 80]);
    }

    #[test]
    fn correlate_scores_pairs() {
        let events = parse_events(EVE_TEXT);
        let finding = json!({
            "kind": "http", "summary": "HTTP 请求来自 192.168.1.50",
            "detail": "GET / 目标 93.184.216.34:80", "frame": "3",
            "feature": "http.extract", "level": "info", "time": "10:00:01",
            "capture": "2026-01-01 10:00:01"
        });
        let pairs = correlate(&events, &[finding], 300.0, 1);
        let related: Vec<usize> = pairs.iter().map(|pair| pair.event_index).collect();
        let mut sorted = related.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, vec![0, 1, 2]);
        let far = json!({
            "kind": "http", "summary": "HTTP 请求来自 192.168.1.50",
            "capture": "2026-01-01 18:00:00"
        });
        assert!(correlate(&events, &[far], 300.0, 1).is_empty());
        assert_eq!(correlate(&events, &[json!({"summary": "x"})], 300.0, 1).len(), 0);
    }
}
