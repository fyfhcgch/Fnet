//! TCP stream reassembly and port-independent protocol detection.
//!
//! Port of ``fnet/utils/stream.py`` and ``fnet/utils/protocol_detect.py``
//! plus the shared ``protocol_streams`` / ``_matched_streams`` helpers from
//! the Python protocol feature handlers.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use fnet_core::context::FeatureContext;
use fnet_core::pcap::hex_to_bytes;
use regex::bytes::Regex;

use crate::common::tshark_rows;

pub const MAX_STREAM_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const SEQ_MOD: i64 = 0x1_0000_0000;
const SEQ_HALF: i64 = 0x8000_0000;

pub const STREAM_FIELDS: &[&str] = &[
    "frame.number",
    "tcp.stream",
    "ip.src",
    "tcp.srcport",
    "ip.dst",
    "tcp.dstport",
    "tcp.seq",
    "tcp.payload",
];

#[derive(Debug, Clone, Default)]
pub struct StreamData {
    pub stream: String,
    pub src: String,
    pub sport: String,
    pub dst: String,
    pub dport: String,
    pub data: Vec<u8>,
    pub segments: Vec<(usize, usize, String)>,
    pub gaps: usize,
    pub retransmits: usize,
    pub truncated: bool,
}

impl StreamData {
    pub fn frame_at(&self, offset: usize) -> String {
        if self.segments.is_empty() {
            return String::new();
        }
        let starts: Vec<usize> = self.segments.iter().map(|item| item.0).collect();
        let position = offset;
        let mut index = starts.partition_point(|start| *start <= position);
        if index == 0 {
            index = 0;
        } else {
            index -= 1;
        }
        let (start, end, frame) = &self.segments[index];
        let _ = start;
        if position >= *end && index + 1 < self.segments.len() {
            return self.segments[index + 1].2.clone();
        }
        if frame.is_empty() {
            self.segments[index].2.clone()
        } else {
            frame.clone()
        }
    }

    pub fn direction(&self) -> String {
        format!("{}:{} -> {}:{}", self.src, self.sport, self.dst, self.dport)
    }
}

struct Segment {
    frame: String,
    seq: Option<i64>,
    order: usize,
    data: Vec<u8>,
}

fn parse_seq(value: &str) -> Option<i64> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    let parsed = text.parse::<i128>().ok()?;
    Some(parsed.rem_euclid(SEQ_MOD as i128) as i64)
}

fn assemble(
    segments: &[Segment],
    limit: usize,
) -> (Vec<u8>, Vec<(usize, usize, String)>, usize, usize, bool) {
    if segments.is_empty() {
        return (Vec::new(), Vec::new(), 0, 0, false);
    }
    if segments.iter().any(|segment| segment.seq.is_none()) {
        let mut ordered: Vec<&Segment> = segments.iter().collect();
        ordered.sort_by_key(|item| item.order);
        let mut buffer: Vec<u8> = Vec::new();
        let mut spans = Vec::new();
        let mut truncated = false;
        for segment in ordered {
            if buffer.len() >= limit {
                truncated = true;
                break;
            }
            let remaining = limit - buffer.len();
            let payload = &segment.data[..segment.data.len().min(remaining)];
            let start = buffer.len();
            buffer.extend_from_slice(payload);
            spans.push((start, buffer.len(), segment.frame.clone()));
        }
        return (buffer, spans, 0, 0, truncated);
    }

    let base = segments[0].seq.unwrap_or(0);
    let mut rel: Vec<(i64, &Segment)> = Vec::with_capacity(segments.len());
    for segment in segments {
        let mut delta = (segment.seq.unwrap_or(0) - base).rem_euclid(SEQ_MOD);
        if delta >= SEQ_HALF {
            delta -= SEQ_MOD;
        }
        rel.push((delta, segment));
    }
    rel.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.order.cmp(&b.1.order)));
    let origin = rel[0].0;

    let mut buffer: Vec<u8> = Vec::new();
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    let mut gaps = 0usize;
    let mut retransmits = 0usize;
    let mut truncated = false;
    let mut expected = origin;
    for (offset, segment) in rel {
        let seg_len = segment.data.len() as i64;
        if offset + seg_len <= expected {
            retransmits += 1;
            continue;
        }
        if offset > expected {
            gaps += 1;
        }
        let skip = (expected - offset).max(0) as usize;
        let mut payload = segment.data[skip.min(segment.data.len())..].to_vec();
        if buffer.len() + payload.len() > limit {
            payload.truncate(limit.saturating_sub(buffer.len()));
            truncated = true;
        }
        if payload.is_empty() {
            expected = expected.max(offset + seg_len);
            continue;
        }
        let start = buffer.len();
        buffer.extend_from_slice(&payload);
        spans.push((start, buffer.len(), segment.frame.clone()));
        expected = offset + seg_len;
        if truncated {
            break;
        }
    }
    (buffer, spans, gaps, retransmits, truncated)
}

pub fn reassemble_rows(rows: &[Vec<String>]) -> Vec<StreamData> {
    let mut order_map: HashMap<(String, String, String, String, String), usize> = HashMap::new();
    let mut groups: Vec<((String, String, String, String, String), Vec<Segment>)> = Vec::new();
    let mut order = 0usize;
    for row in rows {
        let mut values: Vec<String> = row.iter().take(8).cloned().collect();
        while values.len() < 8 {
            values.push(String::new());
        }
        let frame = values[0].clone();
        let stream = values[1].clone();
        let src = values[2].clone();
        let sport = values[3].clone();
        let dst = values[4].clone();
        let dport = values[5].clone();
        let seq = values[6].clone();
        let raw = values[7].clone();
        let data = hex_to_bytes(&raw);
        if stream.is_empty() || data.is_empty() {
            continue;
        }
        let key = (stream, src, sport, dst, dport);
        let index = match order_map.get(&key) {
            Some(index) => *index,
            None => {
                let index = groups.len();
                order_map.insert(key.clone(), index);
                groups.push((key, Vec::new()));
                index
            }
        };
        groups[index].1.push(Segment {
            frame,
            seq: parse_seq(&seq),
            order,
            data,
        });
        order += 1;
    }

    let mut streams: Vec<StreamData> = Vec::new();
    let mut remaining = MAX_TOTAL_BYTES;
    for (key, segments) in groups {
        if remaining == 0 {
            break;
        }
        let (stream, src, sport, dst, dport) = key;
        let limit = MAX_STREAM_BYTES.min(remaining);
        let (data, spans, gaps, retransmits, truncated) = assemble(&segments, limit);
        remaining = remaining.saturating_sub(data.len());
        streams.push(StreamData {
            stream,
            src,
            sport,
            dst,
            dport,
            data,
            segments: spans,
            gaps,
            retransmits,
            truncated,
        });
    }
    streams.sort_by(|a, b| {
        let a_stream = a.stream.parse::<i64>().unwrap_or(1_000_000_000);
        let b_stream = b.stream.parse::<i64>().unwrap_or(1_000_000_000);
        a_stream
            .cmp(&b_stream)
            .then_with(|| a.sport.cmp(&b.sport))
    });
    streams
}

// ---------------------------------------------------------------------------
// Protocol detection
// ---------------------------------------------------------------------------
const MAX_MESSAGE: usize = 64 * 1024 * 1024;
const MAX_INSPECT: usize = 32 * 1024;
pub const MIN_CONFIDENCE: u32 = 60;

const REDIS_COMMANDS: &[&str] = &[
    "AUTH", "HELLO", "SELECT", "GET", "SET", "SETEX", "PSETEX", "MSET", "MGET",
    "DEL", "EXISTS", "HGET", "HSET", "HGETALL", "LPUSH", "RPUSH", "LRANGE",
    "SADD", "SMEMBERS", "CONFIG", "INFO", "KEYS", "SCAN", "EVAL", "FLUSHALL",
    "FLUSHDB", "CLIENT", "ACL", "MONITOR", "SUBSCRIBE", "PING", "PUBLISH",
    "UNSUBSCRIBE", "PSUBSCRIBE", "PUNSUBSCRIBE", "COMMAND",
];

const MONGO_OPCODES: &[u32] = &[
    1, 1000, 2001, 2002, 2004, 2005, 2006, 2007, 2012, 2013,
];

const POSTGRES_STARTUP_VERSIONS: &[u32] = &[196608, 80877103, 80877102];
const POSTGRES_FRONTEND_TYPES: &[u8] = b"QPBEDCXSHdcfp";

fn head(data: &[u8]) -> &[u8] {
    &data[..data.len().min(MAX_INSPECT)]
}

fn ber_length(data: &[u8], offset: usize) -> Option<(usize, usize)> {
    if offset >= data.len() {
        return None;
    }
    let first = data[offset];
    if first < 0x80 {
        return Some((first as usize, 1));
    }
    let count = (first & 0x7F) as usize;
    if !(1..=4).contains(&count) || offset + 1 + count > data.len() {
        return None;
    }
    let mut length = 0usize;
    for byte in &data[offset + 1..offset + 1 + count] {
        length = (length << 8) | *byte as usize;
    }
    Some((length, 1 + count))
}

fn http_method_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE) [^ \r\n]+ HTTP/")
            .unwrap()
    })
}

fn redis_array_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\*(\d{1,6})\r\n").unwrap())
}

fn redis_bulk_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\$\d{1,9}\r\n").unwrap())
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

pub fn detect_redis(data: &[u8]) -> bool {
    let head = head(data);
    if head.is_empty() {
        return false;
    }
    if contains_bytes(head, b" HTTP/") || http_method_re().is_match(head) {
        return false;
    }
    if head.first() == Some(&b'*') {
        let Some(caps) = redis_array_re().captures(head) else {
            return false;
        };
        let count: i64 = std::str::from_utf8(&caps[1])
            .ok()
            .and_then(|text| text.parse().ok())
            .unwrap_or(0);
        if !(1..=1024).contains(&count) {
            return false;
        }
        let rest = &head[caps.get(0).unwrap().end()..];
        if rest.first() == Some(&b'$') {
            return redis_bulk_re().is_match(rest);
        }
        let line = rest
            .split(|byte| *byte == b'\r')
            .next()
            .unwrap_or(&[]);
        let line = line.split(|byte| *byte == b'\n').next().unwrap_or(&[]);
        let trimmed = trim_bytes(line);
        let first = trimmed.split(|byte| *byte == b' ').next().unwrap_or(&[]);
        let text: String = first.iter().map(|byte| *byte as char).collect();
        return REDIS_COMMANDS.contains(&text.to_uppercase().as_str());
    }
    let line = head.split(|byte| *byte == b'\r').next().unwrap_or(&[]);
    let line = line.split(|byte| *byte == b'\n').next().unwrap_or(&[]);
    if line.is_empty() || matches!(line[0], b'+' | b'-' | b':' | b'$') {
        return false;
    }
    let parts: Vec<&[u8]> = line
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        return false;
    }
    let Ok(command) = std::str::from_utf8(parts[0]) else {
        return false;
    };
    REDIS_COMMANDS.contains(&command.to_ascii_uppercase().as_str())
}

fn trim_bytes(mut data: &[u8]) -> &[u8] {
    while let Some(first) = data.first() {
        if first.is_ascii_whitespace() {
            data = &data[1..];
        } else {
            break;
        }
    }
    while let Some(last) = data.last() {
        if last.is_ascii_whitespace() {
            data = &data[..data.len() - 1];
        } else {
            break;
        }
    }
    data
}

pub fn detect_mongodb(data: &[u8]) -> bool {
    let head = head(data);
    if head.len() < 16 {
        return false;
    }
    let length = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
    let opcode = u32::from_le_bytes([head[12], head[13], head[14], head[15]]);
    if !(16..=MAX_MESSAGE).contains(&length) || !MONGO_OPCODES.contains(&opcode) {
        return false;
    }
    if opcode == 2013 && head.len() >= 20 {
        let flags = u32::from_le_bytes([head[16], head[17], head[18], head[19]]);
        if flags & !0x0000_FFFF != 0 {
            return false;
        }
    }
    true
}

pub fn detect_postgres(data: &[u8]) -> bool {
    let head = head(data);
    if head.len() < 5 {
        return false;
    }
    let length = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
    if (8..=MAX_MESSAGE).contains(&length) && head.len() >= 8 {
        let version = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
        if POSTGRES_STARTUP_VERSIONS.contains(&version) {
            return true;
        }
        let limit = length.min(head.len());
        if head.len() > 8 && head[8..limit].contains(&0) {
            let keys = &head[8..limit];
            if keys.split(|byte| *byte == 0).any(|key| {
                matches!(
                    key,
                    b"user" | b"database" | b"application_name" | b"client_encoding"
                )
            }) {
                return true;
            }
        }
    }
    if POSTGRES_FRONTEND_TYPES.contains(&head[0]) && head.len() >= 5 {
        let body_length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        if (4..=MAX_MESSAGE).contains(&body_length) {
            return true;
        }
    }
    false
}

pub fn detect_ldap(data: &[u8]) -> bool {
    let head = head(data);
    if head.len() < 4 || head[0] != 0x30 {
        return false;
    }
    let Some((length, header)) = ber_length(head, 1) else {
        return false;
    };
    let offset = 1 + header;
    if length < 3 || offset + 2 > head.len() {
        return false;
    }
    if head[offset] != 0x02 {
        return false;
    }
    let Some((id_length, id_header)) = ber_length(head, offset + 1) else {
        return false;
    };
    if !(1..=4).contains(&id_length) {
        return false;
    }
    let op = offset + 1 + id_header + id_length;
    if op >= head.len() {
        return false;
    }
    let tag = head[op];
    (0x60..=0x6F).contains(&tag) || tag == 0x42
}

pub fn detect_smb2(data: &[u8]) -> bool {
    let head = head(data);
    if head.len() >= 4 && matches!(&head[..4], b"\xfeSMB" | b"\xffSMB" | b"\xfdSMB") {
        return true;
    }
    if head.len() >= 8 && head[0] == 0 {
        let frame = ((head[1] as usize) << 16) | ((head[2] as usize) << 8) | head[3] as usize;
        if (1..=MAX_MESSAGE).contains(&frame)
            && matches!(&head[4..8], b"\xfeSMB" | b"\xffSMB" | b"\xfdSMB")
        {
            return true;
        }
    }
    false
}

pub fn detect_http2(data: &[u8]) -> bool {
    let head = head(data);
    if head.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        return true;
    }
    if head.len() >= 9 && head[0] == 0x00 {
        let length = ((head[0] as u32) << 16) | ((head[1] as u32) << 8) | head[2] as u32;
        let frame_type = head[3];
        let stream_id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7FFF_FFFF;
        if length > 0 && length <= 16384 && frame_type <= 9 && stream_id != 0 {
            return true;
        }
    }
    false
}

pub fn confidence_for(protocol: &str, data: &[u8]) -> u32 {
    let head = head(data);
    match protocol {
        "smb2" => {
            if head.len() >= 4 && matches!(&head[..4], b"\xfeSMB" | b"\xffSMB" | b"\xfdSMB") {
                95
            } else {
                85
            }
        }
        "http2" => {
            if head.starts_with(b"PRI * HTTP/2.0\r\n") {
                95
            } else {
                65
            }
        }
        "mongodb" => 85,
        "postgres" => {
            if head.len() >= 8 {
                let version = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
                if POSTGRES_STARTUP_VERSIONS.contains(&version) {
                    return 90;
                }
            }
            70
        }
        "ldap" => 85,
        "redis" => {
            if head.first() == Some(&b'*') {
                if contains_bytes(&head[..head.len().min(64)], b"$") {
                    90
                } else {
                    75
                }
            } else {
                65
            }
        }
        _ => 60,
    }
}

pub fn detect_protocol_scored(data: &[u8]) -> (&'static str, u32) {
    let detectors: &[(&str, fn(&[u8]) -> bool)] = &[
        ("mongodb", detect_mongodb),
        ("postgres", detect_postgres),
        ("ldap", detect_ldap),
        ("smb2", detect_smb2),
        ("redis", detect_redis),
        ("http2", detect_http2),
    ];
    for (name, detector) in detectors {
        if detector(data) {
            return (name, confidence_for(name, data));
        }
    }
    ("", 0)
}

pub fn detect_protocol(data: &[u8]) -> &'static str {
    let (name, confidence) = detect_protocol_scored(data);
    if confidence >= MIN_CONFIDENCE {
        name
    } else {
        ""
    }
}

pub fn default_ports(protocol: &str) -> &'static [u16] {
    match protocol.to_lowercase().as_str() {
        "redis" => &[6379, 6380],
        "mongodb" => &[27017, 27018, 27019],
        "postgres" => &[5432, 5433],
        "ldap" => &[389, 636, 3268, 3269],
        "smb2" => &[445, 139],
        "http2" => &[443, 80, 8080, 8443],
        _ => &[],
    }
}

// ---------------------------------------------------------------------------
// tshark-backed helpers
// ---------------------------------------------------------------------------
pub fn protocol_streams(
    ctx: &FeatureContext,
    protocol: &str,
    matcher: Option<&dyn Fn(&[u8]) -> bool>,
    limit: usize,
) -> Vec<StreamData> {
    let fields: Vec<String> = STREAM_FIELDS.iter().map(|field| field.to_string()).collect();
    let rows = tshark_rows(ctx, &fields, "tcp.len > 0", limit, None);
    let ports = if protocol.is_empty() {
        &[][..]
    } else {
        default_ports(protocol)
    };
    let mut matched = Vec::new();
    for stream in reassemble_rows(&rows) {
        if ctx.check_cancel().is_err() {
            return matched;
        }
        let sport: i64 = stream.sport.trim().parse().unwrap_or(0);
        let dport: i64 = stream.dport.trim().parse().unwrap_or(0);
        if ports.iter().any(|port| *port as i64 == sport || *port as i64 == dport) {
            matched.push(stream);
            continue;
        }
        if let Some(matcher) = matcher {
            if matcher(&stream.data) {
                matched.push(stream);
                continue;
            }
        }
        if !protocol.is_empty() && matcher.is_none() {
            let (detected, score) = detect_protocol_scored(&stream.data);
            if detected == protocol && score >= MIN_CONFIDENCE {
                matched.push(stream);
            }
        }
    }
    matched
}

/// Python's ``_matched_streams``: keep every direction of a TCP stream once
/// one direction matches the protocol by default port or payload signature.
pub fn matched_streams(ctx: &FeatureContext, protocol: &str) -> Vec<StreamData> {
    let streams = protocol_streams(ctx, "", Some(&|_data| true), 60_000);
    let ports = default_ports(protocol);
    let mut keep: HashSet<String> = HashSet::new();
    for stream in &streams {
        if keep.contains(&stream.stream) {
            continue;
        }
        let sport: i64 = stream.sport.trim().parse().unwrap_or(0);
        let dport: i64 = stream.dport.trim().parse().unwrap_or(0);
        if ports.iter().any(|port| *port as i64 == sport || *port as i64 == dport) {
            keep.insert(stream.stream.clone());
            continue;
        }
        let (detected, score) = detect_protocol_scored(&stream.data);
        if detected == protocol && score >= MIN_CONFIDENCE {
            keep.insert(stream.stream.clone());
        }
    }
    streams
        .into_iter()
        .filter(|stream| keep.contains(&stream.stream))
        .collect()
}

pub fn frame_number_i64(frame: &str) -> i64 {
    frame
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .parse::<i64>()
        .unwrap_or(1_000_000_000_000)
}

/// Shared ``_report_non_default`` implementation.
pub fn report_non_default(ctx: &FeatureContext, streams: &[StreamData], label: &str, protocol: &str) {
    let ports = default_ports(protocol);
    let mut order: Vec<String> = Vec::new();
    let mut first: HashMap<String, (i64, usize)> = HashMap::new();
    for (index, stream) in streams.iter().enumerate() {
        let sid = stream.stream.clone();
        let frame = frame_number_i64(&stream.frame_at(0));
        match first.get(&sid) {
            None => {
                first.insert(sid.clone(), (frame, index));
                order.push(sid);
            }
            Some((current, _)) if frame < *current => {
                first.insert(sid, (frame, index));
            }
            _ => {}
        }
    }
    for sid in order {
        let Some((_, index)) = first.get(&sid) else {
            continue;
        };
        let stream = &streams[*index];
        let sport: i64 = stream.sport.trim().parse().unwrap_or(0);
        let dport: i64 = stream.dport.trim().parse().unwrap_or(0);
        if ports.iter().any(|port| *port as i64 == sport || *port as i64 == dport) {
            continue;
        }
        let port = if dport != 0 { dport } else { sport };
        if port == 0 {
            continue;
        }
        ctx.report(
            &format!(
                "{label}: 在非默认端口 {port} 识别到协议（stream {}，帧 {}）",
                stream.stream,
                stream.frame_at(0)
            ),
            "good",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembles_in_sequence_order_with_gaps() {
        let rows = vec![
            vec![
                "1".into(), "0".into(), "1.1.1.1".into(), "1234".into(),
                "2.2.2.2".into(), "6379".into(), "100".into(), "68656c".into(),
            ],
            vec![
                "2".into(), "0".into(), "1.1.1.1".into(), "1234".into(),
                "2.2.2.2".into(), "6379".into(), "104".into(), "6c6f".into(),
            ],
            vec![
                "3".into(), "0".into(), "2.2.2.2".into(), "6379".into(),
                "1.1.1.1".into(), "1234".into(), "1".into(), "4f4b".into(),
            ],
        ];
        let streams = reassemble_rows(&rows);
        assert_eq!(streams.len(), 2);
        assert_eq!(streams[0].data, b"hello");
        assert_eq!(streams[0].gaps, 1);
        assert_eq!(streams[0].frame_at(0), "1");
        assert_eq!(streams[0].frame_at(3), "2");
        assert_eq!(streams[0].direction(), "1.1.1.1:1234 -> 2.2.2.2:6379");
    }

    #[test]
    fn protocol_detection_signatures() {
        assert!(detect_redis(b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n"));
        assert!(detect_redis(b"PING\r\n"));
        assert!(!detect_redis(b"GET / HTTP/1.1\r\n"));
        assert!(detect_postgres(&{
            let mut data = 8u32.to_be_bytes().to_vec();
            data.extend_from_slice(&196608u32.to_be_bytes());
            data
        }));
        assert!(detect_smb2(b"\xfeSMB"));
        assert!(detect_ldap(&[0x30, 0x05, 0x02, 0x01, 0x01, 0x42, 0x00]));
        assert_eq!(default_ports("redis"), &[6379, 6380]);
    }
}
