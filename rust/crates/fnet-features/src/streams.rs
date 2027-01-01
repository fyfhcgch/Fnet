//! TCP stream reassembly and port-independent protocol detection.
//!
//! Port of ``fnet/utils/stream.py`` and ``fnet/utils/protocol_detect.py``
//! plus the shared ``protocol_streams`` / ``_matched_streams`` helpers from
//! the Python protocol feature handlers.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::{Arc, OnceLock};
use std::time::UNIX_EPOCH;

use fnet_core::context::FeatureContext;
use fnet_core::pcap::hex_to_bytes;
use parking_lot::Mutex;
use regex::bytes::Regex;

use crate::query_cache;

const MAX_STREAM_CACHE_ENTRIES: usize = 8;
const MAX_STREAM_CACHE_BYTES: usize = 192 * 1024 * 1024;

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
        let position = offset;
        let index = self
            .segments
            .partition_point(|item| item.0 <= position)
            .saturating_sub(1);
        let (_, end, frame) = &self.segments[index];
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

struct Segment<'a> {
    frame: &'a str,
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
    segments: &[Segment<'_>],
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
            spans.push((start, buffer.len(), segment.frame.to_string()));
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
        let mut payload = &segment.data[skip.min(segment.data.len())..];
        if buffer.len() + payload.len() > limit {
            let room = limit.saturating_sub(buffer.len());
            payload = &payload[..payload.len().min(room)];
            truncated = true;
        }
        if payload.is_empty() {
            expected = expected.max(offset + seg_len);
            continue;
        }
        let start = buffer.len();
        buffer.extend_from_slice(payload);
        spans.push((start, buffer.len(), segment.frame.to_string()));
        expected = offset + seg_len;
        if truncated {
            break;
        }
    }
    (buffer, spans, gaps, retransmits, truncated)
}

pub fn reassemble_rows(rows: &[Vec<String>]) -> Vec<StreamData> {
    let mut order_map: HashMap<(&str, &str, &str, &str, &str), usize> = HashMap::new();
    let mut groups: Vec<((String, String, String, String, String), Vec<Segment<'_>>)> =
        Vec::new();
    let mut order = 0usize;
    for row in rows {
        let field = |index: usize| row.get(index).map(String::as_str).unwrap_or("");
        let stream = field(1);
        if stream.is_empty() {
            continue;
        }
        let data = hex_to_bytes(field(7));
        if data.is_empty() {
            continue;
        }
        let frame = field(0);
        let src = field(2);
        let sport = field(3);
        let dst = field(4);
        let dport = field(5);
        let seq = field(6);
        let key = (stream, src, sport, dst, dport);
        let index = match order_map.get(&key) {
            Some(index) => *index,
            None => {
                let index = groups.len();
                order_map.insert(key, index);
                groups.push((
                    (
                        stream.to_string(),
                        src.to_string(),
                        sport.to_string(),
                        dst.to_string(),
                        dport.to_string(),
                    ),
                    Vec::new(),
                ));
                index
            }
        };
        groups[index].1.push(Segment {
            frame,
            seq: parse_seq(seq),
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
struct StreamCacheEntry {
    key: String,
    streams: Arc<Vec<StreamData>>,
    bytes: usize,
    last_used: u64,
}

struct StreamCache {
    entries: Vec<StreamCacheEntry>,
    tick: u64,
    bytes: usize,
}

fn stream_cache() -> &'static Mutex<StreamCache> {
    static CACHE: OnceLock<Mutex<StreamCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(StreamCache {
            entries: Vec::new(),
            tick: 0,
            bytes: 0,
        })
    })
}

fn stream_cache_key(
    ctx: &FeatureContext,
    display_filter: &str,
    limit: usize,
    extra: Option<&[String]>,
) -> String {
    let meta = match fs::metadata(&ctx.pcap) {
        Ok(meta) => {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("{}\u{1f}{mtime}", meta.len())
        }
        Err(_) => "0\u{1f}0".to_string(),
    };
    let tshark = ctx
        .tshark
        .as_ref()
        .map(|tshark| tshark.path.as_str())
        .unwrap_or("");
    let extra_text = extra
        .filter(|items| !items.is_empty())
        .map(|items| items.join("\u{1f}"))
        .unwrap_or_default();
    format!(
        "{}\u{1e}{meta}\u{1e}{tshark}\u{1e}{}\u{1e}{limit}\u{1e}{extra_text}",
        ctx.pcap,
        ctx.scoped_display_filter(display_filter)
    )
}

fn stream_estimated_bytes(streams: &[StreamData]) -> usize {
    let mut total = 64usize;
    for stream in streams {
        total += 256 + stream.data.len();
        for (_, _, frame) in &stream.segments {
            total += 32 + frame.len();
        }
    }
    total
}

fn lookup_stream_cache(key: &str) -> Option<Arc<Vec<StreamData>>> {
    let mut cache = stream_cache().lock();
    cache.tick += 1;
    let tick = cache.tick;
    cache
        .entries
        .iter_mut()
        .find(|entry| entry.key == key)
        .map(|entry| {
            entry.last_used = tick;
            entry.streams.clone()
        })
}

/// Per-key lock collapsing concurrent reassembly of the same capture/filter
/// so parallel handlers share one cached `Arc` instead of projecting and
/// reassembling identical rows each.
fn stream_gate(key: &str) -> Arc<Mutex<()>> {
    static GATES: OnceLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> = OnceLock::new();
    let mut gates = GATES.get_or_init(|| Mutex::new(HashMap::new())).lock();
    if gates.len() > 64 {
        gates.retain(|_, gate| Arc::strong_count(gate) > 1);
    }
    gates
        .entry(key.to_string())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

fn cached_all_streams(
    ctx: &FeatureContext,
    display_filter: &str,
    limit: usize,
    extra: Option<&[String]>,
) -> Arc<Vec<StreamData>> {
    let key = stream_cache_key(ctx, display_filter, limit, extra);
    if let Some(streams) = lookup_stream_cache(&key) {
        return streams;
    }
    let gate = stream_gate(&key);
    let _guard = gate.lock();
    if let Some(streams) = lookup_stream_cache(&key) {
        return streams;
    }
    let fields: Vec<String> = STREAM_FIELDS.iter().map(|field| field.to_string()).collect();
    let rows = query_cache::rows(ctx, &fields, display_filter, limit, extra);
    let streams = Arc::new(reassemble_rows(&rows));
    let bytes = stream_estimated_bytes(&streams);
    if bytes <= MAX_STREAM_CACHE_BYTES {
        let mut cache = stream_cache().lock();
        cache.tick += 1;
        let tick = cache.tick;
        if let Some(pos) = cache.entries.iter().position(|entry| entry.key == key) {
            let old = cache.entries.remove(pos);
            cache.bytes = cache.bytes.saturating_sub(old.bytes);
        }
        cache.entries.push(StreamCacheEntry {
            key,
            streams: streams.clone(),
            bytes,
            last_used: tick,
        });
        cache.bytes += bytes;
        while !cache.entries.is_empty()
            && (cache.entries.len() > MAX_STREAM_CACHE_ENTRIES
                || cache.bytes > MAX_STREAM_CACHE_BYTES)
        {
            let pos = cache
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(index, _)| index)
                .unwrap_or(0);
            let removed = cache.entries.remove(pos);
            cache.bytes = cache.bytes.saturating_sub(removed.bytes);
        }
    }
    streams
}

pub fn protocol_streams(
    ctx: &FeatureContext,
    protocol: &str,
    matcher: Option<&dyn Fn(&[u8]) -> bool>,
    limit: usize,
) -> Vec<StreamData> {
    let streams = cached_all_streams(ctx, "tcp.len > 0", limit, None);
    let ports = if protocol.is_empty() {
        &[][..]
    } else {
        default_ports(protocol)
    };
    let mut matched = Vec::new();
    for stream in streams.iter() {
        if ctx.check_cancel().is_err() {
            return matched;
        }
        let sport: i64 = stream.sport.trim().parse().unwrap_or(0);
        let dport: i64 = stream.dport.trim().parse().unwrap_or(0);
        if ports.iter().any(|port| *port as i64 == sport || *port as i64 == dport) {
            matched.push(stream.clone());
            continue;
        }
        if let Some(matcher) = matcher {
            if matcher(&stream.data) {
                matched.push(stream.clone());
                continue;
            }
        }
        if !protocol.is_empty() && matcher.is_none() {
            let (detected, score) = detect_protocol_scored(&stream.data);
            if detected == protocol && score >= MIN_CONFIDENCE {
                matched.push(stream.clone());
            }
        }
    }
    matched
}

/// Python's ``_matched_streams``: keep every direction of a TCP stream once
/// one direction matches the protocol by default port or payload signature.
pub fn matched_streams(ctx: &FeatureContext, protocol: &str) -> Vec<StreamData> {
    let streams = cached_all_streams(ctx, "tcp.len > 0", 60_000, None);
    let ports = default_ports(protocol);
    let mut keep: HashSet<String> = HashSet::new();
    let mut available = streams.len();
    for (index, stream) in streams.iter().enumerate() {
        if ctx.check_cancel().is_err() {
            available = index;
            break;
        }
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
        .iter()
        .take(available)
        .filter(|stream| keep.contains(&stream.stream))
        .cloned()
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

    #[cfg(unix)]
    fn write_test_script(path: &std::path::Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    #[cfg(unix)]
    fn stream_test_ctx(
        dir: &std::path::Path,
        tool: &std::path::Path,
        pcap: &std::path::Path,
    ) -> FeatureContext {
        use fnet_core::config::Config;
        use fnet_core::context::CancelToken;
        use fnet_core::logger::{JobLog, LogSink};
        use fnet_core::tshark::{TShark, TSharkMemoryCache};
        let config = Arc::new(Config::new(Some(dir.join("config.ini"))));
        let log = Arc::new(JobLog::new("test", 100));
        let sink: Arc<dyn LogSink> = log.clone();
        let mut tshark = TShark::new(tool.to_string_lossy().to_string())
            .with_cache_root(dir.join("cache"));
        tshark.cache = false;
        tshark.protocol_prefilter = false;
        tshark.memory_cache = Arc::new(TSharkMemoryCache::new(0, 0));
        FeatureContext::new(
            config,
            sink,
            Some(tshark),
            pcap.to_string_lossy().to_string(),
            serde_json::Map::new(),
            None,
            CancelToken::new(),
            dir.to_path_buf(),
            "pcap".into(),
        )
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_stream_reassembly_shares_cached_arc() {
        use std::sync::Barrier;
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        std::fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        let field_lines: String = STREAM_FIELDS
            .iter()
            .map(|field| format!("printf 'F\\tstring\\t{field}\\n'\n"))
            .collect();
        write_test_script(
            &tool,
            &format!(
                "if [ \"$1\" = \"-G\" ]; then\n{field_lines}  exit 0\nfi\nprintf 'x\\n' >> '{}'\nsleep 0.3\nprintf '\"1\"\\t\"0\"\\t\"10.0.0.1\"\\t\"1234\"\\t\"10.0.0.2\"\\t\"80\"\\t\"1\"\\t\"68656c6c6f\"\\n'\n",
                calls.display()
            ),
        );
        let ctx_a = stream_test_ctx(dir.path(), &tool, &pcap);
        let ctx_b = stream_test_ctx(dir.path(), &tool, &pcap);
        let barrier = Barrier::new(2);
        let (a, b) = std::thread::scope(|scope| {
            let a = scope.spawn(|| {
                barrier.wait();
                cached_all_streams(&ctx_a, "tcp.len > 0", 60_000, None)
            });
            let b = scope.spawn(|| {
                barrier.wait();
                cached_all_streams(&ctx_b, "tcp.len > 0", 60_000, None)
            });
            (a.join().unwrap(), b.join().unwrap())
        });
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].data, b"hello");
        assert_eq!(std::fs::read_to_string(&calls).unwrap().lines().count(), 1);
    }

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
