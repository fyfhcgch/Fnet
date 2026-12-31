//! Sliver / meterpreter extended C2 analysis.
//!
//! Port of ``fnet/features/c2ext.py`` together with the pure helpers from
//! ``fnet/utils/c2ext.py``, ``fnet/utils/sliver_c2.py`` and
//! ``fnet/utils/meterpreter_wire.py``.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use base64::Engine;
use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use fnet_core::pcap::{hex_to_bytes, payload_text_bytes, printable_ratio};
use num_bigint::BigUint;
use regex::bytes::Regex as BytesRegex;
use regex::Regex;

use crate::common::clean_cell;
use crate::query_cache;
use crate::crypto_w1e::{
    aes_cbc_decrypt, aes_gcm_decrypt, chacha20_poly1305_decrypt, safe_gunzip, xor_bytes,
};

const HTTP_FIELDS: &[&str] = &[
    "frame.number",
    "tcp.stream",
    "http.request.method",
    "http.request.uri",
    "http.host",
    "http.file_data",
    "http.response_in",
];
const RESP_FIELDS: &[&str] = &[
    "frame.number",
    "tcp.stream",
    "http.response.code",
    "http.file_data",
    "http.content_type",
];
const DNS_FIELDS: &[&str] = &["frame.number", "dns.qry.name", "dns.qry.type"];
const TLS_FIELDS: &[&str] = &[
    "frame.number",
    "tcp.stream",
    "tls.handshake.certificates",
    "tls.handshake.extensions_server_name",
];
const TCP_FIELDS: &[&str] = &["frame.number", "tcp.stream", "tcp.payload"];

const SLIVER_URI_SCORE_MIN: usize = 3;
const MAX_BLOBS: usize = 200;
const MAX_CANDIDATES: usize = 200;
const MINISIGN_SIG_LEN: usize = 74;

// ---------------------------------------------------------------------------
// Generic helpers
// ---------------------------------------------------------------------------
fn latin1_decode(data: &[u8]) -> String {
    data.iter().map(|&byte| byte as char).collect()
}

fn ascii_ignore(data: &[u8]) -> String {
    data.iter()
        .filter(|&&byte| byte < 128)
        .map(|&byte| byte as char)
        .collect()
}

fn py_bool(value: bool) -> &'static str {
    if value {
        "True"
    } else {
        "False"
    }
}

fn py_str_repr(text: &str) -> String {
    let escaped = text.replace('\\', "\\\\").replace('\n', "\\n").replace('\r', "\\r");
    if escaped.contains('\'') && !escaped.contains('"') {
        format!("\"{escaped}\"")
    } else {
        format!("'{}'", escaped.replace('\'', "\\'"))
    }
}

fn py_list_str(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|item| py_str_repr(item)).collect();
    format!("[{}]", parts.join(", "))
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|window| window == needle)
}

fn strip_bytes_ws(mut data: &[u8]) -> &[u8] {
    while let Some((first, rest)) = data.split_first() {
        if matches!(*first, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            data = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = data.split_last() {
        if matches!(*last, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            data = rest;
        } else {
            break;
        }
    }
    data
}

fn py_splitlines(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if matches!(
            ch,
            '\n' | '\r'
                | '\u{0b}'
                | '\u{0c}'
                | '\u{1c}'
                | '\u{1d}'
                | '\u{1e}'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        ) {
            out.push(chars[start..index].iter().collect());
            if ch == '\r' && index + 1 < chars.len() && chars[index + 1] == '\n' {
                index += 1;
            }
            index += 1;
            start = index;
        } else {
            index += 1;
        }
    }
    if start < chars.len() {
        out.push(chars[start..].iter().collect());
    }
    out
}

fn param_truthy_str(ctx: &FeatureContext, name: &str) -> String {
    crate::pyutil::param_or_str(&ctx.params, name, "")
}

fn bytes_fromhex(value: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for token in value.split_ascii_whitespace() {
        if token.len() % 2 != 0 {
            return None;
        }
        let bytes = token.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            let hi = (bytes[index] as char).to_digit(16)?;
            let lo = (bytes[index + 1] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            index += 2;
        }
    }
    Some(out)
}

fn pad_row(row: &[String], len: usize) -> Vec<String> {
    let mut padded = row.to_vec();
    if padded.len() < len {
        padded.resize(len, String::new());
    }
    padded
}

fn cell(row: &[String], index: usize) -> String {
    row.get(index).cloned().unwrap_or_default()
}

fn opt_str(value: Option<u64>) -> String {
    match value {
        Some(number) => number.to_string(),
        None => "None".to_string(),
    }
}

fn percent_decode_bytes(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hi = (bytes[index + 1] as char).to_digit(16);
            let lo = (bytes[index + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push(((hi << 4) | lo) as u8);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    out
}

fn unquote_plus(text: &str) -> String {
    let replaced = text.replace('+', " ");
    let bytes = percent_decode_bytes(&replaced);
    String::from_utf8_lossy(&bytes).into_owned()
}

fn parse_qs_pairs(input: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for pair in input.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_name, raw_value) = match pair.split_once('=') {
            Some((name, value)) => (name, value),
            None => (pair, ""),
        };
        let name = unquote_plus(raw_name);
        let value = unquote_plus(raw_value);
        if value.is_empty() {
            continue;
        }
        if let Some(entry) = out.iter_mut().find(|(key, _)| key == &name) {
            entry.1.push(value);
        } else {
            out.push((name, vec![value]));
        }
    }
    out
}

fn parse_qs_get<'a>(
    params: &'a [(String, Vec<String>)],
    key: &str,
) -> Option<&'a Vec<String>> {
    params
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, values)| values)
}

fn urlsplit_query(uri: &str) -> String {
    let without_fragment = uri.split('#').next().unwrap_or("");
    match without_fragment.split_once('?') {
        Some((_, query)) => query.to_string(),
        None => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Sliver URI / staging helpers (fnet/utils/c2ext.py)
// ---------------------------------------------------------------------------
const SLIVER_HTTP_EXTS: &[(&str, &str)] = &[
    (".txt", "RSA 公钥交换（旧版）"),
    (".jsp", "会话初始化（旧版）"),
    (".html", "会话初始化/密钥交换"),
    (".css", "会话初始化"),
    (".php", "会话消息（AES-GCM）"),
    (".js", "长轮询拉取任务"),
    (".png", "关闭会话"),
    (".woff", "stager/shellcode 分发"),
];

const SLIVER_URI_WORDS: &[&str] = &[
    "bootstrap",
    "bootstrap.min",
    "jquery.min",
    "jquery",
    "route",
    "app",
    "app.min",
    "array",
    "backbone",
    "script",
    "email",
    "login",
    "signin",
    "api",
    "samples",
    "rpc",
    "index",
    "admin",
    "logout",
    "users",
    "profile",
    "register",
    "javascripts",
    "javascript",
    "jscript",
    "js",
    "umd",
    "assets",
    "bundle",
    "bundles",
    "scripts",
];

#[derive(Debug, Clone)]
pub struct SliverUriClass {
    pub ext: String,
    pub message: String,
    pub nonce: bool,
    pub word_hits: Vec<String>,
    pub query_args: usize,
    pub score: usize,
}

pub fn classify_sliver_uri(uri: &str) -> Option<SliverUriClass> {
    let path = uri.split('?').next().unwrap_or("");
    let query = match uri.split_once('?') {
        Some((_, query)) => query,
        None => "",
    };
    let lowered = path.to_lowercase();
    let (ext, message) = SLIVER_HTTP_EXTS
        .iter()
        .find(|(name, _)| lowered.ends_with(name))
        .map(|(name, message)| (name.to_string(), message.to_string()))?;
    let segments: Vec<&str> = lowered.split('/').filter(|seg| !seg.is_empty()).collect();
    let mut hits: BTreeSet<String> = BTreeSet::new();
    for segment in &segments {
        for word in SLIVER_URI_WORDS {
            if segment == word
                || (segment.chars().count() > word.chars().count()
                    && segment.starts_with(word))
            {
                hits.insert((*word).to_string());
            }
        }
    }
    let word_hits: Vec<String> = hits.into_iter().collect();
    let pairs: Vec<&str> = query.split('&').filter(|pair| pair.contains('=')).collect();
    let mut names: HashSet<&str> = HashSet::new();
    for pair in &pairs {
        names.insert(pair.split_once('=').map(|(name, _)| name).unwrap_or(""));
    }
    let nonce = names.contains("_") || names.contains("nonce");
    let mut score = word_hits.len() + usize::from(nonce);
    if matches!(ext.as_str(), ".woff" | ".txt" | ".jsp" | ".html") {
        score += 1;
    }
    Some(SliverUriClass {
        ext,
        message,
        nonce,
        word_hits,
        query_args: pairs.len(),
        score,
    })
}

pub fn checksum8(text: &str) -> u8 {
    let sum: u32 = text
        .chars()
        .filter(|ch| (*ch as u32) <= 0xFF)
        .map(|ch| ch as u32)
        .sum();
    (sum & 0xFF) as u8
}

#[derive(Debug, Clone)]
pub struct StageUri {
    pub checksum: Option<u8>,
    pub arch: &'static str,
    pub reason: &'static str,
}

pub fn meterpreter_stage_uri(uri: &str) -> Option<StageUri> {
    let path = uri.split('?').next().unwrap_or("");
    if path.to_uppercase().contains("INITM") {
        return Some(StageUri {
            checksum: None,
            arch: "x86",
            reason: "INITM 标记",
        });
    }
    for offset in [0usize, 1usize] {
        let target: String = path.chars().skip(offset).collect();
        if target.is_empty() {
            continue;
        }
        let value = checksum8(&target);
        if value == 92 {
            return Some(StageUri {
                checksum: Some(value),
                arch: "x86",
                reason: "URI 校验和 92",
            });
        }
        if value == 93 {
            return Some(StageUri {
                checksum: Some(value),
                arch: "x64",
                reason: "URI 校验和 93",
            });
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct StageBlob {
    pub stage: Vec<u8>,
    pub length_prefixed: bool,
    pub is_pe: bool,
    pub strings: Vec<String>,
    pub size: usize,
}

fn stage_strings_re() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(r"[\x20-\x7e]{6,}").unwrap())
}

pub fn parse_stage_blob(body: &[u8]) -> Option<StageBlob> {
    if body.len() < 8 {
        return None;
    }
    let mut stage: &[u8] = body;
    let mut length_prefixed = false;
    let declared = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
    if declared > 0 && declared <= body.len() - 4 {
        stage = &body[4..4 + declared];
        length_prefixed = true;
    }
    let strings: Vec<String> = stage_strings_re()
        .find_iter(stage)
        .map(|mat| latin1_decode(mat.as_bytes()))
        .collect();
    Some(StageBlob {
        stage: stage.to_vec(),
        length_prefixed,
        is_pe: stage.starts_with(b"MZ"),
        strings,
        size: stage.len(),
    })
}

// ---------------------------------------------------------------------------
// Sliver DNS beacon helpers
// ---------------------------------------------------------------------------
const SLIVER_BASE32: &str = "ab1c2d3e4f5g6h7j8k9m0npqrtuvwxyz";
const SLIVER_BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const DNS_MESSAGE_TYPES: &[(u64, &str)] = &[
    (0, "NOP/FINGERPRINT"),
    (1, "TOTP"),
    (2, "INIT"),
    (3, "POLL"),
    (4, "CLOSE"),
    (6, "MANIFEST"),
    (7, "DATA_TO_IMPLANT"),
    (8, "DATA_FROM_IMPLANT"),
    (9, "CLEAR"),
];

fn dns_type_name(value: u64) -> String {
    DNS_MESSAGE_TYPES
        .iter()
        .find(|(key, _)| *key == value)
        .map(|(_, name)| (*name).to_string())
        .unwrap_or_else(|| "未知".to_string())
}

pub fn sliver_base32_decode(text: &str) -> Option<Vec<u8>> {
    let alphabet: Vec<char> = SLIVER_BASE32.chars().collect();
    let mut out = Vec::new();
    let mut bits: u32 = 0;
    let mut acc: u64 = 0;
    for ch in text.to_lowercase().chars() {
        let value = alphabet.iter().position(|item| *item == ch)? as u64;
        acc = (acc << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
        if bits == 0 {
            acc = 0;
        } else {
            acc &= (1u64 << bits) - 1;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

pub fn sliver_base58_decode(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() {
        return None;
    }
    let mut value = BigUint::from(0u32);
    for ch in text.chars() {
        let digit = SLIVER_BASE58.find(ch)?;
        value *= 58u32;
        value += digit as u32;
    }
    let raw = if value == BigUint::from(0u32) {
        vec![0u8]
    } else {
        value.to_bytes_be()
    };
    let zeros = text.chars().take_while(|ch| *ch == '1').count();
    let mut out = vec![0u8; zeros];
    out.extend_from_slice(&raw);
    Some(out)
}

pub fn sliver_base32_encode(data: &[u8]) -> String {
    let alphabet: Vec<char> = SLIVER_BASE32.chars().collect();
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    let mut out = String::new();
    for &byte in data {
        acc = (acc << 8) | byte as u64;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(alphabet[((acc >> bits) & 0x1F) as usize]);
        }
        if bits == 0 {
            acc = 0;
        } else {
            acc &= (1u64 << bits) - 1;
        }
    }
    if bits > 0 {
        out.push(alphabet[((acc << (5 - bits)) & 0x1F) as usize]);
    }
    out
}

pub fn sliver_base58_encode(data: &[u8]) -> String {
    let mut value = if data.is_empty() {
        BigUint::from(0u32)
    } else {
        BigUint::from_bytes_be(data)
    };
    let mut out = Vec::new();
    while value != BigUint::from(0u32) {
        let remainder = &value % 58u32;
        let digit: u32 = remainder.to_string().parse().unwrap_or(0);
        out.push(SLIVER_BASE58.as_bytes()[digit as usize] as char);
        value /= 58u32;
    }
    let zeros = data.iter().take_while(|&&byte| byte == 0).count();
    let mut text = "1".repeat(zeros);
    for ch in out.iter().rev() {
        text.push(*ch);
    }
    text
}

#[derive(Debug, Clone)]
pub struct ProtoField {
    pub field: u64,
    pub wire: u64,
    pub varint: u64,
    pub bytes: Vec<u8>,
}

fn c2_varint(data: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    while pos < data.len() {
        let byte = data[pos];
        pos += 1;
        result |= ((byte & 0x7F) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some((result, pos));
        }
        shift += 7;
        if shift > 42 {
            return None;
        }
    }
    None
}

pub fn parse_protobuf_fields(data: &[u8]) -> Option<Vec<ProtoField>> {
    let mut fields = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let (key, next) = c2_varint(data, pos)?;
        pos = next;
        let field_no = key >> 3;
        let wire = key & 7;
        if field_no == 0 {
            return None;
        }
        if wire == 0 {
            let (value, next) = c2_varint(data, pos)?;
            pos = next;
            fields.push(ProtoField {
                field: field_no,
                wire,
                varint: value,
                bytes: Vec::new(),
            });
        } else if wire == 2 {
            let (length, next) = c2_varint(data, pos)?;
            let start = next;
            if length > (data.len() - start) as u64 {
                return None;
            }
            let end = start + length as usize;
            fields.push(ProtoField {
                field: field_no,
                wire,
                varint: 0,
                bytes: data[start..end].to_vec(),
            });
            pos = end;
        } else {
            return None;
        }
    }
    Some(fields)
}

#[derive(Debug, Clone, Default)]
pub struct DnsMessage {
    pub type_: Option<u64>,
    pub id: Option<u64>,
    pub start: Option<u64>,
    pub stop: Option<u64>,
    pub size: Option<u64>,
    pub data: Vec<u8>,
}

pub fn parse_dns_message(data: &[u8]) -> Option<DnsMessage> {
    let fields = parse_protobuf_fields(data)?;
    if fields.is_empty() {
        return None;
    }
    let mut message = DnsMessage::default();
    let mut seen_type = false;
    for item in fields {
        if item.field == 1 && item.wire == 0 {
            if item.varint > 9 {
                return None;
            }
            message.type_ = Some(item.varint);
            seen_type = true;
        } else if item.field == 2 && item.wire == 0 {
            message.id = Some(item.varint);
        } else if matches!(item.field, 3 | 4 | 5) && item.wire == 0 {
            match item.field {
                3 => message.start = Some(item.varint),
                4 => message.stop = Some(item.varint),
                5 => message.size = Some(item.varint),
                _ => {}
            }
        } else if item.field == 6 && item.wire == 2 {
            message.data = item.bytes;
        }
    }
    if !seen_type || message.type_.is_none() {
        return None;
    }
    if !DNS_MESSAGE_TYPES
        .iter()
        .any(|(key, _)| Some(*key) == message.type_)
    {
        return None;
    }
    Some(message)
}

#[derive(Debug, Clone)]
pub struct DnsDecoded {
    pub subdata: String,
    pub encoding: &'static str,
    pub raw: Vec<u8>,
    pub message: DnsMessage,
}

pub fn decode_sliver_dns_subdomain(qname: &str, parents: &[String]) -> Option<DnsDecoded> {
    let stripped = qname.trim_end_matches('.').trim();
    if stripped.is_empty() {
        return None;
    }
    let labels: Vec<&str> = stripped.split('.').collect();
    let mut parent_labels = 0usize;
    if !parents.is_empty() {
        let lowered: Vec<String> = labels.iter().map(|label| label.to_lowercase()).collect();
        for parent in parents {
            if parent.is_empty() {
                continue;
            }
            let cleaned = parent.trim_end_matches('.').to_lowercase();
            let count = cleaned.split('.').count();
            if labels.len() > count
                && lowered[labels.len() - count..].join(".") == cleaned
            {
                parent_labels = count;
                break;
            }
        }
    }
    let max_parent = parent_labels.max(1) as i64;
    let start = labels.len() as i64 - max_parent;
    if start <= 0 {
        return None;
    }
    let stop = (start - 3).max(0);
    let low = stop.max(1);
    for keep in (low..=start).rev() {
        if keep <= 0 {
            break;
        }
        let keep = keep as usize;
        let subdata = labels[..keep].join("");
        if subdata.chars().count() < 12 {
            continue;
        }
        for (encoding, decoder) in [
            ("base32", sliver_base32_decode as fn(&str) -> Option<Vec<u8>>),
            ("base58", sliver_base58_decode as fn(&str) -> Option<Vec<u8>>),
        ] {
            let raw = match decoder(&subdata) {
                Some(value) if !value.is_empty() => value,
                _ => continue,
            };
            if let Some(message) = parse_dns_message(&raw) {
                return Some(DnsDecoded {
                    subdata,
                    encoding,
                    raw,
                    message,
                });
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Sliver mTLS certificate heuristics
// ---------------------------------------------------------------------------
const OID_COMMON_NAME: &[u8] = b"\x55\x04\x03";
const OID_ORG_NAME: &[u8] = b"\x55\x04\x0a";
const OID_ORG_UNIT: &[u8] = b"\x55\x04\x0b";
const OID_EKU_CLIENT: &[u8] = b"\x2b\x06\x01\x05\x05\x07\x03\x02";
const OID_EKU_SERVER: &[u8] = b"\x2b\x06\x01\x05\x05\x07\x03\x01";
const OID_SIG_RSA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01";
const OID_SIG_ECDSA: &[u8] = b"\x2a\x86\x48\xce\x3d\x04\x03";

pub fn der_children(data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 2 <= data.len() {
        let _first = data[pos];
        pos += 1;
        let first_len = data[pos];
        pos += 1;
        let length = if first_len & 0x80 != 0 {
            let count = (first_len & 0x7F) as usize;
            if count == 0 || pos + count > data.len() {
                break;
            }
            let mut value: usize = 0;
            for &byte in &data[pos..pos + count] {
                value = value.saturating_mul(256).saturating_add(byte as usize);
            }
            pos += count;
            value
        } else {
            first_len as usize
        };
        if length > data.len() - pos {
            break;
        }
        out.push(data[pos..pos + length].to_vec());
        pos += length;
    }
    out
}

fn decode_der_string(value: &[u8]) -> String {
    if value.is_empty() {
        return String::new();
    }
    let tag = value[0];
    if !matches!(tag, 0x0C | 0x13 | 0x14 | 0x16 | 0x1A) {
        return String::new();
    }
    if value.len() < 2 {
        return String::new();
    }
    let mut pos = 1usize;
    let mut length = value[pos] as usize;
    pos += 1;
    if length & 0x80 != 0 {
        let count = length & 0x7F;
        if count == 0 || pos + count > value.len() {
            return String::new();
        }
        let mut parsed: usize = 0;
        for &byte in &value[pos..pos + count] {
            parsed = parsed.saturating_mul(256).saturating_add(byte as usize);
        }
        length = parsed;
        pos += count;
    }
    if pos > value.len() {
        return String::new();
    }
    let end = pos.saturating_add(length).min(value.len());
    latin1_decode(&value[pos..end])
}

fn rdn_common_names(name_seq: &[u8]) -> (String, String, String) {
    let mut cn = String::new();
    let mut org = String::new();
    let mut ou = String::new();
    for rdn in der_children(name_seq) {
        for atv in der_children(&rdn) {
            let children = der_children(&atv);
            if children.len() != 2 {
                continue;
            }
            let oid = &children[0];
            let value = &children[1];
            if contains_subslice(oid, OID_COMMON_NAME) {
                cn = decode_der_string(value);
            } else if contains_subslice(oid, OID_ORG_NAME) {
                org = decode_der_string(value);
            } else if contains_subslice(oid, OID_ORG_UNIT) {
                ou = decode_der_string(value);
            }
        }
    }
    (cn, org, ou)
}

fn parse_cert_time(value: &str) -> Option<i64> {
    let trimmed = value.trim();
    for pattern in ["%y%m%d%H%M%SZ", "%Y%m%d%H%M%SZ"] {
        if let Ok(parsed) = chrono::NaiveDateTime::parse_from_str(trimmed, pattern) {
            return Some(parsed.and_utc().timestamp());
        }
    }
    None
}

fn cert_time_re() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(r"(?:[0-9]{12}|[0-9]{14})Z").unwrap())
}

#[derive(Debug, Clone, Default)]
pub struct CertProfile {
    pub common_name: String,
    pub organization: String,
    pub org_unit: String,
    pub eku_client: bool,
    pub eku_server: bool,
    pub ecdsa_signature: bool,
    pub validity_days: Option<i64>,
    pub score: i32,
    pub reasons: Vec<String>,
}

pub fn sliver_mtls_cert_profile(der: &[u8]) -> CertProfile {
    let mut profile = CertProfile::default();
    let top = der_children(der);
    if top.is_empty() {
        return profile;
    }
    let tbs = der_children(&top[0]);
    if tbs.is_empty() {
        return profile;
    }
    for item in &tbs {
        if !matches!(item.first(), Some(0x30) | Some(0xa0)) {
            continue;
        }
        let (cn, org, ou) = rdn_common_names(item);
        if !cn.is_empty() && profile.common_name.is_empty() {
            profile.common_name = cn;
        }
        if !org.is_empty() && profile.organization.is_empty() {
            profile.organization = org;
        }
        if !ou.is_empty() && profile.org_unit.is_empty() {
            profile.org_unit = ou;
        }
    }
    let blob = der;
    profile.eku_client = contains_subslice(blob, OID_EKU_CLIENT);
    profile.eku_server = contains_subslice(blob, OID_EKU_SERVER);
    let rsa_prefix = &blob[..blob.len().min(256)];
    profile.ecdsa_signature =
        contains_subslice(blob, OID_SIG_ECDSA) && !contains_subslice(rsa_prefix, OID_SIG_RSA);
    let time_source: &[u8] = tbs.first().map(|item| item.as_slice()).unwrap_or(der);
    let times: Vec<String> = cert_time_re()
        .find_iter(time_source)
        .map(|mat| latin1_decode(mat.as_bytes()))
        .collect();
    if times.len() >= 2 {
        let start = parse_cert_time(&times[0]);
        let end = parse_cert_time(&times[1]);
        if let (Some(start), Some(end)) = (start, end) {
            if start != 0 && end != 0 && end > start {
                profile.validity_days = Some((end - start) / 86400);
            }
        }
    }
    if profile.ecdsa_signature {
        profile.score += 2;
        profile.reasons.push("ECDSA 签名算法".to_string());
    }
    if profile.eku_client && !profile.eku_server {
        profile.score += 2;
        profile.reasons.push("仅 clientAuth 扩展用途".to_string());
    }
    if !profile.common_name.is_empty()
        && profile.organization.is_empty()
        && profile.org_unit.is_empty()
    {
        profile.score += 1;
        profile.reasons.push("主体仅含 CN".to_string());
    }
    if let Some(days) = profile.validity_days {
        if (700..=1200).contains(&days) {
            profile.score += 1;
            profile.reasons.push(format!("有效期 {days} 天"));
        }
    }
    profile
}

pub fn looks_like_sliver_mtls_cert(der: &[u8]) -> Option<CertProfile> {
    let profile = sliver_mtls_cert_profile(der);
    if profile.score >= 4 {
        Some(profile)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Sliver session payload decoding (fnet/utils/sliver_c2.py)
// ---------------------------------------------------------------------------
const SLIVER_BASE64_ALPHABET: &str =
    "a0b2c5def6hijklmnopqr_st-uvwxyzA1B3C4DEFGHIJKLM7NO9PQR8ST+UVWXYZ";
const SLIVER_BASE32_ALPHABET: &str = "ab1c2d3e4f5g6h7j8k9m0npqrtuvwxyz";
const BTC_BASE58_ALPHABET: &str =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const STD_B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const STD_B32: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(Debug, Clone)]
pub struct DecryptInfo {
    pub plaintext: Vec<u8>,
    pub cipher: &'static str,
    pub signature_skipped: bool,
    pub compressed: bool,
}

pub fn decrypt_session(blob: &[u8], key: &[u8]) -> Option<DecryptInfo> {
    let mut candidates: Vec<(&[u8], bool)> = Vec::new();
    candidates.push((blob, false));
    if blob.len() > MINISIGN_SIG_LEN {
        candidates.push((&blob[MINISIGN_SIG_LEN..], true));
    }
    if candidates.is_empty() {
        return None;
    }
    for (candidate, skipped) in &candidates {
        let (plaintext, _reason) = chacha20_poly1305_decrypt(candidate, key, &[]);
        if let Some(plaintext) = plaintext {
            let (plain, compressed) = safe_gunzip(&plaintext);
            return Some(DecryptInfo {
                plaintext: plain,
                cipher: "chacha20-poly1305",
                signature_skipped: *skipped,
                compressed,
            });
        }
    }
    if matches!(key.len(), 16 | 24 | 32) {
        for (candidate, _skipped) in &candidates {
            if candidate.len() < 12 + 16 {
                continue;
            }
            let nonce = &candidate[..12];
            let sealed = &candidate[12..];
            let (plaintext, valid) = aes_gcm_decrypt(sealed, key, nonce, &[], 16);
            if valid {
                let (plain, compressed) = safe_gunzip(&plaintext);
                return Some(DecryptInfo {
                    plaintext: plain,
                    cipher: "aes-gcm",
                    signature_skipped: false,
                    compressed,
                });
            }
        }
    }
    None
}

pub fn sliver_aesgcm_decrypt(blob: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < 12 + 16 || !matches!(key.len(), 16 | 32) {
        return None;
    }
    let (plain, valid) = aes_gcm_decrypt(&blob[12..], key, &blob[..12], &[], 16);
    if valid && !plain.is_empty() {
        Some(plain)
    } else {
        None
    }
}

fn whitespace_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+").unwrap())
}

fn b64decode_sliver(
    text: &str,
    alphabet: Option<&str>,
    urlsafe: bool,
) -> Option<Vec<u8>> {
    if text.is_empty() || text.chars().count() < 4 {
        return None;
    }
    let standard: String = if let Some(alpha) = alphabet {
        let src: Vec<char> = alpha.chars().collect();
        let dst: Vec<char> = STD_B64.chars().collect();
        if src.len() != dst.len() {
            return None;
        }
        let map: HashMap<char, char> = src.into_iter().zip(dst).collect();
        text.chars()
            .map(|ch| *map.get(&ch).unwrap_or(&ch))
            .collect()
    } else if urlsafe {
        text.replace('-', "+").replace('_', "/")
    } else {
        text.to_string()
    };
    let standard = whitespace_re().replace_all(&standard, "").trim().to_string();
    if standard.is_empty() {
        return None;
    }
    if !standard
        .chars()
        .all(|ch| STD_B64.contains(ch) || ch == '=')
    {
        return None;
    }
    let trimmed = standard.trim_end_matches('=');
    if trimmed.contains('=') {
        return None;
    }
    let pad_count = standard.len() - trimmed.len();
    if trimmed.is_empty() || trimmed.len() % 4 == 1 {
        return None;
    }
    let expected_pad = (4 - trimmed.len() % 4) % 4;
    if pad_count > expected_pad {
        return None;
    }
    let mut padded = trimmed.to_string();
    padded.push_str(&"=".repeat(expected_pad));
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .ok()?;
    if decoded.len() < 2 {
        return None;
    }
    let original = whitespace_re()
        .replace_all(text, "")
        .trim()
        .trim_end_matches('=')
        .to_string();
    let check = if let Some(alpha) = alphabet {
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(&decoded);
        let encoded = encoded.trim_end_matches('=');
        let std_chars: Vec<char> = STD_B64.chars().collect();
        let alpha_chars: Vec<char> = alpha.chars().collect();
        let map: HashMap<char, char> = std_chars.into_iter().zip(alpha_chars).collect();
        encoded
            .chars()
            .map(|ch| *map.get(&ch).unwrap_or(&ch))
            .collect::<String>()
    } else if urlsafe {
        base64::engine::general_purpose::URL_SAFE
            .encode(&decoded)
            .trim_end_matches('=')
            .to_string()
    } else {
        base64::engine::general_purpose::STANDARD
            .encode(&decoded)
            .trim_end_matches('=')
            .to_string()
    };
    if check == original {
        Some(decoded)
    } else {
        None
    }
}

fn hexdecode_sliver(text: &str) -> Option<Vec<u8>> {
    let cleaned: String = text
        .chars()
        .filter(|ch| !(ch.is_whitespace() || matches!(ch, ':' | ',' | '-')))
        .collect();
    if cleaned.len() < 4 || cleaned.len() % 2 != 0 {
        return None;
    }
    if !cleaned.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    let decoded = hex::decode(&cleaned).ok()?;
    if decoded.len() >= 2 && hex::encode(&decoded) == cleaned.to_lowercase() {
        Some(decoded)
    } else {
        None
    }
}

fn b32_encode_std(data: &[u8]) -> String {
    let alphabet: Vec<char> = STD_B32.chars().collect();
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    let mut out = String::new();
    for &byte in data {
        acc = (acc << 8) | byte as u64;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(alphabet[((acc >> bits) & 0x1F) as usize]);
        }
        if bits == 0 {
            acc = 0;
        } else {
            acc &= (1u64 << bits) - 1;
        }
    }
    if bits > 0 {
        out.push(alphabet[((acc << (5 - bits)) & 0x1F) as usize]);
    }
    out
}

fn b32_decode_std(padded: &str) -> Option<Vec<u8>> {
    let bytes = padded.as_bytes();
    if bytes.len() % 8 != 0 {
        return None;
    }
    let trimmed = padded.trim_end_matches('=');
    if trimmed.contains('=') {
        return None;
    }
    let pad_count = bytes.len() - trimmed.len();
    let rem = trimmed.len() % 8;
    if matches!(rem, 1 | 3 | 6) {
        return None;
    }
    let expected_pad = (8 - rem) % 8;
    if pad_count != expected_pad {
        return None;
    }
    let alphabet: Vec<char> = STD_B32.chars().collect();
    let mut out = Vec::new();
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    for ch in trimmed.chars() {
        let value = alphabet.iter().position(|item| *item == ch)? as u64;
        acc = (acc << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
        if bits == 0 {
            acc = 0;
        } else {
            acc &= (1u64 << bits) - 1;
        }
    }
    Some(out)
}

fn sliver_b32decode(text: &str) -> Option<Vec<u8>> {
    let lowered = text.to_lowercase();
    if lowered.chars().count() < 8
        || lowered
            .chars()
            .any(|ch| !SLIVER_BASE32_ALPHABET.contains(ch))
    {
        return None;
    }
    let src: Vec<char> = SLIVER_BASE32_ALPHABET.chars().collect();
    let dst: Vec<char> = STD_B32.chars().collect();
    let map: HashMap<char, char> = src.into_iter().zip(dst).collect();
    let standard: String = lowered
        .chars()
        .map(|ch| *map.get(&ch).unwrap_or(&ch))
        .collect();
    let mut padded = standard.to_uppercase();
    let rem = padded.len() % 8;
    if rem != 0 {
        padded.push_str(&"=".repeat(8 - rem));
    }
    let decoded = b32_decode_std(&padded)?;
    if decoded.len() < 2 {
        return None;
    }
    let check_std = b32_encode_std(&decoded);
    let std_chars: Vec<char> = STD_B32.chars().collect();
    let alpha_chars: Vec<char> = SLIVER_BASE32_ALPHABET.chars().collect();
    let rev: HashMap<char, char> = std_chars.into_iter().zip(alpha_chars).collect();
    let check: String = check_std
        .chars()
        .map(|ch| *rev.get(&ch).unwrap_or(&ch))
        .collect();
    if check == lowered.trim_end_matches('=') {
        Some(decoded)
    } else {
        None
    }
}

fn b58encode(data: &[u8]) -> String {
    let zeros = data.iter().take_while(|&&byte| byte == 0).count();
    let mut number = BigUint::from_bytes_be(data);
    let mut chars = Vec::new();
    while number != BigUint::from(0u32) {
        let remainder = &number % 58u32;
        let digit: u32 = remainder.to_string().parse().unwrap_or(0);
        chars.push(BTC_BASE58_ALPHABET.as_bytes()[digit as usize] as char);
        number /= 58u32;
    }
    let mut out = "1".repeat(zeros);
    for ch in chars.iter().rev() {
        out.push(*ch);
    }
    out
}

fn b58decode(text: &str) -> Option<Vec<u8>> {
    if text.len() < 8
        || text
            .chars()
            .any(|ch| !BTC_BASE58_ALPHABET.contains(ch))
    {
        return None;
    }
    let mut number = BigUint::from(0u32);
    for ch in text.chars() {
        let digit = BTC_BASE58_ALPHABET.find(ch)?;
        number *= 58u32;
        number += digit as u32;
    }
    let zeros = text.chars().take_while(|ch| *ch == '1').count();
    let body = if number == BigUint::from(0u32) {
        Vec::new()
    } else {
        number.to_bytes_be()
    };
    let mut decoded = vec![0u8; zeros];
    decoded.extend_from_slice(&body);
    if decoded.len() >= 2 && b58encode(&decoded) == text {
        Some(decoded)
    } else {
        None
    }
}

fn add_candidate(
    results: &mut Vec<(Vec<u8>, String)>,
    seen: &mut HashSet<Vec<u8>>,
    data: &[u8],
    name: &str,
) {
    if data.is_empty() || results.len() >= MAX_CANDIDATES || seen.contains(data) {
        return;
    }
    seen.insert(data.to_vec());
    results.push((data.to_vec(), name.to_string()));
}

pub fn decode_body_candidates(body: &[u8], uri: &str) -> Vec<(Vec<u8>, String)> {
    let mut results: Vec<(Vec<u8>, String)> = Vec::new();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let raw = body.to_vec();
    let mut sources: Vec<Vec<u8>> = vec![raw.clone()];
    let mut unsupported_labels: Vec<String> = Vec::new();
    let query = urlsplit_query(uri);
    let params = parse_qs_pairs(&query);
    for key in ["_", "nonce", "n", "d", "data", "q"] {
        if let Some(values) = parse_qs_get(&params, key) {
            for value in values.iter().take(4) {
                sources.push(value.as_bytes().to_vec());
            }
        }
    }
    for (_, values) in &params {
        for value in values.iter().take(2) {
            sources.push(value.as_bytes().to_vec());
        }
    }
    for key in ["enc", "encoder", "e"] {
        if let Some(values) = parse_qs_get(&params, key) {
            for value in values {
                let lowered = value.to_lowercase();
                if matches!(
                    lowered.as_str(),
                    "english"
                        | "png"
                        | "jpeg"
                        | "jpg"
                        | "gif"
                        | "image"
                        | "stego"
                        | "steganography"
                ) {
                    unsupported_labels.push(format!("unsupported:{lowered}"));
                }
            }
        }
    }
    let raw_label = unsupported_labels
        .first()
        .cloned()
        .unwrap_or_else(|| "raw".to_string());
    add_candidate(&mut results, &mut seen, &raw, &raw_label);
    if raw.starts_with(&[0x1f, 0x8b]) {
        let (plain, ok) = safe_gunzip(&raw);
        if ok {
            add_candidate(&mut results, &mut seen, &plain, "gzip");
        }
    }
    if raw.contains(&b'=') && raw.len() < 4096 {
        let decoded_text = String::from_utf8_lossy(&raw).into_owned();
        let form = parse_qs_pairs(&decoded_text);
        for (_, values) in &form {
            for value in values.iter().take(2) {
                sources.push(value.as_bytes().to_vec());
            }
        }
    }
    let decoders: [(&str, fn(&str) -> Option<Vec<u8>>); 6] = [
        ("base64", |text| b64decode_sliver(text, None, false)),
        ("base64url", |text| b64decode_sliver(text, None, true)),
        ("custom-base64", |text| {
            b64decode_sliver(text, Some(SLIVER_BASE64_ALPHABET), false)
        }),
        ("hex", hexdecode_sliver),
        ("base32-sliver", sliver_b32decode),
        ("base58", b58decode),
    ];
    for source in &sources {
        if results.len() >= MAX_CANDIDATES {
            break;
        }
        if source.is_empty() {
            continue;
        }
        if source.starts_with(&[0x1f, 0x8b]) {
            let (plain, ok) = safe_gunzip(source);
            if ok {
                add_candidate(&mut results, &mut seen, &plain, "gzip");
            }
        }
        let text = ascii_ignore(source);
        if text.chars().count() < 4 {
            continue;
        }
        for (name, decoder) in decoders {
            if let Some(decoded) = decoder(&text) {
                if !decoded.is_empty() {
                    add_candidate(&mut results, &mut seen, &decoded, name);
                }
            }
        }
    }
    results
}

// ---------------------------------------------------------------------------
// Protobuf Envelope / key-exchange classification / summary
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct Envelope {
    pub id: i128,
    pub type_: u32,
    pub data: Vec<u8>,
    pub unknown: bool,
}

fn read_varint_envelope(data: &[u8], mut offset: usize) -> (Option<u128>, usize) {
    let mut value: u128 = 0;
    let mut shift: u32 = 0;
    while offset < data.len() && shift < 70 {
        let byte = data[offset];
        offset += 1;
        value |= ((byte & 0x7F) as u128) << shift;
        if byte & 0x80 == 0 {
            return (Some(value), offset);
        }
        shift += 7;
    }
    (None, offset)
}

pub fn parse_envelope(data: &[u8]) -> Option<Envelope> {
    if data.is_empty() {
        return None;
    }
    let mut envelope = Envelope::default();
    let mut offset = 0usize;
    let mut known = 0usize;
    while offset < data.len() {
        let (key, next) = read_varint_envelope(data, offset);
        offset = next;
        let key = match key {
            Some(value) if value != 0 => value,
            _ => break,
        };
        let field = key >> 3;
        let wire = key & 7;
        if wire == 0 {
            let (value, next) = read_varint_envelope(data, offset);
            offset = next;
            let value = match value {
                Some(value) => value,
                None => break,
            };
            if field == 1 {
                envelope.id = if value >= (1u128 << 63) {
                    value as i128 - (1i128 << 64)
                } else {
                    value as i128
                };
                known += 1;
            } else if field == 2 {
                envelope.type_ = (value & 0xFFFF_FFFF) as u32;
                known += 1;
            } else if field == 4 {
                envelope.unknown = value != 0;
                known += 1;
            }
        } else if wire == 2 {
            let (length, next) = read_varint_envelope(data, offset);
            offset = next;
            let length = match length {
                Some(value) => value,
                None => break,
            };
            let remaining = (data.len() - offset) as u128;
            if length > remaining {
                break;
            }
            let length = length as usize;
            let value = data[offset..offset + length].to_vec();
            offset += length;
            if field == 3 {
                envelope.data = value;
                known += 1;
            }
        } else if wire == 1 {
            offset = offset.saturating_add(8);
        } else if wire == 5 {
            offset = offset.saturating_add(4);
        } else {
            break;
        }
        if offset > data.len() {
            break;
        }
    }
    if known > 0 {
        Some(envelope)
    } else {
        None
    }
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let total = data.len() as f64;
    let mut sum = 0.0f64;
    for count in counts {
        if count > 0 {
            let probability = count as f64 / total;
            sum += probability * probability.log2();
        }
    }
    -sum / 8.0
}

fn age_tail_score(tail: &[u8]) -> usize {
    let lines: Vec<&[u8]> = tail.splitn(5, |&byte| byte == b'\n').collect();
    let mut score = 0usize;
    let is_age_line = |line: &[u8]| -> bool {
        let trimmed = strip_bytes_ws(line);
        trimmed.len() == 43
            && trimmed
                .iter()
                .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')
    };
    if lines.len() >= 2 && is_age_line(lines[0]) {
        score += 1;
    }
    if lines.len() >= 3 && is_age_line(lines[1]) {
        score += 1;
    }
    if lines.iter().take(5).any(|line| line.starts_with(b"--- ")) {
        score += 1;
    }
    score
}

#[derive(Debug, Clone)]
pub struct KeyExchange {
    pub version: &'static str,
    pub kind: &'static str,
    pub confidence: i64,
    pub details: Vec<String>,
}

pub fn classify_key_exchange(blob: &[u8], uri: &str) -> Option<KeyExchange> {
    if blob.len() < 16 {
        return None;
    }
    let mut details: Vec<String> = Vec::new();
    let lower_uri = uri.to_lowercase();
    let result = |version: &'static str,
                  kind: &'static str,
                  confidence: i64,
                  details: &[String]|
     -> KeyExchange {
        KeyExchange {
            version,
            kind,
            confidence: confidence.clamp(0, 100),
            details: details.to_vec(),
        }
    };
    if blob.starts_with(b"age-encryption.org/v1") {
        details.push("age-marker: full".to_string());
        return Some(result("v1.6", "age-x25519", 95, &details));
    }
    if blob.len() > 32 {
        let tail = &blob[32..];
        if tail.starts_with(b"age-encryption.org/v1") {
            details.push("pubkey-hash: 32 bytes".to_string());
            details.push("age-marker: full-after-hash".to_string());
            return Some(result("v1.6", "age-x25519", 92, &details));
        }
        if age_tail_score(tail) >= 2 {
            details.push("pubkey-hash: 32 bytes".to_string());
            details.push("age-marker: trimmed".to_string());
            let mut confidence = 78;
            if [".html", ".jsp", ".php"]
                .iter()
                .any(|ext| lower_uri.contains(ext))
            {
                confidence += 5;
            }
            return Some(result("v1.6", "age-x25519", confidence, &details));
        }
    }
    if blob.len() >= 8 + 32 + 48
        && blob[..8].iter().all(|byte| byte.is_ascii_digit())
    {
        details.push("totp: 8 ascii digits".to_string());
        details.push("pubkey-hash: 32 bytes".to_string());
        details.push("sealed-box: >=48 bytes".to_string());
        return Some(result("v1.5", "totp-nacl-sealedbox", 90, &details));
    }
    if blob.starts_with(b"-----BEGIN") || blob.starts_with(b"\x30\x82") {
        details.push("rsa/x509 marker: DER/PEM".to_string());
        return Some(result("<=1.4", "rsa-key-exchange", 85, &details));
    }
    if matches!(blob.len(), 128 | 192 | 256 | 384 | 512) && shannon_entropy(blob) > 0.75 {
        details.push(format!("rsa-sized ciphertext: {} bytes", blob.len()));
        let mut confidence = 55;
        if lower_uri.contains(".php") || lower_uri.contains("exchange") {
            confidence += 10;
        }
        return Some(result("<=1.4", "rsa-key-exchange", confidence, &details));
    }
    None
}

fn tlv_candidates(data: &[u8]) -> Vec<(u64, usize)> {
    let mut best: Vec<(u64, usize)> = Vec::new();
    for (tag_len, len_len) in [(1usize, 1usize), (2, 2), (2, 4)] {
        let mut pairs: Vec<(u64, usize)> = Vec::new();
        let mut offset = 0usize;
        let mut complete = true;
        while offset + tag_len + len_len <= data.len() {
            let tag = data[offset..offset + tag_len]
                .iter()
                .fold(0u64, |value, &byte| (value << 8) | byte as u64);
            offset += tag_len;
            let length = data[offset..offset + len_len]
                .iter()
                .fold(0u64, |value, &byte| (value << 8) | byte as u64) as usize;
            offset += len_len;
            if length == 0 || offset + length > data.len() {
                complete = false;
                break;
            }
            pairs.push((tag, length));
            offset += length;
            if pairs.len() >= 32 {
                break;
            }
        }
        if complete
            && pairs.len() >= 2
            && offset == data.len()
            && pairs.len() > best.len()
        {
            best = pairs;
        }
    }
    best
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SliverTlv {
    pub tag: u64,
    pub len: usize,
}

#[derive(Debug, Clone, Default)]
pub struct SliverSummary {
    pub envelope: Option<Envelope>,
    pub text: String,
    pub flags: Vec<String>,
    pub tlv_like: bool,
    pub tlv: Vec<SliverTlv>,
}

pub fn sliver_summary(plaintext: &[u8]) -> SliverSummary {
    let mut summary = SliverSummary::default();
    let envelope = parse_envelope(plaintext);
    summary.envelope = envelope.clone();
    let preview: String = plaintext
        .iter()
        .take(512)
        .map(|&byte| {
            if (32..127).contains(&byte) || matches!(byte, 9 | 10 | 13) {
                byte as char
            } else {
                '.'
            }
        })
        .collect();
    summary.text = preview.clone();
    let mut flags = find_flags(&preview);
    if flags.is_empty() {
        let decoded = String::from_utf8_lossy(plaintext);
        let taken: String = decoded.chars().take(4096).collect();
        flags = find_flags(&taken);
    }
    summary.flags = flags;
    if envelope.is_none() {
        let pairs = tlv_candidates(plaintext);
        if !pairs.is_empty() {
            summary.tlv_like = true;
            summary.tlv = pairs
                .into_iter()
                .take(16)
                .map(|(tag, len)| SliverTlv { tag, len })
                .collect();
        }
    }
    summary
}

// ---------------------------------------------------------------------------
// Meterpreter wire protocol (fnet/utils/meterpreter_wire.py)
// ---------------------------------------------------------------------------
const XOR_KEY_SIZE: usize = 4;
const GUID_SIZE: usize = 16;
const MODERN_HEADER_SIZE: usize = 32;
const LEGACY_HEADER_SIZE: usize = 12;
const ENC_FLAG_NONE: u32 = 0;
const ENC_FLAG_AES256: u32 = 1;
const ENC_FLAG_AES128: u32 = 2;
const MAX_PACKET_LENGTH: usize = 16 * 1024 * 1024;
const MAX_TLV_LENGTH: usize = 16 * 1024 * 1024;

const TLV_META_STRING: u32 = 1 << 16;
const TLV_META_UINT: u32 = 1 << 17;
const TLV_META_RAW: u32 = 1 << 18;
const TLV_META_BOOL: u32 = 1 << 19;
const TLV_META_QWORD: u32 = 1 << 20;
const TLV_META_COMPRESSED: u32 = 1 << 29;
const TLV_META_GROUP: u32 = 1 << 30;
const TLV_META_COMPLEX: u32 = 1 << 31;
const KNOWN_META_MASK: u32 = TLV_META_STRING
    | TLV_META_UINT
    | TLV_META_RAW
    | TLV_META_BOOL
    | TLV_META_QWORD
    | TLV_META_COMPRESSED
    | TLV_META_GROUP
    | TLV_META_COMPLEX;

fn packet_type_name(packet_type: u32) -> &'static str {
    match packet_type {
        0 => "request",
        1 => "response",
        2 => "config",
        10 => "plain_request",
        11 => "plain_response",
        _ => "unknown",
    }
}

fn known_packet_type(packet_type: u32) -> bool {
    matches!(packet_type, 0 | 1 | 2 | 10 | 11)
}

fn tlv_name(tlv_type: u32) -> String {
    let meta = tlv_type & KNOWN_META_MASK;
    let tid = tlv_type & 0xFFFF;
    let name = match (meta, tid) {
        (TLV_META_UINT, 1) => Some("COMMAND_ID"),
        (TLV_META_STRING, 2) => Some("REQUEST_ID"),
        (TLV_META_GROUP, 3) => Some("EXCEPTION"),
        (TLV_META_COMPLEX, 3) => Some("EXCEPTION"),
        (TLV_META_UINT, 4) => Some("RESULT"),
        (TLV_META_STRING, 10) => Some("STRING"),
        (TLV_META_UINT, 11) => Some("UINT"),
        (TLV_META_RAW, 11) => Some("RAW"),
        (TLV_META_BOOL, 12) => Some("BOOL"),
        (TLV_META_UINT, 12) => Some("UINT"),
        (TLV_META_BOOL, 13) => Some("BOOL"),
        (TLV_META_UINT, 14) => Some("LENGTH"),
        (TLV_META_RAW, 15) => Some("MEMORY"),
        (TLV_META_UINT, 25) => Some("LENGTH"),
        (TLV_META_RAW, 26) => Some("DATA"),
        (TLV_META_UINT, 50) => Some("CHANNEL_ID"),
        (TLV_META_STRING, 51) => Some("CHANNEL_TYPE"),
        (TLV_META_RAW, 52) => Some("CHANNEL_DATA"),
        (TLV_META_GROUP, 53) => Some("CHANNEL_DATA_GROUP"),
        (TLV_META_STRING, 460) => Some("MACHINE_ID"),
        (TLV_META_RAW, 461) => Some("UUID"),
        (TLV_META_RAW, 462) => Some("SESSION_GUID"),
        (TLV_META_RAW, 552) => Some("SYM_KEY"),
        (TLV_META_RAW, 553) => Some("ENC_SYM_KEY"),
        _ => None,
    };
    name.map(str::to_string)
        .unwrap_or_else(|| format!("0x{:08x}", tlv_type))
}

fn decode_tlv_value(tlv_type: u32, value: &[u8]) -> String {
    if value.is_empty() {
        return String::new();
    }
    let meta = tlv_type & KNOWN_META_MASK;
    if meta & (TLV_META_STRING | TLV_META_COMPLEX) != 0 {
        let mut slice = value;
        while slice.last() == Some(&0) {
            slice = &slice[..slice.len() - 1];
        }
        return String::from_utf8_lossy(slice).into_owned();
    }
    if meta & TLV_META_UINT != 0 {
        let slice = &value[..value.len().min(4)];
        let number = slice
            .iter()
            .fold(0u64, |acc, &byte| (acc << 8) | byte as u64);
        return number.to_string();
    }
    if meta & TLV_META_QWORD != 0 {
        let slice = &value[..value.len().min(8)];
        let number = slice
            .iter()
            .fold(0u64, |acc, &byte| (acc << 8) | byte as u64);
        return number.to_string();
    }
    if meta & TLV_META_BOOL != 0 {
        return if value.first().copied().unwrap_or(0) != 0 {
            "true"
        } else {
            "false"
        }
        .to_string();
    }
    hex::encode(&value[..value.len().min(64)])
}

#[derive(Debug, Clone)]
pub struct Tlv {
    pub name: String,
    pub type_: u32,
    pub value: String,
    pub raw: Vec<u8>,
    pub length: usize,
    pub offset: usize,
}

fn walk_tlvs(data: &[u8], start: usize) -> (Vec<Tlv>, bool) {
    let mut tlvs = Vec::new();
    let mut offset = start;
    let size = data.len();
    while offset + 8 <= size {
        let length = u32::from_be_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]) as usize;
        let tlv_type = u32::from_be_bytes([
            data[offset + 4],
            data[offset + 5],
            data[offset + 6],
            data[offset + 7],
        ]);
        if length < 8 || length > MAX_TLV_LENGTH || offset + length > size {
            break;
        }
        let value = data[offset + 8..offset + length].to_vec();
        tlvs.push(Tlv {
            name: tlv_name(tlv_type),
            type_: tlv_type,
            value: decode_tlv_value(tlv_type, &value),
            raw: value,
            length,
            offset,
        });
        offset += length;
    }
    (tlvs, offset == size)
}

fn plausible_tlvs(data: &[u8]) -> (bool, Vec<Tlv>) {
    let (tlvs, clean) = walk_tlvs(data, 0);
    if tlvs.is_empty() || !clean {
        return (false, tlvs);
    }
    let first = tlvs[0].type_ & 0xFFFF_0000;
    if first & !KNOWN_META_MASK != 0 {
        return (false, tlvs);
    }
    (true, tlvs)
}

fn command_from_tlvs(tlvs: &[Tlv]) -> Option<u32> {
    for tlv in tlvs {
        if tlv.name == "COMMAND_ID" && tlv.raw.len() >= 4 {
            return Some(u32::from_be_bytes([
                tlv.raw[0],
                tlv.raw[1],
                tlv.raw[2],
                tlv.raw[3],
            ]));
        }
    }
    None
}

fn decrypt_body(body: &[u8], flags: u32, key: &[u8]) -> (Option<Vec<u8>>, String) {
    if flags == ENC_FLAG_AES256 && key.len() != 32 {
        return (
            None,
            "密钥长度不匹配（AES-256-CBC 需要 32 字节密钥）".to_string(),
        );
    }
    if flags == ENC_FLAG_AES128 && key.len() != 16 {
        return (
            None,
            "密钥长度不匹配（AES-128-CBC 需要 16 字节密钥）".to_string(),
        );
    }
    if body.len() < 17 || (body.len() - 16) % 16 != 0 {
        return (None, "密文长度不足（需要 IV + 整块密文）".to_string());
    }
    let iv = &body[..16];
    let ciphertext = &body[16..];
    let strict = aes_cbc_decrypt(ciphertext, key, iv, true);
    let raw = aes_cbc_decrypt(ciphertext, key, iv, false);
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    for candidate in [strict, raw] {
        if !candidate.is_empty() && !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    if candidates.is_empty() {
        return (None, "AES 解密结果为空".to_string());
    }
    let mut best: Option<Vec<u8>> = None;
    let mut best_count: i64 = -1;
    for candidate in &candidates {
        let (ok, parsed) = plausible_tlvs(candidate);
        if ok && parsed.len() as i64 > best_count {
            best = Some(candidate.clone());
            best_count = parsed.len() as i64;
        }
    }
    if let Some(best) = best {
        return (Some(best), String::new());
    }
    (
        Some(candidates[0].clone()),
        "解密后未发现合法 TLV（密钥可能错误）".to_string(),
    )
}

#[derive(Debug, Clone)]
pub struct MPacket {
    pub version: String,
    pub offset: usize,
    pub total: usize,
    pub xor_key: Vec<u8>,
    pub session_guid: Vec<u8>,
    pub encrypt_flags: u32,
    pub length: usize,
    pub packet_type: u32,
    pub kind: String,
    pub encrypted: bool,
    pub plaintext: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub tlvs: Vec<Tlv>,
    pub command_id: Option<u32>,
    pub decrypt_ok: bool,
    pub decrypt_reason: String,
    pub header_hex: String,
}

impl MPacket {
    pub fn guid_hex(&self) -> String {
        if self.session_guid.is_empty() {
            "-".to_string()
        } else {
            hex::encode(&self.session_guid)
        }
    }

    pub fn command_hex(&self) -> String {
        match self.command_id {
            None => "-".to_string(),
            Some(value) => format!("0x{value:08x}"),
        }
    }

    pub fn encryption_name(&self) -> String {
        match self.encrypt_flags {
            ENC_FLAG_NONE => "none".to_string(),
            ENC_FLAG_AES256 => "AES-256-CBC".to_string(),
            ENC_FLAG_AES128 => "AES-128-CBC".to_string(),
            other => format!("flags-{other}"),
        }
    }

    pub fn tlv_summary(&self) -> String {
        let names: Vec<String> = self.tlvs.iter().map(|tlv| tlv.name.clone()).collect();
        if names.is_empty() {
            "-".to_string()
        } else {
            names.join(",")
        }
    }
}

fn decode_at(data: &[u8], offset: usize, key: Option<&[u8]>) -> Option<MPacket> {
    let available = data.len().checked_sub(offset)?;
    if available < LEGACY_HEADER_SIZE {
        return None;
    }
    let xor_key = &data[offset..offset + XOR_KEY_SIZE];
    if xor_key.is_empty() {
        return None;
    }
    if available >= MODERN_HEADER_SIZE {
        let head = xor_bytes(&data[offset..offset + MODERN_HEADER_SIZE], xor_key);
        let guid = head[XOR_KEY_SIZE..XOR_KEY_SIZE + GUID_SIZE].to_vec();
        let flags = u32::from_be_bytes([head[20], head[21], head[22], head[23]]);
        let length = u32::from_be_bytes([head[24], head[25], head[26], head[27]]) as usize;
        let packet_type = u32::from_be_bytes([head[28], head[29], head[30], head[31]]);
        let total = 24usize.saturating_add(length);
        if matches!(flags, ENC_FLAG_NONE | ENC_FLAG_AES256 | ENC_FLAG_AES128)
            && (8..=MAX_PACKET_LENGTH).contains(&length)
            && total <= available
            && known_packet_type(packet_type)
        {
            let body = xor_bytes(&data[offset + MODERN_HEADER_SIZE..offset + total], xor_key);
            let header_hex = hex::encode(&data[offset..offset + MODERN_HEADER_SIZE]);
            let encrypted = flags != ENC_FLAG_NONE;
            let mut packet = MPacket {
                version: "modern".to_string(),
                offset,
                total,
                xor_key: xor_key.to_vec(),
                session_guid: guid,
                encrypt_flags: flags,
                length,
                packet_type,
                kind: packet_type_name(packet_type).to_string(),
                encrypted,
                plaintext: Vec::new(),
                ciphertext: if encrypted { body.clone() } else { Vec::new() },
                tlvs: Vec::new(),
                command_id: None,
                decrypt_ok: true,
                decrypt_reason: String::new(),
                header_hex,
            };
            if !encrypted {
                let (ok, tlvs) = plausible_tlvs(&body);
                if ok {
                    packet.command_id = command_from_tlvs(&tlvs);
                    packet.plaintext = body;
                    packet.tlvs = tlvs;
                    return Some(packet);
                }
                return None;
            }
            if body.len() < 32 || (body.len() - 16) % 16 != 0 {
                return None;
            }
            let effective_key = key.filter(|value| !value.is_empty());
            let Some(key_bytes) = effective_key else {
                packet.decrypt_ok = false;
                packet.decrypt_reason = "未提供会话密钥，保留密文".to_string();
                return Some(packet);
            };
            let (plain, reason) = decrypt_body(&body, flags, key_bytes);
            let Some(plain) = plain else {
                packet.decrypt_ok = false;
                packet.decrypt_reason = reason;
                return Some(packet);
            };
            packet.plaintext = plain.clone();
            packet.decrypt_reason = reason.clone();
            packet.decrypt_ok = reason.is_empty();
            let (ok, tlvs) = plausible_tlvs(&plain);
            if ok {
                packet.command_id = command_from_tlvs(&tlvs);
                packet.tlvs = tlvs;
            }
            return Some(packet);
        }
    }
    if available >= LEGACY_HEADER_SIZE {
        let head = xor_bytes(&data[offset..offset + LEGACY_HEADER_SIZE], xor_key);
        let length = u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize;
        let packet_type = u32::from_be_bytes([head[8], head[9], head[10], head[11]]);
        let total = XOR_KEY_SIZE.saturating_add(length);
        if (8..=MAX_PACKET_LENGTH).contains(&length)
            && total <= available
            && known_packet_type(packet_type)
        {
            let body = xor_bytes(&data[offset + LEGACY_HEADER_SIZE..offset + total], xor_key);
            let (ok, tlvs) = plausible_tlvs(&body);
            if !ok {
                return None;
            }
            let command_id = command_from_tlvs(&tlvs);
            return Some(MPacket {
                version: "legacy".to_string(),
                offset,
                total,
                xor_key: xor_key.to_vec(),
                session_guid: Vec::new(),
                encrypt_flags: ENC_FLAG_NONE,
                length,
                packet_type,
                kind: packet_type_name(packet_type).to_string(),
                encrypted: false,
                plaintext: body,
                ciphertext: Vec::new(),
                tlvs,
                command_id,
                decrypt_ok: true,
                decrypt_reason: String::new(),
                header_hex: hex::encode(&data[offset..offset + LEGACY_HEADER_SIZE]),
            });
        }
    }
    None
}

pub fn iter_packets(
    data: &[u8],
    key: Option<&[u8]>,
    scan_limit: usize,
    max_packets: usize,
) -> Vec<MPacket> {
    let mut packets: Vec<MPacket> = Vec::new();
    let mut offset = 0usize;
    let mut scanned = 0usize;
    let limit = scan_limit.min(data.len());
    while offset + LEGACY_HEADER_SIZE <= data.len() && packets.len() < max_packets {
        match decode_at(data, offset, key) {
            None => {
                if !packets.is_empty() || scanned >= limit {
                    break;
                }
                offset += 1;
                scanned += 1;
            }
            Some(packet) => {
                offset += packet.total;
                scanned = 0;
                packets.push(packet);
            }
        }
    }
    packets
}

pub fn looks_like_xor_meterpreter(data: &[u8]) -> bool {
    if data.len() < LEGACY_HEADER_SIZE {
        return false;
    }
    !iter_packets(data, None, 4096, 1).is_empty()
}

pub fn decrypt_packet_body(data: &[u8], packet: &MPacket, key: &[u8]) -> Option<Vec<u8>> {
    if key.is_empty() || !packet.encrypted {
        return None;
    }
    let header = if packet.version == "modern" {
        MODERN_HEADER_SIZE
    } else {
        LEGACY_HEADER_SIZE
    };
    let start = packet.offset.saturating_add(header);
    let end = packet.offset.saturating_add(packet.total);
    if start > end || end > data.len() {
        return None;
    }
    let body = xor_bytes(&data[start..end], &packet.xor_key);
    let (plain, reason) = decrypt_body(&body, packet.encrypt_flags, key);
    if reason.is_empty() {
        plain
    } else {
        None
    }
}

fn tolerant_b64decode(value: &str, urlsafe: bool) -> Option<Vec<u8>> {
    let mut filtered = String::new();
    for ch in value.chars() {
        let mapped = if urlsafe && ch == '-' {
            '+'
        } else if urlsafe && ch == '_' {
            '/'
        } else {
            ch
        };
        if STD_B64.contains(mapped) {
            filtered.push(mapped);
        }
    }
    if filtered.len() % 4 == 1 {
        return None;
    }
    let pad = (4 - filtered.len() % 4) % 4;
    filtered.push_str(&"=".repeat(pad));
    base64::engine::general_purpose::STANDARD
        .decode(filtered.as_bytes())
        .ok()
}

pub fn wire_body_candidates(body: &[u8]) -> Vec<(Vec<u8>, String)> {
    let mut result: Vec<(Vec<u8>, String)> = Vec::new();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut add = |value: Vec<u8>, label: &str| {
        if !value.is_empty() && !seen.contains(&value) {
            seen.insert(value.clone());
            result.push((value, label.to_string()));
        }
    };
    let raw = body.to_vec();
    add(raw.clone(), "raw");
    let text = ascii_ignore(&raw);
    let compact: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    if !compact.is_empty() {
        let mut padded = compact.clone();
        let rem = padded.len() % 4;
        if rem != 0 {
            padded.push_str(&"=".repeat(4 - rem));
        }
        for (label, urlsafe) in [("base64", false), ("base64url", true)] {
            for value in [&padded, &compact] {
                if let Some(decoded) = tolerant_b64decode(value, urlsafe) {
                    add(decoded, label);
                    break;
                }
            }
        }
    }
    let decoded_url = percent_decode_bytes(&compact);
    if !decoded_url.is_empty() && decoded_url != raw {
        add(decoded_url, "url");
    }
    result.truncate(8);
    result
}

#[derive(Debug, Clone)]
struct ExplainInfo {
    version: String,
    encryption: String,
    guid: String,
    packet_type: u32,
    kind: String,
    command_id: String,
    command_hex: String,
    tlv_count: usize,
    tlvs: Vec<String>,
    decrypt_ok: bool,
    decrypt_reason: String,
    offset: usize,
    length: usize,
}

fn explain_packet(packet: &MPacket) -> ExplainInfo {
    ExplainInfo {
        version: packet.version.clone(),
        encryption: packet.encryption_name(),
        guid: packet.guid_hex(),
        packet_type: packet.packet_type,
        kind: packet.kind.clone(),
        command_id: match packet.command_id {
            Some(value) => value.to_string(),
            None => "-".to_string(),
        },
        command_hex: packet.command_hex(),
        tlv_count: packet.tlvs.len(),
        tlvs: packet.tlvs.iter().map(|tlv| tlv.name.clone()).collect(),
        decrypt_ok: packet.decrypt_ok,
        decrypt_reason: packet.decrypt_reason.clone(),
        offset: packet.offset,
        length: packet.length,
    }
}

fn explain_to_string(info: &ExplainInfo) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push(format!("version={}", info.version));
    parts.push(format!("encryption={}", info.encryption));
    parts.push(format!("guid={}", info.guid));
    parts.push(format!("packet_type={}", info.packet_type));
    parts.push(format!("kind={}", info.kind));
    parts.push(format!("command_id={}", info.command_id));
    parts.push(format!("command_hex={}", info.command_hex));
    parts.push(format!("tlv_count={}", info.tlv_count));
    if !info.tlvs.is_empty() {
        parts.push(format!("tlvs={}", py_list_str(&info.tlvs)));
    }
    parts.push(format!("decrypt_ok={}", py_bool(info.decrypt_ok)));
    if !info.decrypt_reason.is_empty() {
        parts.push(format!("decrypt_reason={}", info.decrypt_reason));
    }
    parts.push(format!("offset={}", info.offset));
    parts.push(format!("length={}", info.length));
    parts
        .into_iter()
        .map(|part| {
            let (key, value) = part.split_once('=').unwrap_or(("", part.as_str()));
            format!("{key}={}", clean_cell(value, 80))
        })
        .collect::<Vec<_>>()
        .join("，")
}

fn meterpreter_tlv_names(_packet: &MPacket, info: &ExplainInfo) -> String {
    if info.tlvs.is_empty() {
        "-".to_string()
    } else {
        info.tlvs.join(",")
    }
}

pub fn flag_strings(data: &[u8]) -> Vec<String> {
    let mut texts: Vec<String> = Vec::new();
    if let Ok(text) = std::str::from_utf8(data) {
        texts.push(text.to_string());
    }
    texts.push(latin1_decode(data));
    let mut found: Vec<String> = Vec::new();
    for text in texts {
        for flag in find_flags(&text) {
            if !found.contains(&flag) {
                found.push(flag);
            }
        }
    }
    found
}

// ---------------------------------------------------------------------------
// Handler state / reporting helpers
// ---------------------------------------------------------------------------
struct Keys {
    sliver: Option<Vec<u8>>,
    meterpreter: Option<Vec<u8>>,
}

#[derive(Default)]
struct Stats {
    http_hits: usize,
    dns_hits: usize,
    mtls_hits: usize,
    decrypted: usize,
    key_exchange: usize,
    stage_seen: bool,
    wire_packets: usize,
    tcp_sessions: usize,
    encrypted_candidates: usize,
    sliver_names: HashSet<String>,
}

type ReportedKey = (String, String, usize, String, String, Vec<String>);

fn hex_key(
    ctx: &FeatureContext,
    name: &str,
    sizes: &[usize],
    hint: &str,
) -> Option<Vec<u8>> {
    let value = param_truthy_str(ctx, name).trim().to_string();
    if value.is_empty() {
        return None;
    }
    let raw = match bytes_fromhex(&value) {
        Some(raw) => raw,
        None => {
            ctx.report(
                &format!("{name} 参数不是有效的十六进制字符串"),
                "error",
            );
            return None;
        }
    };
    if !sizes.contains(&raw.len()) {
        let size_text = sizes
            .iter()
            .map(|size| size.to_string())
            .collect::<Vec<_>>()
            .join(" 或 ");
        let hex_text = sizes
            .iter()
            .map(|size| (size * 2).to_string())
            .collect::<Vec<_>>()
            .join("/");
        ctx.report(
            &format!(
                "{name} 需要 {size_text} 字节（{hex_text} 个十六进制字符），当前 {} 字节；仍会解析流量，但无法解密该会话{hint}",
                raw.len()
            ),
            "error",
        );
        return None;
    }
    Some(raw)
}

fn load_keys(ctx: &FeatureContext) -> Keys {
    let sliver = hex_key(
        ctx,
        "sliver_session_key",
        &[32, 16],
        "（32 字节=v1.5/v1.6，16 字节=旧版 AES-GCM）",
    );
    let meterpreter = hex_key(
        ctx,
        "meterpreter_symkey",
        &[32, 16],
        "（16 字节=AES-128，32 字节=AES-256）",
    );
    if let Some(key) = &meterpreter {
        ctx.report(
            &format!(
                "meterpreter_symkey 为 {} 字节，使用 {}-CBC",
                key.len(),
                if key.len() == 32 { "AES-256" } else { "AES-128" }
            ),
            "info",
        );
    }
    if let Some(key) = &sliver {
        if key.len() == 16 {
            ctx.report(
                "sliver_session_key 为 16 字节，按旧版 AES-GCM 处理（32 字节为 v1.5/v1.6 密钥）",
                "info",
            );
        }
    }
    Keys {
        sliver,
        meterpreter,
    }
}

fn report_flag_lines(ctx: &mut FeatureContext, frame: &str, text: &str) {
    for flag in find_flags(text) {
        ctx.report(&format!("发现 flag: {flag}"), "good");
        ctx.add_finding("flag", &flag, frame, "来自 C2 会话解密", "good", None);
    }
}

fn cipher_name(value: &str) -> String {
    let lowered = value.to_lowercase();
    match lowered.as_str() {
        "chacha20-poly1305" => "ChaCha20-Poly1305".to_string(),
        "aes-gcm" => "AES-GCM".to_string(),
        _ => {
            if value.is_empty() {
                "未知".to_string()
            } else {
                value.to_string()
            }
        }
    }
}

fn envelope_text(envelope: Option<&Envelope>) -> String {
    match envelope {
        None => String::new(),
        Some(env) => format!("，Envelope ID={} Type={}", env.id, env.type_),
    }
}

fn sliver_artifact_name(frame: &str, stats: &mut Stats) -> String {
    let base = format!("c2_sliver_session_{frame}");
    let mut name = format!("{base}.bin");
    let mut index = 2usize;
    while stats.sliver_names.contains(&name) {
        name = format!("{base}_{index}.bin");
        index += 1;
    }
    stats.sliver_names.insert(name.clone());
    name
}

#[allow(clippy::too_many_arguments)]
fn report_sliver_plaintext(
    ctx: &mut FeatureContext,
    frame: &str,
    source: &str,
    plain: &[u8],
    info: &DecryptInfo,
    stats: &mut Stats,
) {
    stats.decrypted += 1;
    let cipher = cipher_name(info.cipher);
    let signature = if info.signature_skipped {
        "已跳过签名前缀"
    } else {
        "无签名前缀"
    };
    let compressed = if info.compressed {
        "gzip 已解压"
    } else {
        "未压缩"
    };
    let envelope = parse_envelope(plain);
    let summary = sliver_summary(plain);
    let text = if !summary.text.is_empty() {
        summary.text.clone()
    } else {
        payload_text_bytes(plain)
    };
    let flags = summary.flags.clone();
    let env_text = envelope_text(envelope.as_ref());
    ctx.report(
        &format!("===== 帧 {frame} Sliver 会话载荷解密成功 ({source}) ====="),
        "good",
    );
    ctx.report(
        &format!("  加密 {cipher}，{signature}，{compressed}{env_text}"),
        "good",
    );
    for line in py_splitlines(&text).into_iter().take(80) {
        if !line.trim().is_empty() {
            ctx.report(&format!("  {}", clean_cell(&line, 260)), "info");
        }
    }
    let name = sliver_artifact_name(frame, stats);
    let _ = ctx.write_output(&name, plain);
    let mut detail = format!(
        "恢复 {} 字节明文，加密 {cipher}，{signature}，{compressed}{env_text}",
        plain.len()
    );
    if !flags.is_empty() {
        let preview: Vec<String> = flags.iter().take(10).cloned().collect();
        detail.push_str(&format!("，flag 候选 {}", preview.join(",")));
    }
    let mut extra = BTreeMap::new();
    extra.insert("protocol".to_string(), "sliver".to_string());
    extra.insert("cipher".to_string(), cipher);
    extra.insert("source".to_string(), source.to_string());
    extra.insert("compressed".to_string(), py_bool(info.compressed).to_string());
    extra.insert(
        "signature_skipped".to_string(),
        py_bool(info.signature_skipped).to_string(),
    );
    ctx.add_finding(
        "protocol",
        &format!("Sliver 会话载荷解密 {source}"),
        frame,
        &detail,
        "good",
        Some(extra),
    );
    report_flag_lines(ctx, frame, &text);
}

fn sliver_key_exchange(
    ctx: &mut FeatureContext,
    frame: &str,
    uri: &str,
    blob: &[u8],
    stats: &mut Stats,
) -> bool {
    let info = match classify_key_exchange(blob, uri) {
        Some(info) => info,
        None => return false,
    };
    let version = info.version;
    let kind = info.kind;
    let summary = format!("Sliver 密钥交换 ({version}, {kind})");
    let mut parts = vec![
        format!("URI {}", clean_cell(uri, 200)),
        format!("版本 {version}"),
        format!("类型 {kind}"),
    ];
    parts.push(format!("confidence={}", info.confidence));
    if !info.details.is_empty() {
        parts.push(format!("details={}", info.details.join(",")));
    }
    ctx.report(
        &format!(
            "帧 {frame} {summary} 载荷 {} 字节 URI {}",
            blob.len(),
            clean_cell(uri, 120)
        ),
        "good",
    );
    let mut extra = BTreeMap::new();
    extra.insert("protocol".to_string(), "sliver".to_string());
    extra.insert("key_exchange".to_string(), "True".to_string());
    extra.insert("version".to_string(), version.to_string());
    extra.insert("kind".to_string(), kind.to_string());
    ctx.add_finding(
        "protocol",
        &summary,
        frame,
        &parts.join("，"),
        "warn",
        Some(extra),
    );
    stats.key_exchange += 1;
    true
}

fn sliver_bodies(
    ctx: &mut FeatureContext,
    frame: &str,
    uri: &str,
    candidates: &[(Vec<u8>, String)],
    key: Option<&[u8]>,
    stats: &mut Stats,
) {
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    for (blob, encoder) in candidates {
        if ctx.check_cancel().is_err() {
            return;
        }
        if blob.is_empty() || seen.contains(blob) {
            continue;
        }
        seen.insert(blob.clone());
        if sliver_key_exchange(ctx, frame, uri, blob, stats) {
            continue;
        }
        let Some(key) = key else {
            continue;
        };
        let info = match decrypt_session(blob, key) {
            Some(info) if !info.plaintext.is_empty() => info,
            _ => continue,
        };
        let source = if !uri.is_empty() {
            uri.to_string()
        } else {
            format!(
                "HTTP 编码器 {}",
                if encoder.is_empty() { "raw" } else { encoder }
            )
        };
        report_sliver_plaintext(ctx, frame, &source, &info.plaintext, &info, stats);
    }
}

// ---------------------------------------------------------------------------
// Sliver HTTP
// ---------------------------------------------------------------------------
fn analyze_sliver_http(
    ctx: &mut FeatureContext,
    reqs: &[Vec<String>],
    resps: &HashMap<String, Vec<String>>,
    keys: &Keys,
    stats: &mut Stats,
) {
    let key = keys.sliver.as_deref();
    for raw in reqs {
        if ctx.check_cancel().is_err() {
            return;
        }
        let row = pad_row(raw, HTTP_FIELDS.len());
        let uri = cell(&row, 3);
        let classified = match classify_sliver_uri(&uri) {
            Some(value) if value.score >= SLIVER_URI_SCORE_MIN => value,
            _ => continue,
        };
        stats.http_hits += 1;
        let frame = cell(&row, 0);
        let summary = format!(
            "Sliver HTTP beacon {} ({})",
            classified.ext, classified.message
        );
        let body = hex_to_bytes(&cell(&row, 5));
        let candidates = if body.is_empty() {
            Vec::new()
        } else {
            decode_body_candidates(&body, &uri)
        };
        let encoders: Vec<String> = candidates
            .iter()
            .map(|(_, name)| name.clone())
            .filter(|name| !name.is_empty())
            .collect::<BTreeSet<String>>()
            .into_iter()
            .collect();
        let word_hits = if classified.word_hits.is_empty() {
            "-".to_string()
        } else {
            classified.word_hits.join(",")
        };
        let encoders_text = if encoders.is_empty() {
            "-".to_string()
        } else {
            encoders.join(",")
        };
        ctx.report(
            &format!(
                "帧 {frame} {summary} nonce={} 路径词命中 {word_hits} 载荷编码 {encoders_text}",
                if classified.nonce { "有" } else { "无" }
            ),
            "good",
        );
        let mut extra = BTreeMap::new();
        extra.insert("protocol".to_string(), "sliver".to_string());
        extra.insert("ext".to_string(), classified.ext.clone());
        extra.insert("nonce".to_string(), py_bool(classified.nonce).to_string());
        extra.insert("encoders".to_string(), py_list_str(&encoders));
        ctx.add_finding(
            "protocol",
            &summary,
            &frame,
            &format!(
                "URI {} nonce={} 编码器={}",
                clean_cell(&uri, 200),
                py_bool(classified.nonce),
                encoders_text
            ),
            "warn",
            Some(extra),
        );
        sliver_bodies(ctx, &frame, &uri, &candidates, key, stats);

        let response_frame = cell(&row, 6);
        if let Some(resp) = resps.get(&response_frame) {
            let resp_body = hex_to_bytes(&cell(resp, 3));
            let resp_candidates = if resp_body.is_empty() {
                Vec::new()
            } else {
                decode_body_candidates(&resp_body, &uri)
            };
            sliver_bodies(
                ctx,
                &cell(resp, 0),
                &uri,
                &resp_candidates,
                key,
                stats,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Meterpreter HTTP / staging
// ---------------------------------------------------------------------------
#[allow(clippy::too_many_arguments)]
fn report_meterpreter_packet(
    ctx: &mut FeatureContext,
    frame: &str,
    packet: &MPacket,
    key: Option<&[u8]>,
    stats: &mut Stats,
    reported: &mut HashSet<ReportedKey>,
    stream: Option<&str>,
    wire: &[u8],
) -> bool {
    let identity: ReportedKey = (
        frame.to_string(),
        packet.version.clone(),
        packet.total,
        packet.command_hex(),
        packet.guid_hex(),
        packet.tlvs.iter().take(8).map(|tlv| tlv.name.clone()).collect(),
    );
    if reported.contains(&identity) {
        return false;
    }
    let packet_command = packet.command_hex();
    if !packet.encrypted && packet.tlvs.is_empty() && packet_command == "-" {
        return false;
    }
    reported.insert(identity);
    stats.wire_packets += 1;
    let info = explain_packet(packet);
    let kind = if packet.kind.is_empty() {
        "unknown"
    } else {
        &packet.kind
    };
    let mut command = packet_command;
    if command.is_empty() || command == "-" {
        command = if info.command_hex != "-" && !info.command_hex.is_empty() {
            info.command_hex.clone()
        } else {
            format!("0x{:08x}", packet.packet_type)
        };
    }
    let summary = format!("meterpreter {kind} {command}");
    let version = if packet.version.is_empty() {
        "-".to_string()
    } else {
        packet.version.clone()
    };
    let guid_raw = packet.guid_hex();
    let guid = if guid_raw.is_empty() || guid_raw == "-" {
        "无".to_string()
    } else {
        guid_raw
    };
    let encryption = packet.encryption_name();
    let tlv_names = meterpreter_tlv_names(packet, &info);
    let explain = explain_to_string(&info);
    let decrypt = if !packet.encrypted {
        "未加密（XOR 混淆）".to_string()
    } else if packet.decrypt_ok {
        "AES 解密校验通过".to_string()
    } else if key.is_none() {
        "缺少 meterpreter_symkey".to_string()
    } else {
        format!(
            "AES 解密校验失败：{}",
            if packet.decrypt_reason.is_empty() {
                "密钥或填充不匹配"
            } else {
                packet.decrypt_reason.as_str()
            }
        )
    };
    let mut detail = format!(
        "版本 {version}，GUID {guid}，加密 {encryption}，TLV {tlv_names}，{decrypt}"
    );
    if !explain.is_empty() {
        detail.push_str(&format!("，解析 {explain}"));
    }
    let mut extra = BTreeMap::new();
    extra.insert("protocol".to_string(), "meterpreter".to_string());
    extra.insert("guid".to_string(), guid.clone());
    extra.insert("encrypted".to_string(), py_bool(packet.encrypted).to_string());
    extra.insert("decrypt_ok".to_string(), py_bool(packet.decrypt_ok).to_string());
    extra.insert("command".to_string(), command.clone());
    if let Some(stream_value) = stream {
        detail = format!("流 {stream_value}, {detail}");
        extra.insert("stream".to_string(), stream_value.to_string());
    }
    ctx.report(
        &format!(
            "帧 {frame} {summary}（{version} 头，{encryption}，GUID {guid}，{decrypt}）"
        ),
        "good",
    );
    ctx.add_finding(
        "protocol",
        &summary,
        frame,
        &detail,
        "warn",
        Some(extra),
    );
    for tlv in packet.tlvs.iter().take(16) {
        ctx.report(
            &format!("  TLV {} = {}", tlv.name, clean_cell(&tlv.value, 160)),
            "debug",
        );
    }
    if packet.encrypted && !packet.decrypt_ok {
        stats.encrypted_candidates += 1;
        let ciphertext: &[u8] = if !packet.ciphertext.is_empty() {
            &packet.ciphertext
        } else {
            wire
        };
        if !ciphertext.is_empty() {
            let suffix = match stream {
                Some(stream_value) => format!("_{stream_value}"),
                None => format!("_{frame}"),
            };
            let name = format!(
                "c2_meterpreter_enc{suffix}_{}.bin",
                stats.encrypted_candidates
            );
            let _ = ctx.write_output(&name, ciphertext);
        }
    }
    if !packet.plaintext.is_empty() && printable_ratio(&packet.plaintext) > 0.7 {
        report_flag_lines(ctx, frame, &payload_text_bytes(&packet.plaintext));
    }
    true
}

fn meterpreter_wire_body(
    ctx: &mut FeatureContext,
    frame: &str,
    blob: &[u8],
    key: Option<&[u8]>,
    stats: &mut Stats,
    reported: &mut HashSet<ReportedKey>,
) {
    if blob.is_empty() {
        return;
    }
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    for (wire, _encoder) in wire_body_candidates(blob) {
        if ctx.check_cancel().is_err() {
            return;
        }
        if wire.is_empty() || seen.contains(&wire) {
            continue;
        }
        seen.insert(wire.clone());
        for packet in iter_packets(&wire, key, 4096, 1000) {
            report_meterpreter_packet(
                ctx,
                frame,
                &packet,
                key,
                stats,
                reported,
                None,
                &wire,
            );
        }
    }
}

fn analyze_meterpreter_http(
    ctx: &mut FeatureContext,
    reqs: &[Vec<String>],
    resps: &HashMap<String, Vec<String>>,
    keys: &Keys,
    stats: &mut Stats,
) {
    let key = keys.meterpreter.as_deref();
    let mut reported: HashSet<ReportedKey> = HashSet::new();
    for raw in reqs {
        if ctx.check_cancel().is_err() {
            return;
        }
        let row = pad_row(raw, HTTP_FIELDS.len());
        let frame = cell(&row, 0);
        let uri = cell(&row, 3);
        let body = hex_to_bytes(&cell(&row, 5));
        let stage_info = meterpreter_stage_uri(&uri);
        let response_frame = cell(&row, 6);
        let resp = resps.get(&response_frame);
        let blob = resp
            .map(|item| hex_to_bytes(&cell(item, 3)))
            .unwrap_or_default();
        let stage = if stage_info.is_some() && !blob.is_empty() {
            parse_stage_blob(&blob)
        } else {
            None
        };
        if let Some(info) = &stage_info {
            ctx.report(
                &format!(
                    "帧 {frame} meterpreter 分阶段 staging 请求 ({}, {}) URI {}",
                    info.reason,
                    info.arch,
                    clean_cell(&uri, 120)
                ),
                "good",
            );
            if stage.is_some() {
                let mut extra = BTreeMap::new();
                extra.insert("protocol".to_string(), "meterpreter".to_string());
                ctx.add_finding(
                    "protocol",
                    &format!("meterpreter staging 请求 {}", info.arch),
                    &frame,
                    &format!("URI {} ({})", clean_cell(&uri, 200), info.reason),
                    "warn",
                    Some(extra),
                );
            }
            stats.stage_seen = true;
        }
        if let Some(stage) = &stage {
            let stage_bytes = &stage.stage;
            let size = if stage.size != 0 {
                stage.size
            } else {
                stage_bytes.len()
            };
            let is_pe = stage.is_pe || stage_bytes.starts_with(b"MZ");
            let resp_frame = resp.map(|item| cell(item, 0)).unwrap_or_default();
            let name = format!("c2_meterpreter_stage_{resp_frame}.bin");
            let _ = ctx.write_output(&name, stage_bytes);
            ctx.report(
                &format!(
                    "帧 {resp_frame} stage 已还原 {size} 字节{} 长度前缀={}",
                    if is_pe { "（MZ PE，metsrv）" } else { "" },
                    if stage.length_prefixed { "是" } else { "否" }
                ),
                "good",
            );
            let mut extra = BTreeMap::new();
            extra.insert("protocol".to_string(), "meterpreter".to_string());
            extra.insert("pe".to_string(), py_bool(is_pe).to_string());
            ctx.add_finding(
                "file",
                &format!("meterpreter stage {size} 字节"),
                &resp_frame,
                &name,
                "warn",
                Some(extra),
            );
            let strings = if stage.strings.is_empty() {
                flag_strings(stage_bytes)
            } else {
                stage.strings.clone()
            };
            for text in strings.iter().take(20) {
                ctx.report(
                    &format!("  stage 字符串: {}", clean_cell(text, 160)),
                    "debug",
                );
            }
            let joined = strings
                .iter()
                .take(200)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n");
            report_flag_lines(ctx, &resp_frame, &joined);
            stats.stage_seen = true;
        }
        let trimmed_slice = strip_bytes_ws(&body);
        if trimmed_slice.eq_ignore_ascii_case(b"RECV") {
            ctx.report(
                &format!("帧 {frame} meterpreter HTTP 轮询 (RECV body)"),
                "info",
            );
        }
        meterpreter_wire_body(ctx, &frame, &body, key, stats, &mut reported);
        if let Some(resp) = resp {
            let resp_body = hex_to_bytes(&cell(resp, 3));
            let resp_frame = cell(resp, 0);
            meterpreter_wire_body(ctx, &resp_frame, &resp_body, key, stats, &mut reported);
        }
    }
}

// ---------------------------------------------------------------------------
// Sliver DNS
// ---------------------------------------------------------------------------
fn analyze_sliver_dns(
    ctx: &mut FeatureContext,
    rows: &[Vec<String>],
    keys: &Keys,
    stats: &mut Stats,
) {
    let key = keys.sliver.as_deref().filter(|value| !value.is_empty());
    let parents: Vec<String> = param_truthy_str(ctx, "sliver_dns_domain")
        .split(',')
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect();
    for raw in rows {
        if ctx.check_cancel().is_err() {
            return;
        }
        let row = pad_row(raw, DNS_FIELDS.len());
        let qname = cell(&row, 1).trim().to_string();
        let decoded = match decode_sliver_dns_subdomain(&qname, &parents) {
            Some(value) => value,
            None => continue,
        };
        let message = decoded.message.clone();
        stats.dns_hits += 1;
        let frame = cell(&row, 0);
        let type_name = dns_type_name(message.type_.unwrap_or(0));
        let subdata_preview: String = decoded.subdata.chars().take(64).collect();
        ctx.report(
            &format!(
                "帧 {frame} Sliver DNS beacon ({}) 类型 {type_name} ID {} 数据 {} 字节 子域 {subdata_preview}",
                decoded.encoding,
                opt_str(message.id),
                message.data.len()
            ),
            "good",
        );
        let data = message.data.clone();
        let mut info: Option<DecryptInfo> = None;
        let mut plain: Option<Vec<u8>> = None;
        if !data.is_empty() {
            let _ = ctx.write_output(&format!("c2_sliver_dns_{frame}.bin"), &data);
            if let Some(key_bytes) = key {
                if let Some(decrypted) = decrypt_session(&data, key_bytes) {
                    if !decrypted.plaintext.is_empty() {
                        plain = Some(decrypted.plaintext.clone());
                        info = Some(decrypted);
                    }
                }
            }
        }
        let mut detail = format!(
            "编码 {}, 消息类型 {type_name}, 会话/ID {}, Size {}",
            decoded.encoding,
            opt_str(message.id),
            opt_str(message.size)
        );
        if let (Some(info), Some(plain)) = (&info, &plain) {
            let cipher = cipher_name(info.cipher);
            let envelope = parse_envelope(plain);
            detail.push_str(&format!(
                "，解密 {cipher}{}",
                envelope_text(envelope.as_ref())
            ));
        }
        let mut extra = BTreeMap::new();
        extra.insert("protocol".to_string(), "sliver".to_string());
        extra.insert("qname".to_string(), qname.chars().take(254).collect());
        extra.insert("encoding".to_string(), decoded.encoding.to_string());
        ctx.add_finding(
            "dns",
            &format!("Sliver DNS C2 消息 ({type_name})"),
            &frame,
            &detail,
            "warn",
            Some(extra),
        );
        if let (Some(info), Some(plain)) = (&info, &plain) {
            let cipher = cipher_name(info.cipher);
            let envelope = parse_envelope(plain);
            let text = payload_text_bytes(plain);
            ctx.report(
                &format!(
                    "  Data 解密成功 {} 字节（{cipher}）{}",
                    plain.len(),
                    envelope_text(envelope.as_ref())
                ),
                "good",
            );
            for line in py_splitlines(&text).into_iter().take(40) {
                if !line.trim().is_empty() {
                    ctx.report(&format!("  {}", clean_cell(&line, 220)), "info");
                }
            }
            report_flag_lines(ctx, &frame, &text);
        } else if !data.is_empty() {
            ctx.report(
                "  Data 需要会话密钥（sliver_session_key）才能解密",
                "debug",
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Sliver mTLS
// ---------------------------------------------------------------------------
fn analyze_sliver_mtls(
    ctx: &mut FeatureContext,
    rows: &[Vec<String>],
    stats: &mut Stats,
) {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for raw in rows {
        if ctx.check_cancel().is_err() {
            return;
        }
        let row = pad_row(raw, TLS_FIELDS.len());
        let frame = cell(&row, 0);
        let stream = cell(&row, 1);
        let cert_blob = hex_to_bytes(&cell(&row, 2));
        if cert_blob.is_empty() {
            continue;
        }
        for der in der_children(&cert_blob) {
            let profile = match looks_like_sliver_mtls_cert(&der) {
                Some(profile) => profile,
                None => continue,
            };
            let key = (stream.clone(), profile.common_name.clone());
            if seen.contains(&key) {
                continue;
            }
            seen.insert(key);
            stats.mtls_hits += 1;
            let sni_clean = clean_cell(&cell(&row, 3), 120);
            let sni = if sni_clean.is_empty() {
                "-".to_string()
            } else {
                sni_clean
            };
            let summary = format!("疑似 Sliver mTLS 证书 CN={}", profile.common_name);
            let reasons = profile.reasons.join("；");
            ctx.report(
                &format!("帧 {frame} {summary} SNI {sni}（{reasons}）"),
                "good",
            );
            let mut extra = BTreeMap::new();
            extra.insert("protocol".to_string(), "sliver".to_string());
            extra.insert("cn".to_string(), profile.common_name.clone());
            ctx.add_finding(
                "tls_fingerprint",
                &summary,
                &frame,
                &format!("{reasons}，流 {stream} SNI {sni}"),
                "warn",
                Some(extra),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Raw TCP fallback
// ---------------------------------------------------------------------------
fn analyze_meterpreter_tcp(
    ctx: &mut FeatureContext,
    keys: &Keys,
    stats: &mut Stats,
) {
    let key = keys.meterpreter.as_deref();
    let fields: Vec<String> = TCP_FIELDS.iter().map(|field| field.to_string()).collect();
    let rows = query_cache::rows(ctx, &fields, "tcp.len > 0", 50_000, None);
    let mut by_stream: Vec<(String, Vec<Vec<u8>>)> = Vec::new();
    let mut stream_index: HashMap<String, usize> = HashMap::new();
    let mut frame_by_stream: HashMap<String, String> = HashMap::new();
    for raw in &rows {
        let frame = raw.first().map(String::as_str).unwrap_or("");
        let stream = raw.get(1).map(String::as_str).unwrap_or("");
        let payload = hex_to_bytes(raw.get(2).map(String::as_str).unwrap_or(""));
        if !payload.is_empty() {
            let index = match stream_index.get(stream) {
                Some(index) => *index,
                None => {
                    let index = by_stream.len();
                    stream_index.insert(stream.to_string(), index);
                    by_stream.push((stream.to_string(), Vec::new()));
                    index
                }
            };
            by_stream[index].1.push(payload);
            frame_by_stream
                .entry(stream.to_string())
                .or_insert_with(|| frame.to_string());
        }
    }
    let mut reported: HashSet<ReportedKey> = HashSet::new();
    for (stream, chunks) in &by_stream {
        if ctx.check_cancel().is_err() {
            return;
        }
        let data: Vec<u8> = chunks.iter().flatten().copied().collect();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut packets: Vec<MPacket> = Vec::new();
        for (wire, _encoder) in wire_body_candidates(&data) {
            if wire.is_empty() || seen.contains(&wire) {
                continue;
            }
            seen.insert(wire.clone());
            packets.extend(iter_packets(&wire, key, 4096, 1000));
        }
        if packets.is_empty() {
            continue;
        }
        stats.tcp_sessions += 1;
        let first_frame = frame_by_stream
            .get(stream)
            .cloned()
            .unwrap_or_else(|| "-".to_string());
        ctx.report(
            &format!(
                "TCP 流 {stream} 识别到 {} 个 XOR 编码的 meterpreter 包（首帧 {first_frame}）",
                packets.len()
            ),
            "good",
        );
        for packet in packets.iter().take(MAX_BLOBS) {
            let frame = frame_by_stream.get(stream).cloned().unwrap_or_default();
            report_meterpreter_packet(
                ctx,
                &frame,
                packet,
                key,
                stats,
                &mut reported,
                Some(stream),
                &data,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Handler entry point
// ---------------------------------------------------------------------------
pub fn analyze(ctx: &mut FeatureContext) {
    let keys = load_keys(ctx);
    let http_fields: Vec<String> = HTTP_FIELDS.iter().map(|field| field.to_string()).collect();
    let reqs = query_cache::rows(ctx, &http_fields, "http.request", 100_000, None);
    let resp_fields: Vec<String> = RESP_FIELDS.iter().map(|field| field.to_string()).collect();
    let mut resps: HashMap<String, Vec<String>> = HashMap::new();
    for raw in query_cache::rows(ctx, &resp_fields, "http.response", 100_000, None) {
        let row = pad_row(&raw, RESP_FIELDS.len());
        resps.insert(cell(&row, 0), row);
    }
    let dns_fields: Vec<String> = DNS_FIELDS.iter().map(|field| field.to_string()).collect();
    let dns_rows = query_cache::derived_rows(
        ctx,
        "dns",
        "dns.flags.response == 0",
        &dns_fields,
        100_000,
        None,
        |row| {
            row.get("dns.flags.response")
                .split(',')
                .any(|value| value.trim() == "False" || value.trim() == "0")
        },
    );
    let tls_fields: Vec<String> = TLS_FIELDS.iter().map(|field| field.to_string()).collect();
    let tls_rows = query_cache::derived_rows(
        ctx,
        "tls.handshake",
        "tls.handshake.certificates",
        &tls_fields,
        10_000,
        None,
        |row| row.has("tls.handshake.certificates"),
    );

    let mut stats = Stats::default();
    ctx.set_progress(10);
    analyze_sliver_http(ctx, &reqs, &resps, &keys, &mut stats);
    ctx.set_progress(35);
    analyze_meterpreter_http(ctx, &reqs, &resps, &keys, &mut stats);
    ctx.set_progress(55);
    analyze_sliver_dns(ctx, &dns_rows, &keys, &mut stats);
    ctx.set_progress(75);
    analyze_sliver_mtls(ctx, &tls_rows, &mut stats);
    ctx.set_progress(85);
    if stats.http_hits == 0
        && stats.dns_hits == 0
        && stats.mtls_hits == 0
        && stats.wire_packets == 0
        && !stats.stage_seen
        && reqs.is_empty()
    {
        analyze_meterpreter_tcp(ctx, &keys, &mut stats);
    }

    let total = stats.http_hits
        + stats.dns_hits
        + stats.mtls_hits
        + stats.wire_packets
        + stats.tcp_sessions
        + usize::from(stats.stage_seen)
        + stats.key_exchange;
    if total > 0 {
        ctx.report(
            &format!(
                "共识别 C2 线索 {total} 处：Sliver HTTP {}、Sliver DNS {}、Sliver mTLS 证书 {}、meterpreter wire 包 {}、TCP 会话 {}；解密会话载荷 {} 个，密钥交换 {} 处",
                stats.http_hits,
                stats.dns_hits,
                stats.mtls_hits,
                stats.wire_packets,
                stats.tcp_sessions,
                stats.decrypted,
                stats.key_exchange
            ),
            "good",
        );
    } else {
        ctx.report("未识别到 Sliver / meterpreter C2 特征", "warn");
        ctx.report(
            "提示：Sliver HTTP beacon 按 URI 扩展名分类（.php/.js/.html/.png/.woff/.txt）并携带 _= nonce，v1.6 使用 ChaCha20-Poly1305（可带签名前缀/gzip），旧版为 AES-GCM；DNS beacon 使用自定义 Base32/Base58 子域编码；meterpreter staging 的 GET URI 校验和为 92/93（含 INITM 标记），wire 包 支持 AES-128/256 CBC。如需解密会话，请设置 sliver_session_key / meterpreter_symkey 参数",
            "info",
        );
        if keys.sliver.is_none() && keys.meterpreter.is_none() {
            let _ = ctx.write_output_text(
                "c2_README.txt",
                "本模块识别 Sliver / meterpreter C2。\n\
Sliver 参数 sliver_session_key（hex）：\n\
- v1.6：32 字节 ChaCha20-Poly1305，载荷可带 74 字节 minisign 签名前缀，明文可经 gzip 压缩；\n\
- v1.5：32 字节会话密钥（兼容 AES-GCM 回退）；\n\
- v1.4 及更早：16 字节 AES-GCM 密钥，nonce 为载荷前 12 字节。\n\
meterpreter 参数 meterpreter_symkey（hex）：\n\
- 16 字节 = AES-128-CBC（wire 加密标志 2）；\n\
- 32 字节 = AES-256-CBC（wire 加密标志 1）。\n\
其他参数：sliver_dns_domain（已知 DNS beacon 父域名，逗号分隔）。\n\
流量侧覆盖 Sliver HTTP 编解码器（Base64/Hex 等）、密钥交换，以及 meterpreter staging（92/93/INITM）、RECV 轮询与 XOR/AES wire 包。密钥可在分析参数中提供后重新分析。\n",
            );
        }
    }
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_w1e::{aes_cbc_encrypt, aes_gcm_encrypt, chacha20_poly1305_encrypt};

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 128 {
            out.push(content.len() as u8);
        } else {
            let raw = content.len().to_be_bytes();
            let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
            out.push(0x80 | (raw.len() - start) as u8);
            out.extend_from_slice(&raw[start..]);
        }
        out.extend_from_slice(content);
        out
    }

    fn seq(items: &[Vec<u8>]) -> Vec<u8> {
        let mut content = Vec::new();
        for item in items {
            content.extend_from_slice(item);
        }
        der(0x30, &content)
    }

    fn build_cert(cn: &[u8], ecdsa: bool, eku: Option<&[u8]>, org: Option<&[u8]>) -> Vec<u8> {
        let oid = |raw: &[u8]| der(0x06, raw);
        let set = |items: &[Vec<u8>]| {
            let mut content = Vec::new();
            for item in items {
                content.extend_from_slice(item);
            }
            der(0x31, &content)
        };
        let utctime = |value: &str| der(0x17, value.as_bytes());
        let name = |cn_value: &[u8], org_value: Option<&[u8]>| {
            let mut rdns = vec![set(&[seq(&[
                oid(b"\x55\x04\x03"),
                der(0x0c, cn_value),
            ])])];
            if let Some(org_value) = org_value {
                rdns.insert(
                    0,
                    set(&[seq(&[oid(b"\x55\x04\x0a"), der(0x0c, org_value)])]),
                );
            }
            seq(&rdns)
        };
        let sig_alg = seq(&[oid(if ecdsa {
            b"\x2a\x86\x48\xce\x3d\x04\x03\x04"
        } else {
            b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"
        })]);
        let validity = seq(&[utctime("240101000000Z"), utctime("261201000000Z")]);
        let spki = seq(&[
            seq(&[oid(b"\x2a\x86\x48\xce\x3d\x02\x01")]),
            der(0x03, &[&[0u8][..], &(1u8..40).collect::<Vec<u8>>()].concat()),
        ]);
        let extensions = if let Some(eku) = eku {
            let ext_value = seq(&[oid(eku)]);
            der(
                0xa3,
                &seq(&[seq(&[
                    oid(b"\x55\x1d\x25"),
                    der(0x04, &der(0x04, &ext_value)),
                ])]),
            )
        } else {
            Vec::new()
        };
        let mut tbs_items = vec![
            der(0xa0, &der(0x02, b"\x02")),
            der(0x02, b"\x01\x02\x03"),
            sig_alg.clone(),
            name(cn, None),
            validity,
            name(cn, org),
            spki,
        ];
        if !extensions.is_empty() {
            tbs_items.push(extensions);
        }
        let tbs = seq(&tbs_items);
        seq(&[tbs, sig_alg, der(0x03, &[&[0u8][..], &[0x55u8; 16][..]].concat())])
    }

    fn tlv(tlv_type: u32, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((value.len() + 8) as u32).to_be_bytes());
        out.extend_from_slice(&tlv_type.to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    fn build_tlvs() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&tlv(0x0002_0001, &10u32.to_be_bytes()));
        out.extend_from_slice(&tlv(0x0001_0002, b"12345678901234567890123456789012\0"));
        out.extend_from_slice(&tlv(0x0001_000A, b"C:\\windows\\system32\0"));
        out
    }

    fn modern_packet() -> Vec<u8> {
        let key = [0x37u8, 0x41, 0x5e, 0x02];
        let tlv_raw = build_tlvs();
        let mut inner = Vec::new();
        inner.extend_from_slice(&((tlv_raw.len() + 8) as u32).to_be_bytes());
        inner.extend_from_slice(&0u32.to_be_bytes());
        inner.extend_from_slice(&tlv_raw);
        let mut payload: Vec<u8> = (0u8..16).collect();
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload.extend_from_slice(&inner);
        let mut out = key.to_vec();
        out.extend_from_slice(&xor_bytes(&payload, &key));
        out
    }

    fn encrypted_packet(key: &[u8], flags: u32) -> Vec<u8> {
        let xor_key = [0x11u8, 0x22, 0x33, 0x44];
        let tlv_raw = build_tlvs();
        let iv: Vec<u8> = (0u8..16).collect();
        let cipher = aes_cbc_encrypt(&tlv_raw, key, &iv, true);
        let mut payload: Vec<u8> = (0u8..16).collect();
        payload.extend_from_slice(&flags.to_be_bytes());
        payload.extend_from_slice(&((cipher.len() + 16 + 8) as u32).to_be_bytes());
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&iv);
        payload.extend_from_slice(&cipher);
        let mut out = xor_key.to_vec();
        out.extend_from_slice(&xor_bytes(&payload, &xor_key));
        out
    }

    fn dns_message(msg_type: u64, msg_id: u64, data: &[u8]) -> Vec<u8> {
        fn varint(mut value: u64) -> Vec<u8> {
            let mut out = Vec::new();
            loop {
                let byte = (value & 0x7f) as u8;
                value >>= 7;
                if value != 0 {
                    out.push(byte | 0x80);
                } else {
                    out.push(byte);
                    return out;
                }
            }
        }
        fn field(number: u64, wire: u64, content: &[u8]) -> Vec<u8> {
            let mut out = varint((number << 3) | wire);
            out.extend_from_slice(content);
            out
        }
        let mut out = field(1, 0, &varint(msg_type));
        out.extend_from_slice(&field(2, 0, &varint(msg_id)));
        out.extend_from_slice(&field(5, 0, &varint(data.len() as u64)));
        let mut data_field = varint(data.len() as u64);
        data_field.extend_from_slice(data);
        out.extend_from_slice(&field(6, 2, &data_field));
        out
    }

    #[test]
    fn staging_uri_and_stage_blob() {
        assert_eq!(checksum8("/INITM"), 176);
        let info = meterpreter_stage_uri("/INITM?uuid=1").unwrap();
        assert_eq!(info.arch, "x86");
        let info = meterpreter_stage_uri("/xaT").unwrap();
        assert_eq!(info.checksum, Some(92));
        let info = meterpreter_stage_uri("/xaU").unwrap();
        assert_eq!(info.arch, "x64");
        assert!(meterpreter_stage_uri("/static/app.js").is_none());
        let stage = {
            let mut value = b"MZ".to_vec();
            value.extend_from_slice(&vec![0u8; 64]);
            value.extend_from_slice(b"flag{metsrv}");
            value.extend_from_slice(&vec![0u8; 16]);
            value
        };
        let mut body = (stage.len() as u32).to_be_bytes().to_vec();
        body.extend_from_slice(&stage);
        let parsed = parse_stage_blob(&body).unwrap();
        assert!(parsed.length_prefixed);
        assert!(parsed.is_pe);
        assert!(parsed.strings.iter().any(|text| text.contains("flag{metsrv}")));
        let raw = parse_stage_blob(&stage).unwrap();
        assert!(!raw.length_prefixed);
        assert_eq!(raw.stage, stage);
    }

    #[test]
    fn sliver_uri_classification() {
        let info = classify_sliver_uri("/umd/bootstrap.js?_=1a2b3c4d5e6f").unwrap();
        assert_eq!(info.ext, ".js");
        assert_eq!(info.message, "长轮询拉取任务");
        assert!(info.nonce);
        assert!(info.word_hits.contains(&"bootstrap".to_string()));
        assert!(info.score >= SLIVER_URI_SCORE_MIN);
        let info = classify_sliver_uri("/login/signin.html").unwrap();
        assert_eq!(info.ext, ".html");
        assert!(info.score >= SLIVER_URI_SCORE_MIN);
        let info = classify_sliver_uri("/assets/bundles/app.woff").unwrap();
        assert_eq!(info.ext, ".woff");
        assert!(classify_sliver_uri("/api/v1/users?page=2").is_none());
        assert!(classify_sliver_uri("/static/lib.js").unwrap().score < SLIVER_URI_SCORE_MIN);
    }

    #[test]
    fn sliver_dns_roundtrip_and_decode() {
        let message = dns_message(8, 0x1abcdef, b"flag{sliver_dns}");
        let subdata = sliver_base32_encode(&message);
        assert_eq!(
            subdata,
            "ba2bbvwvnw3982b91bm3rrgejhtprugp6ntdytc77hy8"
        );
        assert_eq!(sliver_base32_decode(&subdata).unwrap(), message);
        let qname = format!("{subdata}.c2.example.com");
        let decoded = decode_sliver_dns_subdomain(
            &qname,
            &["c2.example.com".to_string()],
        )
        .unwrap();
        assert_eq!(decoded.encoding, "base32");
        assert_eq!(decoded.message.type_, Some(8));
        assert_eq!(decoded.message.data, b"flag{sliver_dns}");
        assert_eq!(decoded.message.id, Some(0x1abcdef));
        assert!(decode_sliver_dns_subdomain(&format!("{subdata}.example.com"), &[]).is_some());
        assert!(decode_sliver_dns_subdomain("www.example.com", &[]).is_none());
        assert!(decode_sliver_dns_subdomain("", &[]).is_none());

        let message58 = dns_message(3, 0x1abcdef, b"flag{base58_dns}");
        let sub58 = sliver_base58_encode(&message58);
        assert_eq!(sub58, "25ojMnb5AYKsH37nbSp8PScLrUHra3nkRPJcU");
        assert_eq!(sliver_base58_decode(&sub58).unwrap(), message58);
        let decoded58 = decode_sliver_dns_subdomain(
            &format!("{sub58}.c2.example.com"),
            &["c2.example.com".to_string()],
        )
        .unwrap();
        assert_eq!(decoded58.encoding, "base58");
        assert_eq!(decoded58.message.type_, Some(3));
        assert_eq!(decoded58.message.data, b"flag{base58_dns}");
    }

    #[test]
    fn sliver_mtls_profiles_match_python() {
        let sliver = build_cert(
            b"SLIVER7",
            true,
            Some(b"\x2b\x06\x01\x05\x05\x07\x03\x02"),
            None,
        );
        let profile = sliver_mtls_cert_profile(&sliver);
        assert_eq!(profile.score, 5);
        assert_eq!(profile.validity_days, Some(1065));
        assert_eq!(profile.common_name, "");
        assert_eq!(
            profile.reasons,
            vec!["ECDSA 签名算法", "仅 clientAuth 扩展用途", "有效期 1065 天"]
        );
        let child = der_children(&sliver).remove(0);
        let child_profile = sliver_mtls_cert_profile(&child);
        assert_eq!(child_profile.score, 4);
        assert_eq!(child_profile.validity_days, None);
        assert!(looks_like_sliver_mtls_cert(&sliver).is_some());
        let normal = build_cert(
            b"web01.corp.example",
            false,
            Some(b"\x2b\x06\x01\x05\x05\x07\x03\x01"),
            Some(b"Example Corp"),
        );
        assert_eq!(sliver_mtls_cert_profile(&normal).score, 1);
        assert!(looks_like_sliver_mtls_cert(&normal).is_none());
        assert_eq!(
            sliver_mtls_cert_profile(b"\x30\x10\xff\xffbroken").score,
            0
        );
    }

    #[test]
    fn meterpreter_packets_and_explain() {
        let data = modern_packet();
        let packets = iter_packets(&data, None, 4096, 1000);
        assert_eq!(packets.len(), 1);
        let packet = &packets[0];
        assert_eq!(packet.version, "modern");
        assert_eq!(packet.kind, "request");
        assert!(!packet.encrypted);
        assert_eq!(packet.command_hex(), "0x0000000a");
        let names: Vec<String> = packet.tlvs.iter().map(|tlv| tlv.name.clone()).collect();
        assert_eq!(names, vec!["COMMAND_ID", "REQUEST_ID", "STRING"]);
        assert!(packet
            .tlvs
            .iter()
            .any(|tlv| tlv.value == "C:\\windows\\system32"));
        let info = explain_packet(packet);
        assert_eq!(meterpreter_tlv_names(packet, &info), "COMMAND_ID,REQUEST_ID,STRING");
        assert_eq!(
            explain_to_string(&info),
            "version=modern，encryption=none，guid=000102030405060708090a0b0c0d0e0f，packet_type=0，kind=request，command_id=10，command_hex=0x0000000a，tlv_count=3，tlvs=['COMMAND_ID', 'REQUEST_ID', 'STRING']，decrypt_ok=True，offset=0，length=89"
        );

        let concatenated = [modern_packet(), modern_packet()].concat();
        let kinds: Vec<String> = iter_packets(&concatenated, None, 4096, 1000)
            .into_iter()
            .map(|item| item.kind)
            .collect();
        assert_eq!(kinds, vec!["request", "request"]);

        let key: Vec<u8> = (1u8..=32).collect();
        let encrypted = encrypted_packet(&key, 1);
        let without = iter_packets(&encrypted, None, 4096, 1000);
        assert_eq!(without.len(), 1);
        assert!(without[0].encrypted);
        assert!(without[0].tlvs.is_empty());
        assert_eq!(without[0].decrypt_reason, "未提供会话密钥，保留密文");
        let info = explain_packet(&without[0]);
        assert_eq!(
            explain_to_string(&info),
            "version=modern，encryption=AES-256-CBC，guid=000102030405060708090a0b0c0d0e0f，packet_type=1，kind=response，command_id=-，command_hex=-，tlv_count=0，decrypt_ok=False，decrypt_reason=未提供会话密钥，保留密文，offset=0，length=120"
        );
        let with = iter_packets(&encrypted, Some(&key), 4096, 1000);
        assert_eq!(with[0].command_hex(), "0x0000000a");
        assert!(with[0].tlvs.iter().any(|tlv| tlv.name == "STRING"));
        assert!(iter_packets(b"HTTP/1.1 200 OK".repeat(8).as_slice(), None, 4096, 1000).is_empty());
        assert!(looks_like_xor_meterpreter(&data));
        assert!(looks_like_xor_meterpreter(&encrypted));
        assert!(!looks_like_xor_meterpreter(b""));
        assert!(!looks_like_xor_meterpreter(&b"HTTP/1.1 200 OK".repeat(8)));
        assert_eq!(
            decrypt_packet_body(&encrypted, &without[0], &key).unwrap(),
            build_tlvs()
        );
        assert_eq!(
            decrypt_packet_body(&encrypted, &with[0], &key).unwrap(),
            build_tlvs()
        );
        assert!(decrypt_packet_body(&encrypted, &with[0], &[]).is_none());
    }

    #[test]
    fn sliver_decode_and_decrypt_helpers() {
        let body = hex::decode("666c61677b78317d").unwrap();
        let candidates = decode_body_candidates(&body, "/x?_=666c61677b78317d");
        let pairs: Vec<(String, String)> = candidates
            .iter()
            .map(|(data, name)| (name.clone(), hex::encode(data)))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("raw".to_string(), "666c61677b78317d".to_string()),
                ("base64".to_string(), "ebae9ceb5ebbedbefcdf5edd".to_string()),
                ("custom-base64".to_string(), "24924426026fbc2bf68a0bc6".to_string()),
                ("base32-sliver".to_string(), "631836098e705d0309c5".to_string()),
                ("base58".to_string(), "04a606b3e5678e23935c0680".to_string()),
            ]
        );

        let key: Vec<u8> = (0u8..32).collect();
        let envelope = {
            let mut out = vec![0x08, 42, 0x10, 1, 0x1a, 16];
            out.extend_from_slice(b"flag{v16_chacha}");
            out
        };
        let sealed = chacha20_poly1305_encrypt(&envelope, &key, &[0u8; 12], &[]);
        let mut signed = vec![b'S'; 74];
        signed.extend_from_slice(&sealed);
        let info = decrypt_session(&signed, &key).unwrap();
        assert_eq!(info.cipher, "chacha20-poly1305");
        assert!(info.signature_skipped);
        assert_eq!(info.plaintext, envelope);
        let parsed = parse_envelope(&info.plaintext).unwrap();
        assert_eq!(parsed.id, 42);
        assert_eq!(parsed.type_, 1);
        let summary = sliver_summary(&info.plaintext);
        assert_eq!(summary.flags, vec!["flag{v16_chacha}"]);

        let key16: Vec<u8> = (0u8..16).collect();
        let iv = [1u8; 12];
        let sealed_gcm = aes_gcm_encrypt(b"flag{legacy_aes_gcm}", &key16, &iv, &[], 16);
        let mut blob = iv.to_vec();
        blob.extend_from_slice(&sealed_gcm);
        let info = decrypt_session(&blob, &key16).unwrap();
        assert_eq!(info.cipher, "aes-gcm");
        assert!(!info.signature_skipped);
        assert_eq!(info.plaintext, b"flag{legacy_aes_gcm}");
    }

    #[test]
    fn sliver_key_exchange_classification() {
        let mut age = (0u8..32).collect::<Vec<u8>>();
        age.extend_from_slice(b"age-encryption.org/v1\n");
        age.extend_from_slice(b"-> X25519 ");
        age.extend_from_slice(&[b'A'; 43]);
        age.push(b'\n');
        age.extend_from_slice(&[b'B'; 43]);
        age.extend_from_slice(b"\n--- MAC\n");
        let info = classify_key_exchange(&age, "/login/signin.html").unwrap();
        assert_eq!(info.version, "v1.6");
        assert_eq!(info.kind, "age-x25519");
        assert_eq!(info.confidence, 92);
        assert_eq!(
            info.details,
            vec!["pubkey-hash: 32 bytes", "age-marker: full-after-hash"]
        );
        let full = classify_key_exchange(b"age-encryption.org/v1\nrest", "").unwrap();
        assert_eq!(full.confidence, 95);
        assert_eq!(full.details, vec!["age-marker: full"]);
        assert!(classify_key_exchange(b"short", "").is_none());
    }

    #[test]
    fn sliver_summary_includes_tlv_pairs() {
        let tlv = b"\x01\x03abc\x02\x03def";
        let summary = sliver_summary(tlv);
        assert!(summary.tlv_like);
        assert_eq!(summary.tlv.len(), 2);
        assert_eq!(summary.tlv[0], SliverTlv { tag: 1, len: 3 });
        assert_eq!(summary.tlv[1], SliverTlv { tag: 2, len: 3 });

        let envelope = b"\x08\x2a\x10\x07";
        let summary = sliver_summary(envelope);
        assert!(!summary.tlv_like);
        assert!(summary.tlv.is_empty());

        let mut many = Vec::new();
        for index in 0..20u8 {
            many.extend_from_slice(&[index + 1, 1, b'x']);
        }
        let summary = sliver_summary(&many);
        assert!(summary.tlv_like);
        assert_eq!(summary.tlv.len(), 16);
        assert_eq!(summary.tlv[15].tag, 16);
    }

    #[test]
    fn meterpreter_stage_uri_skips_leading_multibyte_char() {
        let info = meterpreter_stage_uri("é/xaT").unwrap();
        assert_eq!(info.checksum, Some(92));
        assert_eq!(info.arch, "x86");
        let info = meterpreter_stage_uri("中/xaU").unwrap();
        assert_eq!(info.checksum, Some(93));
        assert_eq!(info.arch, "x64");
    }

    #[test]
    fn sliver_aesgcm_decrypt_helper_matches_python() {
        let key: Vec<u8> = (0..32u8).collect();
        let iv = [7u8; 12];
        let sealed = aes_gcm_encrypt(b"flag{sliver_http}", &key, &iv, &[], 16);
        let mut blob = iv.to_vec();
        blob.extend_from_slice(&sealed);
        assert_eq!(
            sliver_aesgcm_decrypt(&blob, &key),
            Some(b"flag{sliver_http}".to_vec())
        );
        assert!(sliver_aesgcm_decrypt(&blob, &[0u8; 32]).is_none());
        assert!(sliver_aesgcm_decrypt(&blob[..20], &key).is_none());
    }
}
