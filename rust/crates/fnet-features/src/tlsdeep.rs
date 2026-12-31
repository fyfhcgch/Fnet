//! TLS helpers that do not depend on Wireshark: PEM/DER, keylog and QUIC.
//!
//! Port of ``fnet/utils/tlsdeep.py`` (plus the QUIC Initial helpers shared
//! with ``fnet/utils/quicinit.py``).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use aes_gcm::aead::{Aead, KeyInit as AeadKeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use regex::Regex;

use crate::crypto_w1f as crypto;

const OID_RSA: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];

pub const KEYLOG_LABELS: &[&str] = &[
    "CLIENT_RANDOM",
    "RSA",
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EARLY_EXPORTER_SECRET",
    "EXPORTER_SECRET",
    "RESUMPTION_MASTER_SECRET",
    "CLIENT_EARLY_TRAFFIC_SECRET",
];

// ---------------------------------------------------------------------------
// PEM / DER
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct PemBlock {
    pub label: String,
    pub der: Vec<u8>,
    pub headers: Vec<(String, String)>,
    pub encrypted: bool,
}

impl PemBlock {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

fn pem_header_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([A-Za-z-]+):\s*(.*)$").expect("valid regex"))
}

pub fn pem_blocks(text: &str) -> Vec<PemBlock> {
    let mut blocks = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = text[cursor..].find("-----BEGIN ") {
        let begin = cursor + rel;
        let label_start = begin + "-----BEGIN ".len();
        let Some(rel_end) = text[label_start..].find("-----") else {
            break;
        };
        let label_end = label_start + rel_end;
        let label = text[label_start..label_end].trim().to_string();
        if label.is_empty()
            || !label
                .chars()
                .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == ' ')
        {
            cursor = label_end + 5;
            continue;
        }
        let after_label = label_end + 5;
        let rest = &text[after_label..];
        let body_start = if rest.starts_with("\r\n") {
            after_label + 2
        } else if rest.starts_with('\n') {
            after_label + 1
        } else {
            cursor = after_label;
            continue;
        };
        let end_marker = format!("-----END {label}-----");
        let Some(rel_stop) = text[body_start..].find(&end_marker) else {
            break;
        };
        let body = &text[body_start..body_start + rel_stop];
        cursor = body_start + rel_stop + end_marker.len();
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in body.lines() {
            if let Some(caps) = pem_header_re().captures(line) {
                headers.push((
                    caps.get(1).unwrap().as_str().to_string(),
                    caps.get(2).unwrap().as_str().to_string(),
                ));
            }
        }
        let cleaned: Vec<u8> = body
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        let Some(der) = crypto::tolerant_base64_decode(&cleaned) else {
            continue;
        };
        let encrypted = label == "ENCRYPTED PRIVATE KEY"
            || headers.iter().any(|(key, value)| {
                key == "Proc-Type" && value.to_uppercase().ends_with("ENCRYPTED")
            })
            || headers.iter().any(|(key, _)| key == "DEK-Info");
        blocks.push(PemBlock {
            label,
            der,
            headers,
            encrypted,
        });
    }
    blocks
}

pub fn is_encrypted_pem(text: &str) -> bool {
    pem_blocks(text).iter().any(|block| block.encrypted)
}

fn read_length(data: &[u8], offset: usize) -> Result<(usize, usize), ()> {
    if offset >= data.len() {
        return Err(());
    }
    let first = data[offset];
    let mut offset = offset + 1;
    if first < 0x80 {
        return Ok((first as usize, offset));
    }
    let count = (first & 0x7F) as usize;
    if count == 0 || offset + count > data.len() {
        return Err(());
    }
    let mut length: usize = 0;
    for &byte in &data[offset..offset + count] {
        length = (length << 8) | byte as usize;
    }
    offset += count;
    Ok((length, offset))
}

fn tlv(data: &[u8], offset: usize) -> Result<(u8, Vec<u8>, usize), ()> {
    if offset >= data.len() {
        return Err(());
    }
    let tag = data[offset];
    let (length, start) = read_length(data, offset + 1)?;
    let end = start + length;
    if end > data.len() {
        return Err(());
    }
    Ok((tag, data[start..end].to_vec(), end))
}

fn children(content: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, ()> {
    let mut items = Vec::new();
    let mut offset = 0usize;
    while offset < content.len() {
        let (tag, value, next) = tlv(content, offset)?;
        items.push((tag, value));
        offset = next;
    }
    Ok(items)
}

fn der_length(length: usize) -> Vec<u8> {
    if length < 0x80 {
        return vec![length as u8];
    }
    let mut raw = Vec::new();
    let mut value = length;
    while value > 0 {
        raw.insert(0, (value & 0xFF) as u8);
        value >>= 8;
    }
    let mut out = vec![0x80 | raw.len() as u8];
    out.extend_from_slice(&raw);
    out
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_length(content.len()));
    out.extend_from_slice(content);
    out
}

fn find_oid_value(content: &[u8], oid: &[u8], depth: usize) -> Option<Vec<u8>> {
    if depth > 64 {
        return None;
    }
    let items = children(content).ok()?;
    for (index, (tag, value)) in items.iter().enumerate() {
        if *tag == 0x06 && value.as_slice() == oid && index + 1 < items.len() {
            return Some(items[index + 1].1.clone());
        }
        if (*tag & 0x20) != 0 || matches!(*tag, 0x30 | 0x31 | 0xA0 | 0xA1 | 0xA2 | 0xA3) {
            if let Some(found) = find_oid_value(value, oid, depth + 1) {
                return Some(found);
            }
        }
    }
    None
}

fn name_text(content: &[u8]) -> String {
    match find_oid_value(content, OID_CN, 0) {
        Some(raw) => String::from_utf8_lossy(&raw).to_string(),
        None => String::new(),
    }
}

fn asn1_time(tag: u8, value: &[u8]) -> String {
    let text = String::from_utf8_lossy(value).to_string();
    let chars: Vec<char> = text.chars().collect();
    if tag == 0x17 && chars.len() >= 10 {
        let mut year: i32 = chars[..2].iter().collect::<String>().parse().unwrap_or(0);
        year += if year < 50 { 2000 } else { 1900 };
        return format!(
            "{:04}-{}-{}",
            year,
            chars[2..4].iter().collect::<String>(),
            chars[4..6].iter().collect::<String>()
        );
    }
    if tag == 0x18 && chars.len() >= 8 {
        return format!(
            "{}-{}-{}",
            chars[..4].iter().collect::<String>(),
            chars[4..6].iter().collect::<String>(),
            chars[6..8].iter().collect::<String>()
        );
    }
    chars.into_iter().take(20).collect()
}

fn san_names(content: &[u8]) -> Vec<String> {
    let Ok((mut tag, mut inner, _)) = tlv(content, 0) else {
        return Vec::new();
    };
    if tag == 0x04 {
        let Ok((next_tag, next_inner, _)) = tlv(&inner, 0) else {
            return Vec::new();
        };
        tag = next_tag;
        inner = next_inner;
    }
    if tag != 0x30 {
        return Vec::new();
    }
    let Ok(items) = children(&inner) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for (gtag, gvalue) in items {
        if gtag == 0x82 {
            names.push(String::from_utf8_lossy(&gvalue).to_string());
        } else if gtag == 0x87 && (gvalue.len() == 4 || gvalue.len() == 16) {
            if gvalue.len() == 4 {
                let addr = Ipv4Addr::new(gvalue[0], gvalue[1], gvalue[2], gvalue[3]);
                names.push(addr.to_string());
            } else {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&gvalue);
                names.push(Ipv6Addr::from(arr).to_string());
            }
        }
    }
    names
}

pub fn certificate_spki(der_bytes: &[u8]) -> Option<Vec<u8>> {
    let (_tag, body, _) = tlv(der_bytes, 0).ok()?;
    let (_tag, tbs, _) = tlv(&body, 0).ok()?;
    let items = children(&tbs).ok()?;
    let index = if items.first().map(|(tag, _)| *tag == 0xA0).unwrap_or(false) {
        1
    } else {
        0
    };
    if items.len() < index + 6 {
        return None;
    }
    let (tag, value) = &items[index + 5];
    if *tag != 0x30 {
        return None;
    }
    Some(der(*tag, value))
}

#[derive(Debug, Clone, Default)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub san: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub serial: String,
    pub spki: Vec<u8>,
}

fn certificate_info_inner(der_bytes: &[u8]) -> Result<CertInfo, ()> {
    let mut info = CertInfo::default();
    let (_tag, body, _) = tlv(der_bytes, 0)?;
    let (_tag, tbs, _) = tlv(&body, 0)?;
    let items = children(&tbs)?;
    let index = if items.first().map(|(tag, _)| *tag == 0xA0).unwrap_or(false) {
        1
    } else {
        0
    };
    if items.len() < index + 5 {
        return Ok(info);
    }
    let serial = &items[index].1;
    info.serial = hex::encode_upper(serial);
    let issuer = &items[index + 2].1;
    let validity = &items[index + 3].1;
    let subject = &items[index + 4].1;
    info.subject = name_text(subject);
    info.issuer = name_text(issuer);
    if let Ok(times) = children(validity) {
        if times.len() >= 2 {
            info.not_before = asn1_time(times[0].0, &times[0].1);
            info.not_after = asn1_time(times[1].0, &times[1].1);
        }
    }
    if let Some(san) = find_oid_value(&tbs, OID_SAN, 0) {
        if !san.is_empty() {
            info.san = san_names(&san);
        }
    }
    if let Some(spki) = certificate_spki(der_bytes) {
        info.spki = spki;
    }
    Ok(info)
}

pub fn certificate_info(der_bytes: &[u8]) -> CertInfo {
    certificate_info_inner(der_bytes).unwrap_or_default()
}

fn rsa_spki(der_bytes: &[u8]) -> Option<Vec<u8>> {
    let (_tag, body, _) = tlv(der_bytes, 0).ok()?;
    let items = children(&body).ok()?;
    if items.len() < 3 {
        return None;
    }
    let modulus = &items[1].1;
    let exponent = &items[2].1;
    let mut public = der(0x02, modulus);
    public.extend_from_slice(&der(0x02, exponent));
    let mut alg_content = OID_RSA.to_vec();
    alg_content.extend_from_slice(&[0x05, 0x00]);
    let algorithm = der(0x30, &alg_content);
    let mut bit_content = vec![0x00];
    bit_content.extend_from_slice(&der(0x30, &public));
    let mut spki_content = algorithm;
    spki_content.extend_from_slice(&der(0x03, &bit_content));
    Some(der(0x30, &spki_content))
}

pub fn private_key_spki_from_pem(text: &str) -> Option<Vec<u8>> {
    for block in pem_blocks(text) {
        if block.encrypted {
            continue;
        }
        if block.label == "RSA PRIVATE KEY" {
            if let Some(spki) = rsa_spki(&block.der) {
                return Some(spki);
            }
        }
        if block.label == "PRIVATE KEY" {
            let Ok((_tag, body, _)) = tlv(&block.der, 0) else {
                continue;
            };
            let Ok(items) = children(&body) else {
                continue;
            };
            if items.len() >= 3 && (items[0].1 == b"\x00" || items[0].1 == b"\x01") {
                let inner = &items[2].1;
                if inner.starts_with(b"\x30") {
                    if let Some(spki) = rsa_spki(inner) {
                        return Some(spki);
                    }
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Private keys via openssl
// ---------------------------------------------------------------------------

pub fn openssl_path() -> Option<String> {
    fnet_core::tshark::find_tool("openssl", "")
}

fn rsa_support_cache() -> &'static Mutex<HashMap<String, bool>> {
    static CACHE: OnceLock<Mutex<HashMap<String, bool>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn rsa_keylist_supported(tshark_path: &str) -> bool {
    if tshark_path.is_empty() {
        return false;
    }
    if let Some(value) = rsa_support_cache().lock().unwrap().get(tshark_path).copied() {
        return value;
    }
    let cmd = vec![
        tshark_path.to_string(),
        "-G".to_string(),
        "currentprefs".to_string(),
    ];
    let (code, out) = fnet_core::tshark::run(&cmd, 60, None, None, false, None);
    let supported = code == 0 && out.contains("tls.keys_list");
    rsa_support_cache()
        .lock()
        .unwrap()
        .insert(tshark_path.to_string(), supported);
    supported
}

pub fn encrypt_marker(path: &Path) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    let head: String = String::from_utf8_lossy(&bytes).chars().take(8000).collect();
    is_encrypted_pem(&head)
}

pub fn decrypt_private_key(
    path: &Path,
    passphrase: &str,
    destination: Option<&Path>,
    openssl: Option<&str>,
) -> (Option<PathBuf>, String) {
    let source = path.to_path_buf();
    if !encrypt_marker(&source) {
        return (Some(source), String::new());
    }
    if passphrase.is_empty() {
        return (
            None,
            "私钥已加密，需要通过 tls_key_passphrase 或配置提供口令".to_string(),
        );
    }
    let tool = match openssl {
        Some(value) if !value.is_empty() => Some(value.to_string()),
        _ => openssl_path(),
    };
    let Some(tool) = tool else {
        return (
            None,
            "私钥已加密且未找到 openssl，无法解密（可安装 openssl 或提供明文私钥）".to_string(),
        );
    };
    let target = match destination {
        Some(value) => value.to_path_buf(),
        None => source.with_extension("decrypted.pem"),
    };
    if target.is_file() && fs::metadata(&target).map(|m| m.len() > 0).unwrap_or(false) {
        let name = target
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        return (Some(target), format!("使用已解密的私钥 {name}"));
    }
    if let Some(parent) = target.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut env = HashMap::new();
    env.insert("FNET_TLS_KEY_PASS".to_string(), passphrase.to_string());
    let cmd = vec![
        tool,
        "pkey".to_string(),
        "-in".to_string(),
        source.to_string_lossy().to_string(),
        "-passin".to_string(),
        "env:FNET_TLS_KEY_PASS".to_string(),
        "-out".to_string(),
        target.to_string_lossy().to_string(),
    ];
    let (code, out) = fnet_core::tshark::run(&cmd, 60, None, None, false, Some(&env));
    if code != 0
        || !target.is_file()
        || fs::metadata(&target).map(|m| m.len()).unwrap_or(0) == 0
    {
        let _ = fs::remove_file(&target);
        let trimmed = out.trim();
        let hint = if trimmed.is_empty() {
            format!("退出码 {code}")
        } else {
            trimmed
                .lines()
                .last()
                .unwrap_or("")
                .to_string()
        };
        let hint: String = hint.chars().take(240).collect();
        return (
            None,
            format!("私钥口令错误或格式不支持: {hint}"),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o600));
    }
    let name = source
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    (
        Some(target),
        format!("已解密私钥 {name}（口令仅通过环境变量传递）"),
    )
}

pub fn spki_from_private_key(
    path: &Path,
    passphrase: &str,
    openssl: Option<&str>,
) -> Option<Vec<u8>> {
    let Ok(bytes) = fs::read(path) else {
        return None;
    };
    let text = String::from_utf8_lossy(&bytes).to_string();
    if !is_encrypted_pem(&text) {
        if let Some(spki) = private_key_spki_from_pem(&text) {
            return Some(spki);
        }
    }
    let tool = match openssl {
        Some(value) if !value.is_empty() => Some(value.to_string()),
        _ => openssl_path(),
    }?;
    let tmp = tempfile::tempdir().ok()?;
    let target = tmp.path().join("key.der");
    let mut env = HashMap::new();
    let mut cmd = vec![
        tool,
        "pkey".to_string(),
        "-in".to_string(),
        path.to_string_lossy().to_string(),
        "-pubout".to_string(),
        "-outform".to_string(),
        "DER".to_string(),
        "-out".to_string(),
        target.to_string_lossy().to_string(),
    ];
    if !passphrase.is_empty() {
        env.insert("FNET_TLS_KEY_PASS".to_string(), passphrase.to_string());
        cmd.push("-passin".to_string());
        cmd.push("env:FNET_TLS_KEY_PASS".to_string());
    }
    let env_ref = if passphrase.is_empty() { None } else { Some(&env) };
    let (code, _out) = fnet_core::tshark::run(&cmd, 30, None, None, false, env_ref);
    if code != 0 || !target.is_file() {
        return None;
    }
    fs::read(&target).ok()
}

pub fn key_fingerprint(spki: Option<&[u8]>) -> String {
    let Some(spki) = spki.filter(|value| !value.is_empty()) else {
        return String::new();
    };
    hex::encode(crypto::digest_sha256(spki))
        .chars()
        .take(16)
        .collect()
}

// ---------------------------------------------------------------------------
// Keylog coverage and TLS 1.3 KeyUpdate
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct KeylogEntries {
    pub lines: usize,
    pub labels: BTreeMap<String, usize>,
    pub randoms: Vec<String>,
}

pub fn keylog_entries(paths: &[PathBuf]) -> KeylogEntries {
    let mut labels: BTreeMap<String, usize> = BTreeMap::new();
    let mut randoms: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut lines = 0usize;
    for path in paths {
        let Ok(bytes) = fs::read(path) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes).to_string();
        for line in text.lines() {
            let stripped = line.trim();
            let parts: Vec<&str> = stripped.split_whitespace().collect();
            if parts.len() < 2 || !KEYLOG_LABELS.contains(&parts[0]) {
                continue;
            }
            if seen.iter().any(|item| item == stripped) {
                continue;
            }
            seen.push(stripped.to_string());
            *labels.entry(parts[0].to_string()).or_insert(0) += 1;
            lines += 1;
            let random = parts[1].to_lowercase();
            if !randoms.contains(&random) {
                randoms.push(random);
            }
        }
    }
    KeylogEntries {
        lines,
        labels,
        randoms,
    }
}

#[derive(Debug, Clone, Default)]
pub struct KeylogCoverage {
    pub total: usize,
    pub covered: usize,
    pub missing: Vec<String>,
    pub percent: f64,
}

pub fn keylog_coverage(entries: &KeylogEntries, client_randoms: &[String]) -> KeylogCoverage {
    let have: Vec<String> = entries.randoms.iter().map(|r| r.to_lowercase()).collect();
    let wanted: Vec<String> = client_randoms
        .iter()
        .filter(|item| !item.is_empty())
        .map(|item| item.to_lowercase())
        .collect();
    let mut covered = 0usize;
    let mut missing = Vec::new();
    for item in &wanted {
        if have.contains(item) {
            covered += 1;
        } else {
            missing.push(item.clone());
        }
    }
    let total = wanted.len();
    let percent = if total > 0 {
        100.0 * covered as f64 / total as f64
    } else {
        0.0
    };
    KeylogCoverage {
        total,
        covered,
        missing,
        percent,
    }
}

#[derive(Debug, Clone, Default)]
pub struct KeyUpdate {
    pub endpoint: String,
    pub frames: Vec<String>,
    pub count: usize,
}

pub fn key_update_rows(rows: &[Vec<String>]) -> Vec<KeyUpdate> {
    let mut grouped: Vec<KeyUpdate> = Vec::new();
    for raw in rows {
        let mut row: Vec<String> = raw.iter().take(5).cloned().collect();
        while row.len() < 5 {
            row.push(String::new());
        }
        if row.iter().all(|value| value.trim().is_empty()) {
            continue;
        }
        let (frame, src, sport, dst, dport) = (
            row[0].clone(),
            row[1].clone(),
            row[2].clone(),
            row[3].clone(),
            row[4].clone(),
        );
        let endpoint = format!("{src}:{sport} -> {dst}:{dport}");
        let index = match grouped.iter().position(|item| item.endpoint == endpoint) {
            Some(index) => index,
            None => {
                grouped.push(KeyUpdate {
                    endpoint: endpoint.clone(),
                    frames: Vec::new(),
                    count: 0,
                });
                grouped.len() - 1
            }
        };
        let item = &mut grouped[index];
        item.count += 1;
        if !frame.is_empty() && !item.frames.contains(&frame) {
            item.frames.push(frame);
        }
    }
    grouped
}

// ---------------------------------------------------------------------------
// QUIC
// ---------------------------------------------------------------------------

pub const QUIC_VERSIONS: &[(u32, &str)] = &[
    (0x00000001, "QUIC v1 (RFC 9000)"),
    (0x6B3343CF, "QUIC v2 (RFC 9369)"),
    (0x709A50C4, "QUIC v2 draft"),
    (0xFF00001D, "draft-29"),
    (0xFF00001C, "draft-28"),
    (0xFF00001B, "draft-27"),
    (0xFF00001A, "draft-26"),
    (0xFF000019, "draft-25"),
    (0xFF000018, "draft-24"),
    (0xFF000017, "draft-23"),
    (0xFF000016, "draft-22"),
    (0xFF000015, "draft-21"),
    (0x51303530, "QUIC v2 (draft-00)"),
    (0x00000000, "version negotiation"),
];

pub const QUIC_V2_VERSIONS: &[u32] = &[0x6B3343CF, 0x709A50C4];

fn packet_types_table(v2: bool) -> &'static [(&'static str, &'static str)] {
    if v2 {
        &[("0", "Retry"), ("1", "Initial"), ("2", "Handshake"), ("3", "0-RTT")]
    } else {
        &[
            ("0", "Initial"),
            ("1", "0-RTT"),
            ("2", "Handshake"),
            ("3", "Retry"),
            ("4", "1-RTT"),
            ("5", "Version Negotiation"),
            ("6", "Stateless Reset"),
        ]
    }
}

fn parse_version_number(value: &str) -> Option<u32> {
    let text = value.trim().to_lowercase();
    if text.is_empty() {
        return None;
    }
    if let Some(rest) = text.strip_prefix("0x") {
        return u32::from_str_radix(rest, 16).ok();
    }
    text.parse::<u32>().ok()
}

pub fn quic_version_name_num(number: u32) -> String {
    for (value, name) in QUIC_VERSIONS {
        if *value == number {
            return format!("{name} (0x{number:08x})");
        }
    }
    format!("0x{number:08x}")
}

pub fn quic_version_name(value: &str) -> String {
    let text = value.trim().to_lowercase();
    if text.is_empty() {
        return String::new();
    }
    match parse_version_number(&text) {
        Some(number) => quic_version_name_num(number),
        None => value.to_string(),
    }
}

fn is_quic_v2(value: &str) -> bool {
    match parse_version_number(value) {
        Some(number) => QUIC_V2_VERSIONS.contains(&number),
        None => false,
    }
}

pub fn packet_type_name(value: &str, version: Option<&str>) -> String {
    let mut text = value.trim().to_lowercase();
    if text.starts_with("0x") {
        if let Ok(number) = u32::from_str_radix(&text[2..], 16) {
            text = number.to_string();
        } else {
            return value.to_string();
        }
    }
    let table = packet_types_table(version.map(is_quic_v2).unwrap_or(false));
    for (key, name) in table {
        if *key == text {
            return (*name).to_string();
        }
    }
    for (key, name) in packet_types_table(false) {
        if *key == text {
            return (*name).to_string();
        }
    }
    value.to_string()
}

fn split_list(value: &str) -> Vec<String> {
    value
        .replace(',', " ")
        .split_whitespace()
        .map(|part| part.to_string())
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct QuicConnection {
    pub id: String,
    pub frames: usize,
    pub bytes: i64,
    pub versions: Vec<String>,
    pub packet_types: Vec<(String, usize)>,
    pub sni: Vec<String>,
    pub alpn: Vec<String>,
    pub client: String,
    pub server: String,
    pub first: String,
    pub last: String,
    pub frames_list: Vec<String>,
}

impl QuicConnection {
    fn inc_packet_type(&mut self, name: &str) {
        if let Some((_, count)) = self.packet_types.iter_mut().find(|(key, _)| key == name) {
            *count += 1;
        } else {
            self.packet_types.push((name.to_string(), 1));
        }
    }
}

pub fn quic_connections(rows: &[Vec<String>], limit: usize) -> Vec<QuicConnection> {
    let mut connections: Vec<QuicConnection> = Vec::new();
    let mut index_by_key: HashMap<String, usize> = HashMap::new();
    for raw in rows {
        let mut row: Vec<String> = raw.clone();
        if row.len() == 14 {
            row.insert(10, String::new());
        } else if row.len() < 14 {
            while row.len() < 14 {
                row.push(String::new());
            }
            row.insert(10, String::new());
        }
        let values: Vec<String> = row.iter().take(15).cloned().collect();
        if values.iter().all(|value| value.trim().is_empty()) {
            continue;
        }
        let (frame, stamp, src, sport, dst, dport, version, dcid, _scid, ptype, ptype_v2, sni, alpn, conn, length) = (
            values[0].clone(),
            values[1].clone(),
            values[2].clone(),
            values[3].clone(),
            values[4].clone(),
            values[5].clone(),
            values[6].clone(),
            values[7].clone(),
            values[8].clone(),
            values[9].clone(),
            values[10].clone(),
            values[11].clone(),
            values[12].clone(),
            values[13].clone(),
            values[14].clone(),
        );
        let key = if !conn.is_empty() {
            conn
        } else if !dcid.is_empty() {
            dcid
        } else {
            format!("{src}:{sport}-{dst}:{dport}")
        };
        let index = match index_by_key.get(&key).copied() {
            Some(index) => index,
            None => {
                connections.push(QuicConnection {
                    id: key.clone(),
                    frames: 0,
                    bytes: 0,
                    versions: Vec::new(),
                    packet_types: Vec::new(),
                    sni: Vec::new(),
                    alpn: Vec::new(),
                    client: String::new(),
                    server: String::new(),
                    first: stamp.clone(),
                    last: stamp.clone(),
                    frames_list: Vec::new(),
                });
                let idx = connections.len() - 1;
                index_by_key.insert(key, idx);
                idx
            }
        };
        let item = &mut connections[index];
        item.frames += 1;
        if let Ok(value) = length.trim().parse::<f64>() {
            item.bytes += value as i64;
        }
        if item.frames_list.len() < 12 {
            item.frames_list.push(frame);
        }
        if !stamp.is_empty() {
            item.last = stamp.clone();
            if item.first.is_empty() {
                item.first = stamp;
            }
        }
        if item.client.is_empty() {
            item.client = format!("{src}:{sport}");
            item.server = format!("{dst}:{dport}");
        }
        for (value, bucket) in [
            (version.clone(), 0usize),
            (sni.clone(), 1usize),
            (alpn.clone(), 2usize),
        ] {
            for part in split_list(&value) {
                let target = match bucket {
                    0 => &mut item.versions,
                    1 => &mut item.sni,
                    _ => &mut item.alpn,
                };
                if !target.contains(&part) {
                    target.push(part);
                }
            }
        }
        let mut type_value = ptype;
        if !ptype_v2.is_empty() && (is_quic_v2(&version) || type_value.is_empty()) {
            type_value = ptype_v2;
        }
        for part in split_list(&type_value) {
            let name = packet_type_name(&part, Some(&version));
            item.inc_packet_type(&name);
        }
    }
    connections.sort_by(|a, b| b.frames.cmp(&a.frames));
    connections.truncate(limit);
    connections
}

// ---------------------------------------------------------------------------
// QUIC Initial packets without a keylog (RFC 8446 §7.1, RFC 9001 §5.2/§5.4)
// ---------------------------------------------------------------------------

pub const QUIC_INITIAL_SALTS: &[(u32, &str)] = &[
    (0x00000001, "38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
    (0x6B3343CF, "0dede3def700a6db819381be6e269dcbf9bd2ed9"),
    (0x709A50C4, "0dede3def700a6db819381be6e269dcbf9bd2ed9"),
    (0xFF00001D, "afbfec289943d24c9a5e5fee14bd0efa5dfab56f"),
];

fn quic_initial_salt(version: u32) -> Option<Vec<u8>> {
    QUIC_INITIAL_SALTS
        .iter()
        .find(|(value, _)| *value == version)
        .and_then(|(_, hex_text)| hex::decode(hex_text).ok())
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    crypto::hmac_sha256(salt, ikm)
}

fn hkdf_expand(secret: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut block: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < length {
        let mut input = block.clone();
        input.extend_from_slice(info);
        input.push(counter);
        block = crypto::hmac_sha256(secret, &input);
        out.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    out.truncate(length);
    out
}

fn hkdf_expand_label(secret: &[u8], label: &[u8], length: usize, context: &[u8]) -> Vec<u8> {
    let mut info: Vec<u8> = Vec::new();
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push(label.len() as u8);
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(secret, &info, length)
}

fn quic_varint(data: &[u8], offset: usize) -> Option<(u64, usize)> {
    if offset >= data.len() {
        return None;
    }
    let first = data[offset];
    let length = 1usize << (first >> 6);
    if offset + length > data.len() {
        return None;
    }
    let mut value = (first & 0x3F) as u64;
    for index in 1..length {
        value = (value << 8) | data[offset + index] as u64;
    }
    Some((value, offset + length))
}

fn unprotect_quic_initial(
    packet: &[u8],
    pn_offset: usize,
    key: &[u8],
    iv: &[u8],
    hp: &[u8],
) -> Option<Vec<u8>> {
    if pn_offset + 4 + 16 > packet.len() {
        return None;
    }
    let sample = &packet[pn_offset + 4..pn_offset + 20];
    let mask = crypto::aes_encrypt_block(sample, hp).ok()?;
    let first = packet[0] ^ (mask[0] & 0x0F);
    let pn_len = ((first & 0x03) + 1) as usize;
    if pn_offset + pn_len + 16 > packet.len() {
        return None;
    }
    let mut pn_raw = Vec::with_capacity(pn_len);
    for index in 0..pn_len {
        pn_raw.push(packet[pn_offset + index] ^ mask[1 + index]);
    }
    let mut pn: u64 = 0;
    for &byte in &pn_raw {
        pn = (pn << 8) | byte as u64;
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv[..12.min(iv.len())]);
    let pn_bytes = pn.to_be_bytes();
    for index in 0..12 {
        let pn_byte = if index >= 4 { pn_bytes[index - 4] } else { 0 };
        nonce[index] ^= pn_byte;
    }
    let mut aad = Vec::with_capacity(1 + (pn_offset - 1) + pn_len);
    aad.push(first);
    aad.extend_from_slice(&packet[1..pn_offset]);
    aad.extend_from_slice(&pn_raw);
    let cipher = Aes128Gcm::new_from_slice(key).ok()?;
    let nonce_ga = Nonce::from_slice(&nonce);
    let ciphertext = &packet[pn_offset + pn_len..];
    let plain = cipher
        .decrypt(nonce_ga, Payload { msg: ciphertext, aad: &aad })
        .ok()?;
    Some(plain)
}

fn quic_crypto_frames(plain: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut chunks = Vec::new();
    let mut pos = 0usize;
    while pos < plain.len() {
        let Some((frame_type, next)) = quic_varint(plain, pos) else {
            return chunks;
        };
        pos = next;
        match frame_type {
            0x00 | 0x01 => continue,
            0x02 | 0x03 => {
                let Some((_, next)) = quic_varint(plain, pos) else {
                    return chunks;
                };
                pos = next;
                let Some((_, next)) = quic_varint(plain, pos) else {
                    return chunks;
                };
                pos = next;
                let Some((count, next)) = quic_varint(plain, pos) else {
                    return chunks;
                };
                pos = next;
                for _ in 0..count.min(64) {
                    let Some((_, next)) = quic_varint(plain, pos) else {
                        return chunks;
                    };
                    pos = next;
                    let Some((_, next)) = quic_varint(plain, pos) else {
                        return chunks;
                    };
                    pos = next;
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        let Some((_, next)) = quic_varint(plain, pos) else {
                            return chunks;
                        };
                        pos = next;
                    }
                }
                continue;
            }
            0x06 => {
                let Some((offset, next)) = quic_varint(plain, pos) else {
                    return chunks;
                };
                pos = next;
                let Some((length, next)) = quic_varint(plain, pos) else {
                    return chunks;
                };
                pos = next;
                let length = length as usize;
                if pos + length > plain.len() {
                    break;
                }
                chunks.push((offset, plain[pos..pos + length].to_vec()));
                pos += length;
                continue;
            }
            _ => break,
        }
    }
    chunks
}

#[derive(Debug, Clone)]
pub struct QuicInitialCrypto {
    pub version: u32,
    pub dcid: String,
    pub scid: String,
    pub crypto: Vec<(u64, Vec<u8>)>,
}

pub fn quic_initial_crypto(packet: &[u8]) -> Option<QuicInitialCrypto> {
    if packet.len() < 6 || packet[0] & 0x80 == 0 || packet[0] & 0x40 == 0 {
        return None;
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    if version == 0 {
        return None;
    }
    let salt = quic_initial_salt(version)?;
    let initial_type = if QUIC_V2_VERSIONS.contains(&version) {
        1u8
    } else {
        0u8
    };
    if ((packet[0] >> 4) & 0x03) != initial_type {
        return None;
    }
    let mut offset = 5usize;
    let dcid_len = *packet.get(offset)? as usize;
    offset += 1;
    if offset + dcid_len > packet.len() {
        return None;
    }
    let dcid = packet[offset..offset + dcid_len].to_vec();
    offset += dcid_len;
    let scid_len = *packet.get(offset)? as usize;
    offset += 1;
    if offset + scid_len > packet.len() {
        return None;
    }
    let scid = packet[offset..offset + scid_len].to_vec();
    offset += scid_len;
    let (token_len, next) = quic_varint(packet, offset)?;
    offset = next + token_len as usize;
    if offset > packet.len() {
        return None;
    }
    let (payload_len, next) = quic_varint(packet, offset)?;
    let pn_offset = next;
    if pn_offset + 21 > packet.len() {
        return None;
    }
    let end = (pn_offset as u64 + payload_len).min(packet.len() as u64) as usize;
    let initial_secret = hkdf_extract(&salt, &dcid);
    let v2 = QUIC_V2_VERSIONS.contains(&version);
    let variants: &[(&str, &str)] = if v2 {
        &[("tls13quicv2 ", "quic"), ("tls13 ", "quicv2")]
    } else {
        &[("tls13 ", "quic")]
    };
    for (label_prefix, key_prefix) in variants {
        for role in ["client", "server"] {
            let secret_label = format!("{label_prefix}{role} in");
            let secret = hkdf_expand_label(&initial_secret, secret_label.as_bytes(), 32, &[]);
            let key_label = format!("{label_prefix}{key_prefix} key");
            let iv_label = format!("{label_prefix}{key_prefix} iv");
            let hp_label = format!("{label_prefix}{key_prefix} hp");
            let key = hkdf_expand_label(&secret, key_label.as_bytes(), 16, &[]);
            let iv = hkdf_expand_label(&secret, iv_label.as_bytes(), 12, &[]);
            let hp = hkdf_expand_label(&secret, hp_label.as_bytes(), 16, &[]);
            if let Some(plain) = unprotect_quic_initial(&packet[..end], pn_offset, &key, &iv, &hp) {
                return Some(QuicInitialCrypto {
                    version,
                    dcid: hex::encode(&dcid),
                    scid: hex::encode(&scid),
                    crypto: quic_crypto_frames(&plain),
                });
            }
        }
    }
    None
}

pub const MAX_QUIC_CRYPTO_STREAM: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct QuicInitialResult {
    pub version: u32,
    pub version_name: String,
    pub dcid: String,
    pub scid: String,
    pub frames: Vec<String>,
    pub sni: String,
    pub alpn: Vec<String>,
    pub ja3: String,
    pub ja4: String,
    pub hello: Hello,
}

pub fn quic_initial_fingerprints(
    packets: &[(String, Vec<u8>)],
    protocol: &str,
) -> Vec<QuicInitialResult> {
    let mut order: Vec<(u32, String)> = Vec::new();
    let mut streams: HashMap<(u32, String), BTreeMap<usize, Vec<u8>>> = HashMap::new();
    let mut labels: HashMap<(u32, String), Vec<String>> = HashMap::new();
    let mut scids: HashMap<(u32, String), String> = HashMap::new();
    for (label, raw) in packets {
        let Some(parsed) = quic_initial_crypto(raw) else {
            continue;
        };
        let key = (parsed.version, parsed.dcid.clone());
        if !streams.contains_key(&key) {
            order.push(key.clone());
        }
        let bucket = streams.entry(key.clone()).or_default();
        for (offset, data) in parsed.crypto {
            let offset = offset as usize;
            if offset > MAX_QUIC_CRYPTO_STREAM {
                continue;
            }
            let take = data.len().min(MAX_QUIC_CRYPTO_STREAM - offset);
            if take > 0 {
                bucket.insert(offset, data[..take].to_vec());
            }
        }
        scids.entry(key.clone()).or_insert_with(|| parsed.scid.clone());
        if !label.is_empty() {
            let names = labels.entry(key.clone()).or_default();
            if !names.contains(label) {
                names.push(label.clone());
            }
        }
    }
    let mut results = Vec::new();
    for key in order {
        let Some(bucket) = streams.get(&key) else {
            continue;
        };
        let mut stream: Vec<u8> = Vec::new();
        for (offset, data) in bucket {
            let offset = *offset;
            if offset + data.len() <= stream.len() {
                continue;
            }
            if offset > stream.len() {
                let gap = offset - stream.len();
                if stream.len() + gap > MAX_QUIC_CRYPTO_STREAM {
                    break;
                }
                stream.extend(std::iter::repeat(0u8).take(gap));
            }
            if stream.len() > offset {
                stream.truncate(offset);
            }
            stream.extend_from_slice(data);
            if stream.len() > MAX_QUIC_CRYPTO_STREAM {
                stream.truncate(MAX_QUIC_CRYPTO_STREAM);
            }
        }
        if !stream.starts_with(&[0x01]) {
            continue;
        }
        let Some(hello) = parse_client_hello(&stream) else {
            continue;
        };
        let fp = fingerprints(&hello, None, protocol);
        results.push(QuicInitialResult {
            version: key.0,
            version_name: quic_version_name_num(key.0),
            dcid: key.1.clone(),
            scid: scids.get(&key).cloned().unwrap_or_default(),
            frames: labels.get(&key).cloned().unwrap_or_default(),
            sni: fp.sni.clone(),
            alpn: hello.alpn.clone(),
            ja3: fp.ja3.clone(),
            ja4: fp.ja4.clone(),
            hello,
        });
    }
    results
}

// ---------------------------------------------------------------------------
// TLS fingerprinting: JA3 / JA3S / JA4 / JA4S
// ---------------------------------------------------------------------------

fn grease_values() -> &'static Vec<u16> {
    static VALUES: OnceLock<Vec<u16>> = OnceLock::new();
    VALUES.get_or_init(|| {
        (0..16u16)
            .map(|value| (((value << 4) | 0xA) * 0x101) as u16)
            .collect()
    })
}

fn is_grease(value: u16) -> bool {
    grease_values().contains(&value)
}

fn ja4_version_for(version: u16) -> &'static str {
    match version {
        0x0002 => "s2",
        0x0300 => "s3",
        0x0301 => "10",
        0x0302 => "11",
        0x0303 => "12",
        0x0304 => "13",
        0xFEFF => "d1",
        0xFEFD => "d2",
        0xFEFC => "d3",
        _ => "00",
    }
}

const EMPTY_HASH: &str = "000000000000";

fn hex4(value: u16) -> String {
    format!("{:04x}", value & 0xFFFF)
}

fn sha12(text: &str) -> String {
    hex::encode(crypto::digest_sha256(text.as_bytes()))
        .chars()
        .take(12)
        .collect()
}

fn alnum_byte(value: u8) -> bool {
    value.is_ascii_digit() || value.is_ascii_uppercase() || value.is_ascii_lowercase()
}

fn alpn_tag(value: &str) -> String {
    let raw = value.as_bytes();
    if raw.is_empty() {
        return "00".to_string();
    }
    if alnum_byte(raw[0]) && alnum_byte(raw[raw.len() - 1]) {
        return format!("{}{}", raw[0] as char, raw[raw.len() - 1] as char);
    }
    let hexs = hex::encode(raw);
    if hexs.is_empty() {
        "00".to_string()
    } else {
        let chars: Vec<char> = hexs.chars().collect();
        format!("{}{}", chars[0], chars[chars.len() - 1])
    }
}

fn ja4_version(hello: &Hello) -> &'static str {
    let supported: Vec<u16> = hello
        .supported_versions
        .iter()
        .copied()
        .filter(|value| *value != 0 && !is_grease(*value))
        .collect();
    let version = if supported.is_empty() {
        hello.version
    } else {
        *supported.iter().max().unwrap()
    };
    ja4_version_for(version)
}

#[derive(Debug, Clone, Default)]
pub struct Hello {
    pub version: u16,
    pub ciphers: Vec<u16>,
    pub extensions: Vec<u16>,
    pub curves: Vec<u16>,
    pub formats: Vec<u16>,
    pub sig_algs: Vec<u16>,
    pub supported_versions: Vec<u16>,
    pub sni: String,
    pub alpn: Vec<String>,
}

fn split_record(data: &[u8]) -> Vec<u8> {
    if data.len() >= 13 && data[0] == 0x16 {
        let version = u16::from_be_bytes([data[1], data[2]]);
        if [0xFEFF, 0xFEFD, 0xFEFC].contains(&version) {
            let length = u16::from_be_bytes([data[11], data[12]]) as usize;
            let end = (13 + length).min(data.len());
            return data[13..end].to_vec();
        }
    }
    if data.len() >= 5 && matches!(data[0], 0x14 | 0x15 | 0x16 | 0x17) {
        let length = u16::from_be_bytes([data[3], data[4]]) as usize;
        let end = (5 + length).min(data.len());
        return data[5..end].to_vec();
    }
    data.to_vec()
}

fn first_handshake(body: &[u8], handshake_type: u8) -> Option<Vec<u8>> {
    let mut offset = 0usize;
    while offset + 4 <= body.len() {
        let kind = body[offset];
        let length =
            ((body[offset + 1] as usize) << 16) | ((body[offset + 2] as usize) << 8) | body[offset + 3] as usize;
        let start = offset + 4;
        let end = start + length;
        if kind == handshake_type {
            let stop = end.min(body.len());
            return Some(body[start..stop].to_vec());
        }
        if end > body.len() {
            return None;
        }
        offset = end;
    }
    None
}

fn parse_extensions(body: &[u8], offset: usize, total: usize) -> Vec<(u16, Vec<u8>)> {
    let mut extensions = Vec::new();
    let end = (offset + total).min(body.len());
    let mut pos = offset;
    while pos + 4 <= end {
        let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let length = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        let payload_start = pos + 4;
        let payload_end = (payload_start + length).min(body.len());
        extensions.push((etype, body[payload_start..payload_end].to_vec()));
        pos += 4 + length;
    }
    extensions
}

fn numbers(payload: &[u8], width: usize) -> Vec<u16> {
    let mut values = Vec::new();
    if width == 0 {
        return values;
    }
    let mut pos = 0usize;
    while pos + width <= payload.len() {
        if width == 2 {
            values.push(u16::from_be_bytes([payload[pos], payload[pos + 1]]));
        } else {
            values.push(payload[pos] as u16);
        }
        pos += width;
    }
    values
}

fn from_extensions(extensions: &[(u16, Vec<u8>)]) -> Hello {
    let mut hello = Hello::default();
    for (etype, payload) in extensions {
        match *etype {
            0 => {
                if payload.len() >= 2 {
                    let names = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                    let mut pos = 2usize;
                    let end = (2 + names).min(payload.len());
                    while pos + 3 <= end {
                        let name_type = payload[pos];
                        let length =
                            u16::from_be_bytes([payload[pos + 1], payload[pos + 2]]) as usize;
                        if name_type == 0 {
                            let start = pos + 3;
                            let stop = (start + length).min(payload.len());
                            hello.sni = String::from_utf8_lossy(&payload[start..stop]).to_string();
                        }
                        pos += 3 + length;
                    }
                }
            }
            10 => {
                if payload.len() >= 2 {
                    hello.curves = numbers(&payload[2..], 2);
                }
            }
            11 => {
                if !payload.is_empty() {
                    let count = payload[0] as usize;
                    let end = (1 + count).min(payload.len());
                    hello.formats = payload[1..end].iter().map(|&b| b as u16).collect();
                }
            }
            13 => {
                if payload.len() >= 2 {
                    hello.sig_algs = numbers(&payload[2..], 2);
                }
            }
            16 => {
                if payload.len() >= 2 {
                    let names = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                    let mut pos = 2usize;
                    let end = (2 + names).min(payload.len());
                    while pos + 1 <= end {
                        let length = payload[pos] as usize;
                        let start = pos + 1;
                        let stop = (start + length).min(payload.len());
                        let text: String = payload[start..stop].iter().map(|&b| b as char).collect();
                        hello.alpn.push(text);
                        pos += 1 + length;
                    }
                }
            }
            43 => {
                if !payload.is_empty() {
                    hello.supported_versions = numbers(&payload[1..], 2);
                }
            }
            _ => {}
        }
    }
    hello
}

pub fn parse_client_hello(data: &[u8]) -> Option<Hello> {
    let body = split_record(data);
    if body.is_empty() {
        return None;
    }
    let hello_body = first_handshake(&body, 1)?;
    if hello_body.len() < 34 {
        return None;
    }
    let version = u16::from_be_bytes([hello_body[0], hello_body[1]]);
    let mut offset = 34usize;
    let session_len = *hello_body.get(offset)? as usize;
    offset += 1 + session_len;
    if offset + 2 > hello_body.len() {
        return None;
    }
    let cipher_len = u16::from_be_bytes([hello_body[offset], hello_body[offset + 1]]) as usize;
    offset += 2;
    let cipher_end = (offset + cipher_len).min(hello_body.len());
    let ciphers = numbers(&hello_body[offset..cipher_end], 2);
    offset += cipher_len;
    if offset >= hello_body.len() {
        return None;
    }
    let compression_len = hello_body[offset] as usize;
    offset += 1 + compression_len;
    let mut extensions: Vec<(u16, Vec<u8>)> = Vec::new();
    if offset + 2 <= hello_body.len() {
        let total = u16::from_be_bytes([hello_body[offset], hello_body[offset + 1]]) as usize;
        extensions = parse_extensions(&hello_body, offset + 2, total);
    }
    let mut hello = from_extensions(&extensions);
    hello.version = version;
    hello.ciphers = ciphers;
    hello.extensions = extensions.iter().map(|(etype, _)| *etype).collect();
    Some(hello)
}

pub fn parse_server_hello(data: &[u8]) -> Option<Hello> {
    let body = split_record(data);
    if body.is_empty() {
        return None;
    }
    let hello_body = first_handshake(&body, 2)?;
    if hello_body.len() < 39 {
        return None;
    }
    let version = u16::from_be_bytes([hello_body[0], hello_body[1]]);
    let mut offset = 34usize;
    let session_len = *hello_body.get(offset)? as usize;
    offset += 1 + session_len;
    if offset + 3 > hello_body.len() {
        return None;
    }
    let cipher = u16::from_be_bytes([hello_body[offset], hello_body[offset + 1]]);
    offset += 2;
    if offset >= hello_body.len() {
        return None;
    }
    let compression_len = hello_body[offset] as usize;
    offset += 1 + compression_len;
    let mut extensions: Vec<(u16, Vec<u8>)> = Vec::new();
    if offset + 2 <= hello_body.len() {
        let total = u16::from_be_bytes([hello_body[offset], hello_body[offset + 1]]) as usize;
        extensions = parse_extensions(&hello_body, offset + 2, total);
    }
    let mut decoded = from_extensions(&extensions);
    for (etype, payload) in &extensions {
        if *etype == 16 && !payload.is_empty() {
            let length = payload[0] as usize;
            let stop = (1 + length).min(payload.len());
            let text: String = payload[1..stop].iter().map(|&b| b as char).collect();
            decoded.alpn = vec![text];
        } else if *etype == 43 && payload.len() == 2 {
            decoded.supported_versions = vec![u16::from_be_bytes([payload[0], payload[1]])];
        }
    }
    Some(Hello {
        version,
        ciphers: if cipher != 0 { vec![cipher] } else { Vec::new() },
        extensions: extensions.iter().map(|(etype, _)| *etype).collect(),
        curves: Vec::new(),
        formats: Vec::new(),
        sig_algs: Vec::new(),
        supported_versions: decoded.supported_versions,
        sni: String::new(),
        alpn: decoded.alpn,
    })
}

pub fn ja3_string(client_hello: &Hello) -> String {
    let dash = |values: &[u16]| -> String {
        values
            .iter()
            .map(|value| value.to_string())
            .collect::<Vec<_>>()
            .join("-")
    };
    let dash_u8 = |values: &[u16]| -> String {
        values
            .iter()
            .map(|value| value.to_string())
            .collect::<Vec<_>>()
            .join("-")
    };
    format!(
        "{},{},{},{},{}",
        client_hello.version,
        dash(&client_hello.ciphers),
        dash(&client_hello.extensions),
        dash(&client_hello.curves),
        dash_u8(&client_hello.formats)
    )
}

pub fn ja3(client_hello: &Hello) -> String {
    hex::encode(crypto::digest_md5(ja3_string(client_hello).as_bytes()))
}

pub fn ja3s(server_hello: &Hello) -> String {
    let extensions: String = server_hello
        .extensions
        .iter()
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join("-");
    let cipher = server_hello.ciphers.first().copied().unwrap_or(0);
    let text = format!("{},{},{}", server_hello.version, cipher, extensions);
    hex::encode(crypto::digest_md5(text.as_bytes()))
}

pub fn ja4(client_hello: &Hello, protocol: &str) -> String {
    let ciphers: Vec<u16> = client_hello
        .ciphers
        .iter()
        .copied()
        .filter(|value| !is_grease(*value))
        .collect();
    let extensions: Vec<u16> = client_hello
        .extensions
        .iter()
        .copied()
        .filter(|value| !is_grease(*value))
        .collect();
    let (cipher_hash, cipher_len) = if !ciphers.is_empty() {
        let mut codes: Vec<String> = ciphers.iter().map(|value| hex4(*value)).collect();
        codes.sort();
        let hash = sha12(&codes.join(","));
        (hash, format!("{:02}", ciphers.len().min(99)))
    } else {
        (EMPTY_HASH.to_string(), "00".to_string())
    };
    let (ext_hash, ext_len) = if !extensions.is_empty() {
        let mut codes: Vec<String> = extensions
            .iter()
            .filter(|value| **value != 0x0000 && **value != 0x0010)
            .map(|value| hex4(*value))
            .collect();
        codes.sort();
        let mut joined = codes.join(",");
        if extensions.contains(&13) {
            let sigs: Vec<String> = client_hello
                .sig_algs
                .iter()
                .copied()
                .filter(|value| !is_grease(*value))
                .map(hex4)
                .collect();
            joined = format!("{}_{}", joined, sigs.join(","));
        }
        let hash = if joined.is_empty() {
            EMPTY_HASH.to_string()
        } else {
            sha12(&joined)
        };
        (hash, format!("{:02}", extensions.len().min(99)))
    } else {
        (EMPTY_HASH.to_string(), "00".to_string())
    };
    let first_alpn = client_hello.alpn.first().cloned().unwrap_or_default();
    let sni = if !client_hello.sni.is_empty() { "d" } else { "i" };
    format!(
        "{}{}{}{}{}{}_{}_{}",
        protocol,
        ja4_version(client_hello),
        sni,
        cipher_len,
        ext_len,
        alpn_tag(&first_alpn),
        cipher_hash,
        ext_hash
    )
}

pub fn ja4s(server_hello: &Hello, protocol: &str) -> String {
    let codes: Vec<String> = server_hello.extensions.iter().map(|value| hex4(*value)).collect();
    let ext_hash = if codes.is_empty() {
        EMPTY_HASH.to_string()
    } else {
        sha12(&codes.join(","))
    };
    let cipher = hex4(server_hello.ciphers.first().copied().unwrap_or(0));
    let first_alpn = server_hello.alpn.first().cloned().unwrap_or_default();
    format!(
        "{}{}{:02}{}_{}_{}",
        protocol,
        ja4_version(server_hello),
        codes.len().min(99),
        alpn_tag(&first_alpn),
        cipher,
        ext_hash
    )
}

#[derive(Debug, Clone, Default)]
pub struct Fingerprints {
    pub sni: String,
    pub ja3: String,
    pub ja3_string: String,
    pub ja4: String,
    pub ja3s: Option<String>,
    pub ja4s: Option<String>,
}

pub fn fingerprints(
    client_hello: &Hello,
    server_hello: Option<&Hello>,
    protocol: &str,
) -> Fingerprints {
    let mut result = Fingerprints {
        sni: client_hello.sni.clone(),
        ja3: ja3(client_hello),
        ja3_string: ja3_string(client_hello),
        ja4: ja4(client_hello, protocol),
        ja3s: None,
        ja4s: None,
    };
    if let Some(server) = server_hello {
        result.ja3s = Some(ja3s(server));
        result.ja4s = Some(ja4s(server, protocol));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_and_certificate_parsing() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/data");
        let cert = fs::read_to_string(dir.join("tls_test_cert.pem")).unwrap();
        let blocks = pem_blocks(&cert);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].label, "CERTIFICATE");
        assert!(!blocks[0].encrypted);
        let info = certificate_info(&blocks[0].der);
        assert_eq!(info.subject, "test.example.org");
        assert_eq!(info.issuer, "test.example.org");
        assert!(info.san.contains(&"alt.example.org".to_string()));
        assert!(info.serial.starts_with("0FFF17AF"));
        assert_eq!(info.not_before, "2026-11-17");
        assert_eq!(info.not_after, "2026-12-17");
        assert!(!info.spki.is_empty());
        let key_text = fs::read_to_string(dir.join("tls_test_key.pem")).unwrap();
        let key_spki = private_key_spki_from_pem(&key_text).unwrap();
        assert_eq!(key_spki, info.spki);
        let encrypted = fs::read_to_string(dir.join("tls_test_key_encrypted.pem")).unwrap();
        assert!(is_encrypted_pem(&encrypted));
        assert!(!is_encrypted_pem(&key_text));
    }

    #[test]
    fn keylog_entries_and_coverage() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("a.log");
        let second = dir.path().join("b.log");
        fs::write(
            &first,
            "CLIENT_RANDOM aa11 bb22\nCLIENT_HANDSHAKE_TRAFFIC_SECRET aa11 cc33\n",
        )
        .unwrap();
        fs::write(
            &second,
            "CLIENT_RANDOM aa11 bb22\nCLIENT_RANDOM dd44 ee55\nnot a keylog line\n",
        )
        .unwrap();
        let entries = keylog_entries(&[first, second]);
        assert_eq!(entries.lines, 3);
        assert_eq!(entries.labels.get("CLIENT_RANDOM"), Some(&2));
        assert!(entries.randoms.contains(&"aa11".to_string()));
        let coverage = keylog_coverage(&entries, &["AA11".to_string(), "ffff".to_string()]);
        assert_eq!(coverage.covered, 1);
        assert_eq!(coverage.total, 2);
        assert!((coverage.percent - 50.0).abs() < 1e-6);
        assert_eq!(coverage.missing, vec!["ffff".to_string()]);
    }

    #[test]
    fn quic_connection_aggregation() {
        let rows = vec![
            vec![
                "1", "0.1", "10.0.0.1", "5000", "10.0.0.2", "443", "0x00000001",
                "aabb", "ccdd", "0", "quic.example.org", "h3", "7", "1200",
            ]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>(),
            vec![
                "2", "0.2", "10.0.0.2", "443", "10.0.0.1", "5000", "0x00000001",
                "ccdd", "aabb", "4", "quic.example.org", "h3", "7", "900",
            ]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>(),
        ];
        let connections = quic_connections(&rows, 400);
        assert_eq!(connections.len(), 1);
        let item = &connections[0];
        assert_eq!(item.frames, 2);
        assert_eq!(item.bytes, 2100);
        assert_eq!(item.client, "10.0.0.1:5000");
        assert_eq!(item.server, "10.0.0.2:443");
        assert_eq!(item.sni, vec!["quic.example.org".to_string()]);
        assert_eq!(item.alpn, vec!["h3".to_string()]);
        assert_eq!(item.frames_list, vec!["1".to_string(), "2".to_string()]);
    }

    #[test]
    fn ja4_spec_example() {
        // Build the JA4+ spec example ClientHello from parsed fields.
        let hello = Hello {
            version: 0x0303,
            ciphers: vec![
                0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9,
                0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
            ],
            extensions: vec![
                0x001B, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002D, 0x000D,
                0x0005, 0x0023, 0x0012, 0x002B, 0xFF01, 0x000B, 0x000A, 0x0015,
            ],
            sig_algs: vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
            supported_versions: vec![0x0304],
            sni: "example.com".to_string(),
            alpn: vec!["h2".to_string()],
            ..Default::default()
        };
        assert_eq!(ja4(&hello, "t"), "t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert_eq!(
            ja3(&hello),
            "31b25e910d35f575bd99ba27bcd9ad2a"
        );
    }
}
