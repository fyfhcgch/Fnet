//! Layered analysis of extracted binary payloads (port of
//! ``fnet/utils/payload_bin.py`` plus the OpenSSL helpers it uses from
//! ``fnet/utils/openssl_enc.py``).

use std::collections::HashSet;
use std::io::Read;
use std::sync::OnceLock;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use regex::Regex;
use sha2::{Digest, Sha256};

use crate::codec::{b64decode_forgiving, unquote_to_bytes};
use crate::tunnel::{byte_profile, find_flags_bytes, find_flags_loose_bytes, ByteProfile};

pub const MAX_LAYERS: usize = 3;
pub const MAX_ATTEMPTS: usize = 66;
pub const MAX_STRINGS: usize = 16;
pub const MIN_STRING_LEN: usize = 6;
pub const MAX_STRING_LEN: usize = 120;
pub const MAX_PREVIEW_CHARS: usize = 2000;
pub const MAX_INFLATE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_B64_INPUT: usize = 2 * 1024 * 1024;
pub const MAX_MINE_BYTES: usize = 8 * 1024 * 1024;

pub const DEFAULT_PASSWORDS: &[&str] = &[
    "",
    "icmp",
    "icmp_tunnel",
    "password",
    "123456",
    "admin",
    "toor",
    "flag",
    "ctf",
    "root",
    "test",
];

pub const CIPHERS: &[&str] = &[
    "aes-256-cbc",
    "aes-128-cbc",
    "aes-256-ctr",
    "aes-128-ctr",
    "aes-256-ecb",
    "aes-128-ecb",
];
pub const DIGESTS: &[&str] = &["md5", "sha256"];

const MAGIC_TABLE: &[(&[u8], &str)] = &[
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"GIF87a", "GIF"),
    (b"GIF89a", "GIF"),
    (b"%PDF-", "PDF"),
    (b"PK\x03\x04", "ZIP"),
    (b"PK\x05\x06", "ZIP"),
    (b"\x1f\x8b", "GZIP"),
    (b"7z\xbc\xaf\x27\x1c", "7Z"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"\x7fELF", "ELF"),
    (b"SQLite format 3\x00", "SQLite"),
    (b"-----BEGIN ", "PEM"),
    (b"BM", "BMP"),
    (b"MZ", "PE"),
];

fn ext_by_magic(magic: &str) -> &'static str {
    match magic {
        "PNG" => ".png",
        "JPEG" => ".jpg",
        "GIF" => ".gif",
        "PDF" => ".pdf",
        "ZIP" => ".zip",
        "GZIP" => ".gz",
        "7Z" => ".7z",
        "RAR" => ".rar",
        "ELF" => ".elf",
        "PE" => ".exe",
        "BMP" => ".bmp",
        "SQLite" => ".db",
        "PEM" => ".pem",
        _ => "",
    }
}

pub fn detect_magic(data: &[u8]) -> &'static str {
    if data.is_empty() {
        return "";
    }
    if data.starts_with(b"Salted__") {
        return "OpenSSL-Salted";
    }
    for (magic, name) in MAGIC_TABLE {
        if !data.starts_with(magic) {
            continue;
        }
        if (*name == "BMP" || *name == "PE") && data.len() < 14 {
            continue;
        }
        return name;
    }
    ""
}

#[derive(Debug, Clone, Default)]
pub struct PayloadProfile {
    pub base: ByteProfile,
    pub magic: String,
}

impl PayloadProfile {
    pub fn length(&self) -> usize {
        self.base.length
    }
    pub fn printable_ratio(&self) -> f64 {
        self.base.printable_ratio
    }
    pub fn entropy(&self) -> f64 {
        self.base.entropy
    }
    pub fn aligned_16(&self) -> bool {
        self.base.aligned_16
    }
}

pub fn profile(data: &[u8]) -> PayloadProfile {
    PayloadProfile {
        base: byte_profile(data),
        magic: detect_magic(data).to_string(),
    }
}

fn inflate(data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() {
        return None;
    }
    for wbits in [0u8, 1u8, 2u8] {
        let mut out: Vec<u8> = Vec::new();
        let result = match wbits {
            0 => {
                let mut decoder = ZlibDecoder::new(data);
                decoder
                    .by_ref()
                    .take(MAX_INFLATE_BYTES as u64)
                    .read_to_end(&mut out)
            }
            1 => {
                let mut decoder = DeflateDecoder::new(data);
                decoder
                    .by_ref()
                    .take(MAX_INFLATE_BYTES as u64)
                    .read_to_end(&mut out)
            }
            _ => {
                let mut decoder = GzDecoder::new(data);
                decoder
                    .by_ref()
                    .take(MAX_INFLATE_BYTES as u64)
                    .read_to_end(&mut out)
            }
        };
        if result.is_ok() && !out.is_empty() {
            return Some(out);
        }
    }
    None
}

fn try_inflate(data: &[u8]) -> Option<(String, Vec<u8>)> {
    if data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b {
        if let Some(out) = inflate(data) {
            if !out.is_empty() {
                return Some(("gzip".to_string(), out));
            }
        }
    }
    if data.len() >= 2
        && data[0] == 0x78
        && matches!(data[1], 0x01 | 0x5e | 0x9c | 0xda)
    {
        if let Some(out) = inflate(data) {
            if !out.is_empty() {
                return Some(("zlib".to_string(), out));
            }
        }
    }
    None
}

fn is_ascii_ws(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn matches_alphabet(token: &[u8], kind: &str) -> bool {
    match kind {
        "b64std" => token
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')),
        "b64url" => token
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'=')),
        "b32" => token
            .iter()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'2'..=b'7' | b'=')),
        "hex" => token.iter().all(|b| b.is_ascii_hexdigit()),
        _ => false,
    }
}

fn wrapped_body(data: &[u8], alphabet: &str) -> Option<Vec<u8>> {
    let start = data
        .iter()
        .position(|b| !is_ascii_ws(*b))
        .unwrap_or(data.len());
    let end = data
        .iter()
        .rposition(|b| !is_ascii_ws(*b))
        .map(|i| i + 1)
        .unwrap_or(start);
    let raw = &data[start..end.max(start)];
    if raw.is_empty() {
        return None;
    }
    if !raw.iter().any(|b| is_ascii_ws(*b)) {
        return Some(raw.to_vec());
    }
    let tokens: Vec<&[u8]> = raw
        .split(|b| is_ascii_ws(*b))
        .filter(|token| !token.is_empty())
        .collect();
    if tokens.len() < 2 {
        return None;
    }
    let width = tokens[0].len();
    if tokens[..tokens.len() - 1]
        .iter()
        .any(|token| token.len() != width)
    {
        return None;
    }
    if tokens[tokens.len() - 1].len() > width {
        return None;
    }
    if !tokens.iter().all(|token| matches_alphabet(token, alphabet)) {
        return None;
    }
    Some(tokens.concat())
}

fn try_base64(data: &[u8]) -> Option<(String, Vec<u8>)> {
    let body = wrapped_body(data, "b64url")?;
    if body.len() < 16 || body.len() > MAX_B64_INPUT {
        return None;
    }
    for (kind, label) in [("b64std", "base64"), ("b64url", "base64-urlsafe")] {
        if !matches_alphabet(&body, kind) {
            continue;
        }
        let mut core: Vec<u8> = body.clone();
        while core.last() == Some(&b'=') {
            core.pop();
        }
        if core.len() % 4 == 1 {
            continue;
        }
        let text = String::from_utf8_lossy(&core);
        match b64decode_forgiving(&text) {
            Ok(decoded) => {
                if !decoded.is_empty() && decoded != body {
                    return Some((label.to_string(), decoded));
                }
            }
            Err(()) => continue,
        }
    }
    None
}

fn try_base32(data: &[u8]) -> Option<(String, Vec<u8>)> {
    let body = wrapped_body(data, "b32")?;
    if body.len() < 16 || body.len() > MAX_B64_INPUT {
        return None;
    }
    if !matches_alphabet(&body, "b32") {
        return None;
    }
    let upper = String::from_utf8_lossy(&body).to_uppercase();
    let core = upper.trim_end_matches('=');
    if core.len() % 8 == 1 {
        return None;
    }
    let mut padded = core.to_string();
    let pad = (8 - padded.len() % 8) % 8;
    padded.push_str(&"=".repeat(pad));
    match crate::codec::b32decode_strict(&padded) {
        Ok(decoded) if !decoded.is_empty() && decoded != body => Some(("base32".to_string(), decoded)),
        _ => None,
    }
}

fn try_hex(data: &[u8]) -> Option<(String, Vec<u8>)> {
    let body = wrapped_body(data, "hex")?;
    if body.len() < 16 || body.len() % 2 != 0 || body.len() > MAX_B64_INPUT {
        return None;
    }
    if !matches_alphabet(&body, "hex") {
        return None;
    }
    match hex::decode(&body) {
        Ok(decoded) if !decoded.is_empty() && decoded != body => Some(("hex".to_string(), decoded)),
        _ => None,
    }
}

fn try_url(data: &[u8]) -> Option<(String, Vec<u8>)> {
    let start = data
        .iter()
        .position(|b| !is_ascii_ws(*b))
        .unwrap_or(data.len());
    let end = data
        .iter()
        .rposition(|b| !is_ascii_ws(*b))
        .map(|i| i + 1)
        .unwrap_or(start);
    let body = &data[start..end.max(start)];
    if body.len() < 8 || !body.contains(&b'%') {
        return None;
    }
    let has_escape = body.windows(3).any(|w| {
        w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit()
    });
    if !has_escape {
        return None;
    }
    let text = String::from_utf8_lossy(body);
    let decoded = unquote_to_bytes(&text);
    if !decoded.is_empty() && decoded != body {
        Some(("url".to_string(), decoded))
    } else {
        None
    }
}

fn next_decode(data: &[u8]) -> Option<(String, Vec<u8>)> {
    if data.is_empty() {
        return None;
    }
    let magic = detect_magic(data);
    if !magic.is_empty() && magic != "GZIP" && magic != "OpenSSL-Salted" {
        return None;
    }
    if let Some(result) = try_inflate(data) {
        return Some(result);
    }
    if let Some(result) = try_base64(data) {
        return Some(result);
    }
    if let Some(result) = try_base32(data) {
        return Some(result);
    }
    if let Some(result) = try_hex(data) {
        return Some(result);
    }
    try_url(data)
}

#[derive(Debug, Clone, Default)]
pub struct LayerInfo {
    pub layer: usize,
    pub encoding: String,
    pub in_bytes: usize,
    pub out_bytes: usize,
}

fn looks_encrypted(data: &[u8]) -> bool {
    let info = byte_profile(data);
    info.length >= 32 && info.printable_ratio < 0.5 && info.entropy >= 7.5
}

pub fn strip_layers(data: &[u8]) -> (Vec<LayerInfo>, Vec<u8>) {
    let mut current = data.to_vec();
    let mut layers: Vec<LayerInfo> = Vec::new();
    for depth in 0..MAX_LAYERS {
        if current.is_empty() || looks_encrypted(&current) {
            break;
        }
        let Some((encoding, decoded)) = next_decode(&current) else {
            break;
        };
        layers.push(LayerInfo {
            layer: depth + 1,
            encoding,
            in_bytes: current.len(),
            out_bytes: decoded.len(),
        });
        current = decoded;
    }
    (layers, current)
}

fn ip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:\d{1,3}\.){3}\d{1,3}").unwrap())
}

fn password_hint_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:pass(?:word|wd)?|pwd|secret|token|key)\s*[=:]\s*["']?([\x21-\x7e]{3,32})"#)
            .unwrap()
    })
}

fn basic_auth_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)authorization:\s*basic\s+([A-Za-z0-9+/=]{8,})").unwrap())
}

pub fn default_passwords(name: &str, extra: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for pw in DEFAULT_PASSWORDS {
        if !out.iter().any(|item| item == pw) {
            out.push((*pw).to_string());
        }
    }
    for mat in ip_re().find_iter(name) {
        let ip = mat.as_str().to_string();
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    for pw in extra {
        if !out.contains(pw) {
            out.push(pw.clone());
        }
    }
    out
}

pub fn mine_passwords(data: &[u8], limit: usize) -> Vec<String> {
    let slice = &data[..data.len().min(MAX_MINE_BYTES)];
    let text: String = slice.iter().map(|&b| b as char).collect();
    let mut out: Vec<String> = Vec::new();
    for caps in password_hint_re().captures_iter(&text) {
        let value = caps[1].trim_matches(|ch| ch == '"' || ch == '\'');
        if !value.is_empty() && !out.iter().any(|item| item == value) {
            out.push(value.to_string());
        }
        if out.len() >= limit {
            return out;
        }
    }
    for caps in basic_auth_re().captures_iter(&text) {
        let token = &caps[1];
        let mut padded = token.to_string();
        let pad = (4 - padded.len() % 4) % 4;
        padded.push_str(&"=".repeat(pad));
        let Ok(raw) = b64decode_forgiving(&padded) else {
            continue;
        };
        let decoded = String::from_utf8_lossy(&raw);
        let password = decoded.split_once(':').map(|(_, p)| p).unwrap_or("");
        if !password.is_empty() && !out.iter().any(|item| item == password) {
            out.push(password.to_string());
        }
        if out.len() >= limit {
            break;
        }
    }
    out.truncate(limit);
    out
}

pub fn recipe_text(
    cipher: &str,
    digest: &str,
    salted: bool,
    base64_input: bool,
    password: &str,
) -> String {
    let mut parts: Vec<String> = vec![
        "openssl enc -d".to_string(),
        format!("-{cipher}"),
        format!("-md {digest}"),
    ];
    if !salted {
        parts.push("-nosalt".to_string());
    }
    if base64_input {
        parts.push("-a -A".to_string());
    }
    parts.push("-in <载荷.bin>".to_string());
    parts.push(format!("-pass pass:{password}"));
    parts.join(" ")
}

#[derive(Debug, Clone)]
pub struct CipherInfo {
    pub name: String,
    pub key_len: usize,
    pub mode: String,
    pub iv_len: usize,
}

pub fn parse_cipher(name: &str) -> CipherInfo {
    let lowered = name
        .to_lowercase()
        .trim_start_matches('-')
        .replace('_', "-");
    let compact: String = lowered.chars().filter(|ch| ch.is_ascii_alphanumeric()).collect();
    let mut result = CipherInfo {
        name: if lowered.is_empty() {
            "unknown".to_string()
        } else {
            lowered.clone()
        },
        key_len: 0,
        mode: "unknown".to_string(),
        iv_len: 0,
    };
    if !compact.contains("aes") {
        return result;
    }
    for token in [
        "gcm", "ccm", "ocb", "eax", "chacha", "des", "camellia", "blowfish", "cast", "idea",
        "seed", "rc4",
    ] {
        if compact.contains(token) {
            return result;
        }
    }
    let mut key_len = 32usize;
    for bits in [128usize, 192, 256] {
        if compact.contains(&bits.to_string()) {
            key_len = bits / 8;
            break;
        }
    }
    let mut mode = "cbc";
    for candidate in ["ctr", "ecb", "cbc"] {
        if compact.contains(candidate) {
            mode = candidate;
            break;
        }
    }
    result.name = format!("aes-{}-{}", key_len * 8, mode);
    result.key_len = key_len;
    result.mode = mode.to_string();
    result.iv_len = if mode == "ecb" { 0 } else { 16 };
    result
}

fn digest_bytes(digest: &str, data: &[u8]) -> Option<Vec<u8>> {
    let name = digest.to_lowercase().replace('-', "").replace('_', "");
    let name = if name == "sha" { "sha1".to_string() } else { name };
    match name.as_str() {
        "md5" => {
            let mut hasher = md5::Md5::new();
            hasher.update(data);
            Some(hasher.finalize().to_vec())
        }
        "sha256" => {
            let mut hasher = Sha256::new();
            hasher.update(data);
            Some(hasher.finalize().to_vec())
        }
        "sha1" => {
            let mut hasher = sha1::Sha1::new();
            hasher.update(data);
            Some(hasher.finalize().to_vec())
        }
        _ => None,
    }
}

pub fn derive_key_iv(
    password: &[u8],
    salt: &[u8],
    key_len: usize,
    iv_len: usize,
    digest: &str,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let material = salt;
    let mut d: Vec<u8> = Vec::new();
    let mut data: Vec<u8> = Vec::new();
    let total = key_len + iv_len;
    while data.len() < total {
        let mut block = Vec::with_capacity(d.len() + password.len() + material.len());
        block.extend_from_slice(&d);
        block.extend_from_slice(password);
        block.extend_from_slice(material);
        d = digest_bytes(digest, &block)?;
        data.extend_from_slice(&d);
    }
    let key = data[..key_len].to_vec();
    let iv = data[key_len..key_len + iv_len].to_vec();
    Some((key, iv))
}

fn aes_encrypt_block(block: &[u8], key: &[u8]) -> Option<[u8; 16]> {
    if block.len() != 16 {
        return None;
    }
    let mut out = [0u8; 16];
    match key.len() {
        16 => {
            let cipher = aes::Aes128::new(GenericArray::from_slice(key));
            let mut b = GenericArray::clone_from_slice(block);
            cipher.encrypt_block(&mut b);
            out.copy_from_slice(&b);
        }
        24 => {
            let cipher = aes::Aes192::new(GenericArray::from_slice(key));
            let mut b = GenericArray::clone_from_slice(block);
            cipher.encrypt_block(&mut b);
            out.copy_from_slice(&b);
        }
        32 => {
            let cipher = aes::Aes256::new(GenericArray::from_slice(key));
            let mut b = GenericArray::clone_from_slice(block);
            cipher.encrypt_block(&mut b);
            out.copy_from_slice(&b);
        }
        _ => return None,
    }
    Some(out)
}

fn aes_decrypt_block(block: &[u8], key: &[u8]) -> Option<[u8; 16]> {
    if block.len() != 16 {
        return None;
    }
    let mut out = [0u8; 16];
    match key.len() {
        16 => {
            let cipher = aes::Aes128::new(GenericArray::from_slice(key));
            let mut b = GenericArray::clone_from_slice(block);
            cipher.decrypt_block(&mut b);
            out.copy_from_slice(&b);
        }
        24 => {
            let cipher = aes::Aes192::new(GenericArray::from_slice(key));
            let mut b = GenericArray::clone_from_slice(block);
            cipher.decrypt_block(&mut b);
            out.copy_from_slice(&b);
        }
        32 => {
            let cipher = aes::Aes256::new(GenericArray::from_slice(key));
            let mut b = GenericArray::clone_from_slice(block);
            cipher.decrypt_block(&mut b);
            out.copy_from_slice(&b);
        }
        _ => return None,
    }
    Some(out)
}

fn strict_unpad(data: &[u8], block: usize) -> Option<Vec<u8>> {
    if data.is_empty() {
        return Some(Vec::new());
    }
    let pad = *data.last().unwrap() as usize;
    if pad >= 1 && pad <= block && data.len() >= pad && data[data.len() - pad..].iter().all(|b| *b as usize == pad) {
        return Some(data[..data.len() - pad].to_vec());
    }
    None
}

pub fn decrypt_bytes(
    ciphertext: &[u8],
    key: &[u8],
    iv: &[u8],
    mode: &str,
    key_len: usize,
    unpad: bool,
) -> Option<Vec<u8>> {
    if ciphertext.is_empty() {
        return Some(Vec::new());
    }
    if key_len == 0 || !matches!(key.len(), 16 | 24 | 32) {
        return None;
    }
    let kind = mode.to_lowercase();
    if kind == "ctr" {
        if iv.len() != 16 {
            return None;
        }
        let mut counter = [0u8; 16];
        counter.copy_from_slice(iv);
        let mut out = Vec::with_capacity(ciphertext.len());
        for chunk in ciphertext.chunks(16) {
            let stream = aes_encrypt_block(&counter, key)?;
            for (i, &b) in chunk.iter().enumerate() {
                out.push(b ^ stream[i]);
            }
            // increment 128-bit big-endian counter
            let mut carry = 1u16;
            for i in (0..16).rev() {
                let sum = counter[i] as u16 + carry;
                counter[i] = sum as u8;
                carry = sum >> 8;
                if carry == 0 {
                    break;
                }
            }
        }
        return Some(out);
    }
    if ciphertext.len() % 16 != 0 {
        return None;
    }
    let raw = match kind.as_str() {
        "ecb" => {
            let mut out = Vec::with_capacity(ciphertext.len());
            for block in ciphertext.chunks(16) {
                out.extend_from_slice(&aes_decrypt_block(block, key)?);
            }
            out
        }
        "cbc" => {
            if iv.len() != 16 {
                return None;
            }
            let mut out = Vec::with_capacity(ciphertext.len());
            let mut prev = [0u8; 16];
            prev.copy_from_slice(iv);
            for block in ciphertext.chunks(16) {
                let decrypted = aes_decrypt_block(block, key)?;
                for i in 0..16 {
                    out.push(decrypted[i] ^ prev[i]);
                }
                prev.copy_from_slice(block);
            }
            out
        }
        _ => return None,
    };
    if !unpad {
        return Some(raw);
    }
    strict_unpad(&raw, 16)
}

#[derive(Debug, Clone, Default)]
pub struct DecryptResult {
    pub hit: bool,
    pub attempts: usize,
    pub exhausted: bool,
    pub recipes: usize,
    pub passwords: usize,
    pub skipped: Option<String>,
    pub example_command: Option<String>,
    pub password: Option<String>,
    pub cipher: Option<String>,
    pub digest: Option<String>,
    pub salted: Option<bool>,
    pub recipe: Option<String>,
    pub plaintext: Option<Vec<u8>>,
    pub printable_ratio: Option<f64>,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Envelope {
    pub salt: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub salted: bool,
    pub encoding: String,
    pub salt_len: usize,
    pub marker: String,
    pub trailing: Vec<u8>,
}

fn b64_decode_one(chunk: &[u8], urlsafe: bool) -> Option<Vec<u8>> {
    if chunk.is_empty() {
        return None;
    }
    let mut clean: Vec<u8> = chunk
        .iter()
        .copied()
        .filter(|b| !is_ascii_ws(*b))
        .collect();
    if urlsafe {
        for byte in clean.iter_mut() {
            if *byte == b'-' {
                *byte = b'+';
            } else if *byte == b'_' {
                *byte = b'/';
            }
        }
    }
    let pad = (4 - clean.len() % 4) % 4;
    clean.extend(std::iter::repeat(b'=').take(pad));
    let text = String::from_utf8_lossy(&clean);
    b64decode_forgiving(&text).ok()
}

fn decode_base64_candidates(data: &[u8]) -> Vec<(Vec<u8>, String)> {
    let mut out: Vec<(Vec<u8>, String)> = Vec::new();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let add = |raw: Option<Vec<u8>>, label: &str, out: &mut Vec<(Vec<u8>, String)>, seen: &mut HashSet<Vec<u8>>| {
        if let Some(raw) = raw {
            if !raw.is_empty() && !seen.contains(&raw) && out.len() < 8 {
                seen.insert(raw.clone());
                out.push((raw, label.to_string()));
            }
        }
    };
    if data.is_empty() {
        return out;
    }
    add(Some(data.to_vec()), "raw", &mut out, &mut seen);
    if data.len() > MAX_B64_INPUT {
        return out;
    }
    let cleaned: Vec<u8> = data.iter().copied().filter(|b| !is_ascii_ws(*b)).collect();
    let mut starts: Vec<usize> = vec![0];
    if let Some(offset) = cleaned
        .windows(b"U2FsdGVkX1".len())
        .position(|w| w == b"U2FsdGVkX1")
    {
        if offset > 0 {
            starts.push(offset);
        }
    }
    let run_end = cleaned
        .iter()
        .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-')))
        .unwrap_or(cleaned.len());
    let run_bytes = &cleaned[..run_end];

    for start in starts {
        let chunk = if start > 0 { &cleaned[start..] } else { &cleaned[..] };
        add(b64_decode_one(chunk, false), "base64", &mut out, &mut seen);
        add(b64_decode_one(chunk, true), "base64-urlsafe", &mut out, &mut seen);
    }
    if !run_bytes.is_empty() && run_bytes != cleaned.as_slice() {
        add(b64_decode_one(run_bytes, false), "base64-run", &mut out, &mut seen);
        add(b64_decode_one(run_bytes, true), "base64-run-urlsafe", &mut out, &mut seen);
    }
    out
}

fn detect_inner(raw: &[u8], salt_len: usize) -> Option<Envelope> {
    if raw.starts_with(b"Salted__") && raw.len() >= 8 + salt_len {
        let start = 8usize;
        return Some(Envelope {
            salt: raw[start..start + salt_len].to_vec(),
            ciphertext: raw[start + salt_len..].to_vec(),
            salted: true,
            encoding: "raw".to_string(),
            salt_len,
            marker: "Salted__".to_string(),
            trailing: Vec::new(),
        });
    }
    for (decoded, _label) in decode_base64_candidates(raw) {
        if !decoded.starts_with(b"Salted__") {
            continue;
        }
        let start = 8usize;
        if decoded.len() < start + salt_len {
            continue;
        }
        let cleaned: Vec<u8> = raw.iter().copied().filter(|b| !is_ascii_ws(*b)).collect();
        let run_end = cleaned
            .iter()
            .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-')))
            .unwrap_or(cleaned.len());
        let trailing = if run_end < cleaned.len() {
            cleaned[run_end..].to_vec()
        } else {
            Vec::new()
        };
        return Some(Envelope {
            salt: decoded[start..start + salt_len].to_vec(),
            ciphertext: decoded[start + salt_len..].to_vec(),
            salted: true,
            encoding: "base64".to_string(),
            salt_len,
            marker: "U2FsdGVkX1".to_string(),
            trailing,
        });
    }
    None
}

pub fn detect_envelope(data: &[u8], salt_len: usize) -> Option<Envelope> {
    if data.is_empty() {
        return None;
    }
    let salt_len = salt_len.min(16);
    if let Some(inflated) = inflate(data) {
        if inflated != data {
            if let Some(env) = detect_inner(&inflated, salt_len) {
                return Some(env);
            }
        }
    }
    detect_inner(data, salt_len)
}

fn has_envelope(data: &[u8]) -> bool {
    detect_envelope(data, 8).is_some() || detect_envelope(data, 16).is_some()
}

fn is_hit(plain: &[u8]) -> bool {
    if plain.is_empty() {
        return false;
    }
    if !find_flags_bytes(plain).is_empty() || !find_flags_loose_bytes(plain).is_empty() {
        return true;
    }
    byte_profile(plain).printable_ratio >= 0.60
}

pub fn attempt_decryption(data: &[u8], passwords: &[String], base64_input: bool) -> DecryptResult {
    let mut result = DecryptResult {
        recipes: CIPHERS.len() * DIGESTS.len(),
        passwords: passwords.len(),
        ..Default::default()
    };
    if data.is_empty() {
        result.skipped = Some("空载荷".to_string());
        return result;
    }
    let envelope = detect_envelope(data, 8).or_else(|| detect_envelope(data, 16));
    let salt_cases: Vec<(Vec<u8>, Vec<u8>, bool)> = match envelope {
        Some(env) if !env.ciphertext.is_empty() => {
            vec![(env.salt, env.ciphertext, true)]
        }
        _ => vec![(Vec::new(), data.to_vec(), false)],
    };
    let salted = salt_cases[0].2;
    let combos: Vec<(&str, &str)> = CIPHERS
        .iter()
        .flat_map(|cipher| DIGESTS.iter().map(move |digest| (*cipher, *digest)))
        .collect();
    for (cipher, digest) in &combos {
        let info = parse_cipher(cipher);
        if info.mode == "unknown" {
            continue;
        }
        for password in passwords {
            if result.attempts >= MAX_ATTEMPTS {
                result.exhausted = true;
                result.example_command = Some(recipe_text(
                    combos[0].0,
                    combos[0].1,
                    salted,
                    base64_input,
                    "<口令>",
                ));
                return result;
            }
            result.attempts += 1;
            for (salt, ciphertext, with_salt) in &salt_cases {
                let Some((key, iv)) = derive_key_iv(
                    password.as_bytes(),
                    salt,
                    info.key_len,
                    info.iv_len,
                    digest,
                ) else {
                    continue;
                };
                let Some(plain) = decrypt_bytes(
                    ciphertext,
                    &key,
                    &iv,
                    &info.mode,
                    info.key_len,
                    true,
                ) else {
                    continue;
                };
                if !is_hit(&plain) {
                    continue;
                }
                let prof = byte_profile(&plain);
                result.hit = true;
                result.password = Some(password.clone());
                result.cipher = Some((*cipher).to_string());
                result.digest = Some((*digest).to_string());
                result.salted = Some(*with_salt);
                result.recipe = Some(recipe_text(
                    cipher,
                    digest,
                    *with_salt,
                    base64_input,
                    password,
                ));
                result.plaintext = Some(plain.clone());
                result.printable_ratio = Some(prof.printable_ratio);
                result.flags = find_flags_bytes(&plain);
                return result;
            }
        }
    }
    result.exhausted = result.attempts >= MAX_ATTEMPTS;
    result.example_command = Some(recipe_text(
        combos[0].0,
        combos[0].1,
        salted,
        base64_input,
        "<口令>",
    ));
    result
}

#[derive(Debug, Clone, Default)]
pub struct ContentInfo {
    pub size: usize,
    pub printable_ratio: f64,
    pub entropy: f64,
    pub magic: String,
    pub suggested_ext: String,
    pub flags: Vec<String>,
    pub strings: Vec<String>,
    pub text: Option<String>,
}

pub fn extract_content(data: &[u8]) -> ContentInfo {
    let info = byte_profile(data);
    let mut flags: Vec<String> = Vec::new();
    let mut found = find_flags_bytes(data);
    if found.is_empty() {
        found = find_flags_loose_bytes(data);
    }
    for flag in found {
        if !flags.contains(&flag) {
            flags.push(flag);
        }
    }
    let mut strings: Vec<String> = Vec::new();
    let mut run_start: Option<usize> = None;
    for (index, &byte) in data.iter().enumerate() {
        let printable = (0x20..=0x7e).contains(&byte);
        if printable {
            if run_start.is_none() {
                run_start = Some(index);
            }
        } else if let Some(start) = run_start.take() {
            collect_string(data, start, index, &flags, &mut strings);
            if strings.len() >= MAX_STRINGS {
                break;
            }
        }
    }
    if strings.len() < MAX_STRINGS {
        if let Some(start) = run_start {
            collect_string(data, start, data.len(), &flags, &mut strings);
        }
    }
    let magic = detect_magic(data).to_string();
    let text = if info.printable_ratio >= 0.60 {
        Some(
            String::from_utf8_lossy(data)
                .chars()
                .take(MAX_PREVIEW_CHARS)
                .collect(),
        )
    } else {
        None
    };
    ContentInfo {
        size: info.length,
        printable_ratio: info.printable_ratio,
        entropy: info.entropy,
        suggested_ext: ext_by_magic(&magic).to_string(),
        magic,
        flags,
        strings,
        text,
    }
}

fn collect_string(
    data: &[u8],
    start: usize,
    end: usize,
    flags: &[String],
    strings: &mut Vec<String>,
) {
    if end - start < MIN_STRING_LEN || strings.len() >= MAX_STRINGS {
        return;
    }
    let text: String = data[start..end]
        .iter()
        .map(|&b| b as char)
        .collect::<String>()
        .chars()
        .take(MAX_STRING_LEN)
        .collect();
    if !strings.contains(&text) && !flags.contains(&text) {
        strings.push(text);
    }
}

#[derive(Debug, Clone, Default)]
pub struct Analysis {
    pub profile: PayloadProfile,
    pub layers: Vec<LayerInfo>,
    pub encrypted: bool,
    pub decrypt: DecryptResult,
    pub content: ContentInfo,
}

pub fn analyse_payload(data: &[u8], name: &str, password_candidates: &[String]) -> Analysis {
    let prof = profile(data);
    let (layers, body) = strip_layers(data);
    let passwords = default_passwords(name, password_candidates);
    let base64_input = !layers.is_empty() && layers[0].encoding.starts_with("base64");
    let body_magic = detect_magic(&body);
    let is_file = !body_magic.is_empty() && body_magic != "OpenSSL-Salted";
    let decrypt = if has_envelope(&body) {
        attempt_decryption(&body, &passwords, base64_input)
    } else if is_file {
        DecryptResult {
            skipped: Some(format!("已识别文件类型 {body_magic}，无需解密尝试")),
            ..Default::default()
        }
    } else if looks_encrypted(&body) {
        attempt_decryption(&body, &passwords, base64_input)
    } else {
        DecryptResult {
            skipped: Some("载荷不是高熵密文".to_string()),
            ..Default::default()
        }
    };
    let (final_body, encrypted) = if decrypt.hit {
        (
            decrypt.plaintext.clone().unwrap_or_default(),
            true,
        )
    } else {
        let encrypted = !is_file && (has_envelope(&body) || looks_encrypted(&body));
        (body.clone(), encrypted)
    };
    let content = extract_content(&final_body);
    Analysis {
        profile: prof,
        layers,
        encrypted,
        decrypt,
        content,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::find_flags_text;

    #[test]
    fn magic_and_profile() {
        assert_eq!(detect_magic(b"\x89PNG\r\n\x1a\nrest"), "PNG");
        assert_eq!(detect_magic(b"Salted__abcdefgh"), "OpenSSL-Salted");
        assert_eq!(detect_magic(b"BMshort"), "");
        assert_eq!(detect_magic(b""), "");
        let prof = profile(b"hello world");
        assert_eq!(prof.length(), 11);
        assert_eq!(prof.printable_ratio(), 1.0);
        assert!(!prof.aligned_16());
    }

    #[test]
    fn strip_layers_base64_and_gzip() {
        use base64::Engine;
        let inner = b"flag{layered_payload}";
        let encoded = base64::engine::general_purpose::STANDARD.encode(inner);
        let (layers, body) = strip_layers(encoded.as_bytes());
        assert_eq!(layers.len(), 1);
        assert_eq!(layers[0].encoding, "base64");
        assert_eq!(body, inner);

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        use std::io::Write;
        gz.write_all(inner).unwrap();
        let compressed = gz.finish().unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&compressed);
        let (layers, body) = strip_layers(b64.as_bytes());
        assert_eq!(layers.iter().map(|l| l.encoding.as_str()).collect::<Vec<_>>(), vec!["base64", "gzip"]);
        assert_eq!(body, inner);
    }

    #[test]
    fn cipher_parsing_and_evp_derivation() {
        let info = parse_cipher("-aes-128-cbc");
        assert_eq!(info.name, "aes-128-cbc");
        assert_eq!(info.key_len, 16);
        assert_eq!(info.mode, "cbc");
        assert_eq!(parse_cipher("aes-256-gcm").mode, "unknown");
        let (key, iv) = derive_key_iv(b"password", b"12345678", 32, 16, "md5").unwrap();
        assert_eq!(key.len(), 32);
        assert_eq!(iv.len(), 16);
    }

    #[test]
    fn decrypt_roundtrip_with_openssl_envelope() {
        // Build an OpenSSL Salted__ AES-128-CBC payload encrypted with the
        // classic md5 EVP KDF and "icmp" as password.
        let plaintext = b"flag{icmp-auto-decrypt}\n".repeat(20);
        let salt = b"12345678";
        let (key, iv) = derive_key_iv(b"icmp", salt, 16, 16, "md5").unwrap();
        let mut padded = plaintext.clone();
        let pad = 16 - padded.len() % 16;
        padded.extend(std::iter::repeat(pad as u8).take(pad));
        let mut ciphertext = Vec::new();
        let mut prev = [0u8; 16];
        prev.copy_from_slice(&iv);
        for block in padded.chunks(16) {
            let mut xored = [0u8; 16];
            for i in 0..16 {
                xored[i] = block[i] ^ prev[i];
            }
            let enc = aes_encrypt_block(&xored, &key).unwrap();
            ciphertext.extend_from_slice(&enc);
            prev = enc;
        }
        let mut body = b"Salted__".to_vec();
        body.extend_from_slice(salt);
        body.extend_from_slice(&ciphertext);
        let analysis = analyse_payload(&body, "", &[]);
        assert!(analysis.decrypt.hit);
        assert_eq!(analysis.decrypt.cipher.as_deref(), Some("aes-128-cbc"));
        assert_eq!(analysis.decrypt.digest.as_deref(), Some("md5"));
        assert_eq!(analysis.decrypt.password.as_deref(), Some("icmp"));
        assert_eq!(analysis.decrypt.plaintext.as_deref(), Some(plaintext.as_slice()));
        assert!(find_flags_text(&analysis.content.text.clone().unwrap_or_default()).contains(&"flag{icmp-auto-decrypt}".to_string()));
    }

    #[test]
    fn mine_passwords_finds_hints_and_basic_auth() {
        let data = b"GET /?password=hunter2 HTTP/1.1\r\nAuthorization: Basic YWRtaW46c2VjcmV0\r\n";
        let found = mine_passwords(data, 20);
        assert!(found.contains(&"hunter2".to_string()));
        assert!(found.contains(&"secret".to_string()));
    }
}
