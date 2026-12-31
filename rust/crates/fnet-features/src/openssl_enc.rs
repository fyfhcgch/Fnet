//! OpenSSL ``enc`` envelope parsing, key derivation and recipe brute-force.
//!
//! Port of ``fnet/utils/openssl_enc.py`` with RustCrypto primitives and
//! ``flate2`` for the bounded zlib handling.

use std::io::Read;

use crate::codec_w1f as codec;
use crate::crypto_w1f as crypto;

pub const ENVELOPE_MAGIC: &[u8] = b"Salted__";
pub const BASE64_MAGIC: &str = "U2FsdGVkX1";
pub const MAX_B64_INPUT: usize = 2 * 1024 * 1024;
pub const MAX_B64_CANDIDATES: usize = 8;
pub const MAX_RECIPES: usize = 24;
pub const MAX_INFLATE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenSslEnvelope {
    pub salt: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub salted: bool,
    pub encoding: String,
    pub salt_len: usize,
    pub marker: String,
    pub trailing: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Base64 candidates
// ---------------------------------------------------------------------------

fn is_b64_run(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_')
}

fn decode_one(chunk: &[u8], urlsafe: bool) -> Option<Vec<u8>> {
    if chunk.is_empty() {
        return None;
    }
    let cleaned: Vec<u8> = chunk
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .map(|byte| {
            if urlsafe {
                match byte {
                    b'-' => b'+',
                    b'_' => b'/',
                    other => other,
                }
            } else {
                byte
            }
        })
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    crypto::tolerant_base64_decode(&cleaned)
}

pub fn decode_base64_candidates(data: &[u8]) -> Vec<(Vec<u8>, String)> {
    let mut out: Vec<(Vec<u8>, String)> = Vec::new();
    let mut seen: Vec<Vec<u8>> = Vec::new();
    let mut add = |raw: Option<Vec<u8>>, label: &str| {
        if let Some(raw) = raw {
            if !raw.is_empty() && !seen.contains(&raw) && out.len() < MAX_B64_CANDIDATES {
                seen.push(raw.clone());
                out.push((raw, label.to_string()));
            }
        }
    };
    if data.is_empty() {
        return out;
    }
    add(Some(data.to_vec()), "raw");
    if data.len() > MAX_B64_INPUT {
        return out;
    }
    let cleaned: Vec<u8> = data
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let mut starts = vec![0usize];
    if let Some(offset) = find_subslice(&cleaned, BASE64_MAGIC.as_bytes()) {
        if offset > 0 {
            starts.push(offset);
        }
    }
    let mut run_end = 0usize;
    while run_end < cleaned.len() && is_b64_run(cleaned[run_end]) {
        run_end += 1;
    }
    let run_bytes = cleaned[..run_end].to_vec();
    for start in starts {
        let chunk = if start > 0 { &cleaned[start..] } else { &cleaned[..] };
        add(decode_one(chunk, false), "base64");
        add(decode_one(chunk, true), "base64-urlsafe");
    }
    if !run_bytes.is_empty() && run_bytes != cleaned {
        add(decode_one(&run_bytes, false), "base64-run");
        add(decode_one(&run_bytes, true), "base64-run-urlsafe");
    }
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------------------
// Bounded zlib inflate
// ---------------------------------------------------------------------------

pub fn looks_zlib(data: &[u8]) -> bool {
    if data.len() < 2 {
        return false;
    }
    (data[0] == 0x78 && matches!(data[1], 0x01 | 0x5E | 0x9C | 0xDA))
        || data[..2] == [0x1f, 0x8b]
}

fn try_inflate<R: Read>(reader: R, limit: usize) -> Option<Vec<u8>> {
    let mut decoder = reader.take(limit as u64);
    let mut out = Vec::new();
    match decoder.read_to_end(&mut out) {
        Ok(_) => {
            if out.is_empty() {
                None
            } else {
                Some(out)
            }
        }
        Err(_) => None,
    }
}

pub fn safe_inflate(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    if data.is_empty() {
        return None;
    }
    if let Some(out) = try_inflate(flate2::read::ZlibDecoder::new(data), limit) {
        return Some(out);
    }
    if let Some(out) = try_inflate(flate2::read::DeflateDecoder::new(data), limit) {
        return Some(out);
    }
    try_inflate(flate2::read::GzDecoder::new(data), limit)
}

// ---------------------------------------------------------------------------
// Cipher / KDF / recipe model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CipherInfo {
    pub name: String,
    pub key_len: usize,
    pub mode: String,
    pub iv_len: usize,
}

pub fn parse_cipher(name: Option<&str>) -> CipherInfo {
    let text = name.unwrap_or("");
    let lowered = text.to_lowercase();
    let lowered = lowered.trim_start_matches('-').replace('_', "-");
    let compact: String = lowered
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect();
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

fn normalize_digest(digest: &str) -> String {
    let value = if digest.is_empty() { "md5" } else { digest };
    let lowered = value.trim().to_lowercase().replace(['-', '_'], "");
    if lowered == "sha" {
        "sha1".to_string()
    } else if lowered.is_empty() {
        "md5".to_string()
    } else {
        lowered
    }
}

pub fn derive_key_iv(
    password: &[u8],
    salt: &[u8],
    key_len: usize,
    iv_len: usize,
    kdf: &str,
    digest: &str,
    iterations: i64,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    if key_len + iv_len == 0 {
        return Err("无效的 key_len/iv_len".to_string());
    }
    let dgst = normalize_digest(digest);
    let kind = if kdf.is_empty() { "evp" } else { kdf }
        .to_lowercase()
        .replace('_', "-");
    if kind == "evp" {
        let salt_opt = if salt.is_empty() { None } else { Some(salt) };
        return crypto::evp_bytes_to_key(password, salt_opt, key_len, iv_len, &dgst);
    }
    if matches!(kind.as_str(), "pbkdf2" | "pbkdf2-hmac" | "pbkdf2_hmac") {
        if iterations < 1 {
            return Err("iterations 必须 >= 1".to_string());
        }
        let material =
            crypto::pbkdf2_hmac(&dgst, password, salt, iterations as u32, key_len + iv_len)?;
        return Ok((
            material[..key_len].to_vec(),
            material[key_len..key_len + iv_len].to_vec(),
        ));
    }
    Err(format!("不支持的 KDF: {kdf}"))
}

fn strict_unpad(data: &[u8], block: usize) -> Option<Vec<u8>> {
    if data.is_empty() {
        return Some(Vec::new());
    }
    let pad = data[data.len() - 1] as usize;
    if (1..=block).contains(&pad)
        && data.len() >= pad
        && data[data.len() - pad..].iter().all(|&b| b as usize == pad)
    {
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
    let kind = if mode.is_empty() { "cbc" } else { mode }.to_lowercase();
    if kind == "ctr" {
        if iv.len() != 16 {
            return None;
        }
        return crypto::aes_ctr_crypt(ciphertext, key, iv).ok();
    }
    if ciphertext.len() % 16 != 0 {
        return None;
    }
    let raw = if kind == "ecb" {
        crypto::aes_ecb_decrypt(ciphertext, key, false).ok()?
    } else if kind == "cbc" {
        if iv.len() != 16 {
            return None;
        }
        crypto::aes_cbc_decrypt(ciphertext, key, iv, false).ok()?
    } else {
        return None;
    };
    if !unpad {
        return Some(raw);
    }
    strict_unpad(&raw, 16)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipe {
    pub cipher: String,
    pub key_len: usize,
    pub mode: String,
    pub iv_len: usize,
    pub kdf: String,
    pub digest: String,
    pub iterations: u64,
    pub salt_len: u64,
    pub nosalt: bool,
    pub base64: bool,
    pub zlib: bool,
    pub nopad: bool,
    pub key_hex: String,
    pub iv_hex: String,
    pub salt_hex: String,
    pub salt: Vec<u8>,
}

impl Default for Recipe {
    fn default() -> Self {
        Recipe {
            cipher: "aes-256-cbc".to_string(),
            key_len: 32,
            mode: "cbc".to_string(),
            iv_len: 16,
            kdf: "evp".to_string(),
            digest: "md5".to_string(),
            iterations: 1,
            salt_len: 8,
            nosalt: false,
            base64: false,
            zlib: false,
            nopad: false,
            key_hex: String::new(),
            iv_hex: String::new(),
            salt_hex: String::new(),
            salt: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Spec {
    pub cipher: Option<String>,
    pub key_len: Option<usize>,
    pub iv_len: Option<usize>,
    pub mode: Option<String>,
    pub kdf: Option<String>,
    pub digest: Option<String>,
    pub iterations: Option<i64>,
    pub salt_len: Option<i64>,
    pub nosalt: Option<bool>,
    pub base64: Option<bool>,
    pub zlib: Option<bool>,
    pub nopad: Option<bool>,
    pub key_hex: Option<String>,
    pub iv_hex: Option<String>,
    pub salt_hex: Option<String>,
    pub salt: Option<Vec<u8>>,
}

impl Spec {
    fn has_overrides(&self) -> bool {
        self.cipher.is_some()
            || self.key_len.is_some()
            || self.iv_len.is_some()
            || self.mode.is_some()
            || self.kdf.is_some()
            || self.digest.is_some()
            || self.iterations.is_some()
            || self.salt_len.is_some()
            || self.nosalt.is_some()
            || self.base64.is_some()
            || self.zlib.is_some()
            || self.nopad.is_some()
            || self.key_hex.is_some()
            || self.iv_hex.is_some()
            || self.salt_hex.is_some()
            || self.salt.is_some()
    }
}

fn apply_spec_fields(out: &mut Recipe, spec: &Spec, dimensions: bool, globals: bool) {
    if dimensions {
        if let Some(cipher) = &spec.cipher {
            out.cipher = cipher.clone();
        }
        if let Some(kdf) = &spec.kdf {
            out.kdf = kdf.clone();
        }
        if let Some(digest) = &spec.digest {
            out.digest = digest.clone();
        }
        if let Some(iterations) = spec.iterations {
            out.iterations = iterations.max(1) as u64;
        }
        if let Some(salt_len) = spec.salt_len {
            out.salt_len = salt_len.max(0) as u64;
        }
    }
    if globals {
        if let Some(key_len) = spec.key_len {
            out.key_len = key_len;
        }
        if let Some(iv_len) = spec.iv_len {
            out.iv_len = iv_len;
        }
        if let Some(mode) = &spec.mode {
            out.mode = mode.clone();
        }
        if let Some(value) = spec.nosalt {
            out.nosalt = value;
        }
        if let Some(value) = spec.base64 {
            out.base64 = value;
        }
        if let Some(value) = spec.zlib {
            out.zlib = value;
        }
        if let Some(value) = spec.nopad {
            out.nopad = value;
        }
        if let Some(value) = &spec.key_hex {
            out.key_hex = value.clone();
        }
        if let Some(value) = &spec.iv_hex {
            out.iv_hex = value.clone();
        }
        if let Some(value) = &spec.salt_hex {
            out.salt_hex = value.clone();
        }
        if let Some(value) = &spec.salt {
            out.salt = value.clone();
        }
    }
}

fn finalize_recipe(mut out: Recipe) -> Recipe {
    let info = parse_cipher(Some(&out.cipher));
    if info.mode != "unknown" {
        out.cipher = info.name;
        out.key_len = info.key_len;
        out.mode = info.mode;
        out.iv_len = info.iv_len;
    }
    if out.iterations == 0 {
        out.iterations = 1;
    }
    out.key_hex = out.key_hex.clone();
    out.iv_hex = out.iv_hex.clone();
    out.salt_hex = out.salt_hex.clone();
    out
}

fn default_templates() -> Vec<Recipe> {
    let groups: &[(&str, &str, u64, u64, &[&str])] = &[
        (
            "evp",
            "md5",
            1,
            8,
            &["aes-256-cbc", "aes-256-ctr", "aes-128-cbc", "aes-128-ctr"],
        ),
        (
            "evp",
            "sha256",
            1,
            8,
            &["aes-256-cbc", "aes-256-ctr", "aes-128-cbc", "aes-128-ctr"],
        ),
        (
            "pbkdf2",
            "sha256",
            10000,
            8,
            &["aes-256-cbc", "aes-256-ctr", "aes-128-cbc", "aes-128-ctr"],
        ),
        ("pbkdf2", "sha256", 10000, 16, &["aes-256-cbc", "aes-256-ctr"]),
        ("pbkdf2", "sha256", 1000, 8, &["aes-256-cbc", "aes-128-cbc"]),
        ("pbkdf2", "sha256", 100000, 8, &["aes-256-cbc", "aes-128-cbc"]),
        ("evp", "md5", 1, 16, &["aes-256-cbc", "aes-256-ctr"]),
        ("evp", "sha256", 1, 16, &["aes-256-cbc", "aes-256-ctr"]),
        ("pbkdf2", "sha256", 1000, 16, &["aes-256-cbc"]),
        ("pbkdf2", "sha256", 100000, 16, &["aes-256-cbc"]),
    ];
    let mut out = Vec::new();
    for (kdf, digest, iterations, salt_len, ciphers) in groups {
        for cipher in *ciphers {
            let mut recipe = Recipe::default();
            recipe.cipher = (*cipher).to_string();
            recipe.kdf = (*kdf).to_string();
            recipe.digest = (*digest).to_string();
            recipe.iterations = *iterations;
            recipe.salt_len = *salt_len;
            out.push(recipe);
        }
    }
    out
}

pub fn recipe_candidates(spec: Option<&Spec>) -> Vec<Recipe> {
    let mut recipes: Vec<Recipe> = Vec::new();
    if let Some(spec) = spec {
        if spec.has_overrides() {
            let mut first = Recipe::default();
            apply_spec_fields(&mut first, spec, true, true);
            recipes.push(finalize_recipe(first));
        }
    }
    for template in default_templates() {
        let mut merged = template;
        if let Some(spec) = spec {
            apply_spec_fields(&mut merged, spec, false, true);
        }
        recipes.push(finalize_recipe(merged));
    }
    let mut unique: Vec<Recipe> = Vec::new();
    for item in recipes {
        if unique.iter().any(|existing| existing == &item) {
            continue;
        }
        unique.push(item);
        if unique.len() >= MAX_RECIPES {
            break;
        }
    }
    unique
}

// ---------------------------------------------------------------------------
// Envelope detection
// ---------------------------------------------------------------------------

pub fn explicit_salt_from_spec(spec: Option<&Spec>) -> Option<Vec<u8>> {
    let spec = spec?;
    if let Some(salt_hex) = &spec.salt_hex {
        if !salt_hex.is_empty() {
            let cleaned: String = salt_hex
                .chars()
                .filter(|ch| !matches!(ch, ' ' | ':' | ',' | '-'))
                .collect();
            let cleaned = if cleaned.to_lowercase().starts_with("0x") {
                &cleaned[2..]
            } else {
                &cleaned[..]
            };
            if let Ok(raw) = hex::decode(cleaned) {
                if !raw.is_empty() {
                    return Some(raw);
                }
            }
        }
    }
    if let Some(salt) = &spec.salt {
        if !salt.is_empty() {
            return Some(salt.clone());
        }
    }
    None
}

fn detect_inner(raw: &[u8], salt_len: usize, spec: Option<&Spec>) -> Option<OpenSslEnvelope> {
    if raw.starts_with(ENVELOPE_MAGIC) && raw.len() >= ENVELOPE_MAGIC.len() + salt_len {
        let start = ENVELOPE_MAGIC.len();
        return Some(OpenSslEnvelope {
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
        if !decoded.starts_with(ENVELOPE_MAGIC) {
            continue;
        }
        let start = ENVELOPE_MAGIC.len();
        if decoded.len() < start + salt_len {
            continue;
        }
        let mut trailing = Vec::new();
        let cleaned: Vec<u8> = raw
            .iter()
            .copied()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        let mut run_end = 0usize;
        while run_end < cleaned.len() && is_b64_run(cleaned[run_end]) {
            run_end += 1;
        }
        if run_end > 0 && run_end < cleaned.len() {
            trailing = cleaned[run_end..].to_vec();
        }
        return Some(OpenSslEnvelope {
            salt: decoded[start..start + salt_len].to_vec(),
            ciphertext: decoded[start + salt_len..].to_vec(),
            salted: true,
            encoding: "base64".to_string(),
            salt_len,
            marker: BASE64_MAGIC.to_string(),
            trailing,
        });
    }
    let explicit = explicit_salt_from_spec(spec);
    if let Some(explicit) = explicit {
        let mut body = raw.to_vec();
        let mut encoding = "raw".to_string();
        if spec.and_then(|item| item.base64).unwrap_or(false) {
            for (decoded, label) in decode_base64_candidates(raw) {
                if label != "raw" && !decoded.is_empty() {
                    body = decoded;
                    encoding = "base64".to_string();
                    break;
                }
            }
        }
        if !body.is_empty() {
            return Some(OpenSslEnvelope {
                salt: explicit.clone(),
                ciphertext: body,
                salted: false,
                encoding,
                salt_len: explicit.len(),
                marker: "explicit-S".to_string(),
                trailing: Vec::new(),
            });
        }
    }
    None
}

pub fn detect_envelope(
    data: &[u8],
    salt_len: usize,
    spec: Option<&Spec>,
) -> Option<OpenSslEnvelope> {
    if data.is_empty() {
        return None;
    }
    let salt_len = salt_len.min(16);
    if let Some(inflated) = safe_inflate(data, MAX_INFLATE_BYTES) {
        if inflated != data {
            if let Some(env) = detect_inner(&inflated, salt_len, spec) {
                return Some(env);
            }
        }
    }
    detect_inner(data, salt_len, spec)
}

// ---------------------------------------------------------------------------
// Plaintext classification
// ---------------------------------------------------------------------------

const SIG_KEYS: &[&str] = &[
    "zip",
    "gzip",
    "png",
    "pdf",
    "elf",
    "sqlite",
    "pem",
    "json",
    "xml",
    "utf8_text",
    "high_printable",
];

#[derive(Debug, Clone, Default)]
pub struct ClassifyResult {
    pub zip: bool,
    pub gzip: bool,
    pub png: bool,
    pub pdf: bool,
    pub elf: bool,
    pub sqlite: bool,
    pub pem: bool,
    pub json: bool,
    pub xml: bool,
    pub utf8_text: bool,
    pub high_printable: bool,
    pub flag: bool,
    pub signatures: Vec<String>,
    pub printable_ratio: f64,
    pub ratio: f64,
    pub noise: f64,
    pub flags: Vec<String>,
    pub score: f64,
}

impl ClassifyResult {
    fn has_binary_magic(&self) -> bool {
        self.zip || self.gzip || self.png || self.pdf || self.elf || self.sqlite
    }
}

fn round_decimals(value: f64, decimals: u32) -> f64 {
    let factor = 10f64.powi(decimals as i32);
    (value * factor).round() / factor
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn classify_payload(data: &[u8]) -> ClassifyResult {
    let body = data;
    let mut found: [bool; 11] = [false; 11];
    let head = &body[..body.len().min(512)];
    let signatures_map: &[(&str, &[&[u8]])] = &[
        ("zip", &[b"PK\x03\x04", b"PK\x05\x06"]),
        ("gzip", &[b"\x1f\x8b\x08"]),
        ("png", &[b"\x89PNG\r\n\x1a\n"]),
        ("pdf", &[b"%PDF-"]),
        ("elf", &[b"\x7fELF"]),
        ("sqlite", &[b"SQLite format 3\x00"]),
        ("pem", &[b"-----BEGIN "]),
    ];
    for (name, magics) in signatures_map {
        let value = magics
            .iter()
            .any(|magic| body.starts_with(magic) || contains_bytes(head, magic));
        let index = SIG_KEYS.iter().position(|key| key == name).unwrap();
        found[index] = value;
    }
    let (text, utf8_ok) = match std::str::from_utf8(body) {
        Ok(text) => (text.to_string(), true),
        Err(_) => (String::from_utf8_lossy(body).to_string(), false),
    };
    let stripped: String = text
        .chars()
        .skip_while(|ch| ch.is_whitespace())
        .take(256)
        .collect::<String>()
        .to_lowercase();
    let text_head: String = text.chars().take(256).collect();
    let json = utf8_ok
        && (stripped.starts_with('{') || stripped.starts_with('['))
        && text_head.contains('"');
    let xml = (utf8_ok && stripped.starts_with("<?xml"))
        || (utf8_ok && stripped.starts_with('<') && text_head.contains('>'));
    let mut good = 0usize;
    let mut noise = 0usize;
    for &byte in body {
        if (32..127).contains(&byte) || matches!(byte, 9 | 10 | 13) {
            good += 1;
        } else if byte > 127 && utf8_ok {
            good += 1;
        } else {
            noise += 1;
        }
    }
    let printable_ratio = good as f64 / body.len().max(1) as f64;
    let high_printable = !body.is_empty() && printable_ratio >= 0.85;
    let utf8_text = utf8_ok && high_printable;
    let flags = codec::find_flags(&text);
    let has_flag = !flags.is_empty();
    let mut score = printable_ratio * 10.0;
    let found_zip = found[SIG_KEYS.iter().position(|k| *k == "zip").unwrap()];
    let found_gzip = found[SIG_KEYS.iter().position(|k| *k == "gzip").unwrap()];
    let found_png = found[SIG_KEYS.iter().position(|k| *k == "png").unwrap()];
    let found_pdf = found[SIG_KEYS.iter().position(|k| *k == "pdf").unwrap()];
    let found_elf = found[SIG_KEYS.iter().position(|k| *k == "elf").unwrap()];
    let found_sqlite = found[SIG_KEYS.iter().position(|k| *k == "sqlite").unwrap()];
    let found_pem = found[SIG_KEYS.iter().position(|k| *k == "pem").unwrap()];
    if found_zip || found_gzip || found_png || found_pdf || found_elf || found_sqlite {
        score += 60.0;
    }
    if found_pem {
        score += 25.0;
    }
    if json || xml {
        score += 20.0;
    }
    if has_flag {
        score += 25.0;
    }
    found[SIG_KEYS.iter().position(|k| *k == "json").unwrap()] = json;
    found[SIG_KEYS.iter().position(|k| *k == "xml").unwrap()] = xml;
    found[SIG_KEYS.iter().position(|k| *k == "utf8_text").unwrap()] = utf8_text;
    found[SIG_KEYS.iter().position(|k| *k == "high_printable").unwrap()] = high_printable;
    let mut signatures = Vec::new();
    for (index, name) in SIG_KEYS.iter().enumerate() {
        if found[index] {
            signatures.push((*name).to_string());
        }
    }
    let mut result = ClassifyResult {
        zip: found_zip,
        gzip: found_gzip,
        png: found_png,
        pdf: found_pdf,
        elf: found_elf,
        sqlite: found_sqlite,
        pem: found_pem,
        json,
        xml,
        utf8_text,
        high_printable,
        flag: has_flag,
        signatures,
        printable_ratio: round_decimals(printable_ratio, 4),
        ratio: round_decimals(printable_ratio, 4),
        noise: round_decimals(noise as f64 / body.len().max(1) as f64, 4),
        flags,
        score: round_decimals(score, 3),
    };
    if result.flags.is_empty() {
        result.flag = false;
    }
    result
}

pub fn looks_like_generated_text(name: &str, data: &[u8]) -> bool {
    let base = name
        .rsplit(|ch| ch == '\\' || ch == '/')
        .next()
        .unwrap_or("")
        .to_lowercase();
    if base == "job.json"
        || base.ends_with("_readme.txt")
        || base == "readme.txt"
        || base.starts_with("findings.")
        || (base.starts_with("report")
            && (base.ends_with(".txt") || base.ends_with(".md") || base.ends_with(".html")))
    {
        return true;
    }
    let body = data;
    if body.is_empty() {
        return false;
    }
    if contains_bytes(body, ENVELOPE_MAGIC) || contains_bytes(body, BASE64_MAGIC.as_bytes()) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    if text.trim().is_empty() {
        return false;
    }
    let chars: Vec<char> = text.chars().collect();
    let printable = chars
        .iter()
        .filter(|&&ch| codec::is_printable_char(ch) || matches!(ch, '\r' | '\n' | '\t'))
        .count() as f64
        / chars.len() as f64;
    if printable < 0.85 {
        return false;
    }
    let compact = text.trim();
    let compact_chars: Vec<char> = compact.chars().collect();
    if compact_chars.len() >= 24
        && compact_chars.iter().all(|ch| {
            ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '_' | '-')
        })
    {
        return false;
    }
    true
}

fn acceptable(plain: &[u8], cls: &ClassifyResult, flags: &[String]) -> bool {
    if plain.is_empty() || plain.len() < 4 {
        return false;
    }
    if !flags.is_empty() {
        return true;
    }
    if cls.has_binary_magic() || cls.pem || cls.json || cls.xml {
        return true;
    }
    if cls.utf8_text && cls.printable_ratio >= 0.9 && cls.noise <= 0.05 && plain.len() >= 8 {
        return true;
    }
    false
}

fn to_bytes_hex(value: &str) -> Option<Vec<u8>> {
    if value.is_empty() {
        return None;
    }
    let lowered = value.to_lowercase();
    let mut cleaned = String::new();
    let mut index = 0usize;
    let bytes = value.as_bytes();
    while index < bytes.len() {
        if index + 1 < bytes.len()
            && lowered.as_bytes()[index] == b'0'
            && lowered.as_bytes()[index + 1] == b'x'
        {
            index += 2;
            continue;
        }
        let ch = bytes[index] as char;
        if !ch.is_ascii_whitespace() && !matches!(ch, ':' | ',' | '-') {
            cleaned.push(ch);
        }
        index += 1;
    }
    if cleaned.is_empty() {
        return None;
    }
    hex::decode(cleaned).ok()
}

fn variants(
    data: &[u8],
    recipe: &Recipe,
    spec: &Spec,
    salt_len: usize,
    explicit_salt: Option<&[u8]>,
) -> Vec<(Vec<u8>, String, usize, Option<Vec<u8>>)> {
    let mut result: Vec<(Vec<u8>, String, usize, Option<Vec<u8>>)> = Vec::new();
    let mut add = |env: Option<OpenSslEnvelope>| {
        if let Some(env) = env {
            if env.ciphertext.is_empty() {
                return;
            }
            result.push((env.ciphertext.clone(), env.encoding.clone(), env.salt_len, None));
            if let Some(explicit) = explicit_salt {
                result.push((
                    env.ciphertext.clone(),
                    env.encoding.clone(),
                    explicit.len(),
                    Some(explicit.to_vec()),
                ));
            }
        }
    };
    add(detect_envelope(data, salt_len, Some(spec)));
    if spec.salt_len.is_none() && (salt_len == 8 || salt_len == 16) {
        let other = if salt_len == 8 { 16 } else { 8 };
        add(detect_envelope(data, other, Some(spec)));
    }
    if result.is_empty() {
        let mut bodies: Vec<(Vec<u8>, String)> = vec![(data.to_vec(), "raw".to_string())];
        if recipe.base64 {
            for (decoded, label) in decode_base64_candidates(data) {
                if label != "raw" && !decoded.is_empty() {
                    bodies.push((decoded, "base64".to_string()));
                }
            }
        }
        for (body, encoding) in bodies {
            result.push((
                body,
                encoding,
                explicit_salt.map(|s| s.len()).unwrap_or(0),
                explicit_salt.map(|s| s.to_vec()),
            ));
        }
    }
    result
}

#[derive(Debug, Clone)]
pub struct DecryptResult {
    pub plaintext: Vec<u8>,
    pub recipe: Recipe,
    pub envelope: OpenSslEnvelope,
    pub score: f64,
    pub flags: Vec<String>,
    pub signatures: Vec<String>,
}

pub fn decrypt_envelope(
    data: &[u8],
    password: &[u8],
    spec: Option<&Spec>,
    max_recipes: usize,
) -> Option<DecryptResult> {
    if data.is_empty() {
        return None;
    }
    let empty_spec = Spec::default();
    let spec = spec.unwrap_or(&empty_spec);
    let limit = max_recipes.clamp(1, 64);
    let nosalt = spec.nosalt.unwrap_or(false);
    let explicit_salt = explicit_salt_from_spec(Some(spec));
    let inflated = safe_inflate(data, MAX_INFLATE_BYTES);
    let mut source = if let Some(inflated) = inflated {
        inflated
    } else {
        data.to_vec()
    };
    if !nosalt
        && detect_envelope(&source, 8, Some(spec)).is_none()
        && detect_envelope(&source, 16, Some(spec)).is_none()
    {
        if detect_envelope(data, 8, Some(spec)).is_none()
            && detect_envelope(data, 16, Some(spec)).is_none()
        {
            return None;
        }
        source = data.to_vec();
    }
    for recipe in recipe_candidates(Some(spec)).into_iter().take(limit) {
        let salt_len = if recipe.salt_len == 0 {
            8
        } else {
            recipe.salt_len as usize
        };
        let explicit_key = to_bytes_hex(&recipe.key_hex);
        let explicit_iv = to_bytes_hex(&recipe.iv_hex);
        for (ciphertext, encoding, actual_salt_len, salt_override) in
            variants(&source, &recipe, spec, salt_len, explicit_salt.as_deref())
        {
            let candidate = (|| -> Option<DecryptResult> {
                let (key, mut iv) = if let Some(key) = &explicit_key {
                    (key.clone(), explicit_iv.clone().unwrap_or_default())
                } else {
                    let salt = if let Some(override_salt) = &salt_override {
                        override_salt.clone()
                    } else {
                        detect_envelope(&source, actual_salt_len, Some(spec))
                            .map(|env| env.salt)
                            .unwrap_or_default()
                    };
                    let (key, iv) = derive_key_iv(
                        password,
                        &salt,
                        recipe.key_len,
                        recipe.iv_len,
                        &recipe.kdf,
                        &recipe.digest,
                        recipe.iterations as i64,
                    )
                    .ok()?;
                    (key, iv)
                };
                if recipe.mode == "ecb" {
                    iv.clear();
                }
                let mut plain = decrypt_bytes(
                    &ciphertext,
                    &key,
                    &iv,
                    &recipe.mode,
                    recipe.key_len,
                    !recipe.nopad,
                )?;
                if plain.is_empty() {
                    return None;
                }
                if recipe.zlib || looks_zlib(&plain) {
                    if let Some(expanded) = safe_inflate(&plain, MAX_INFLATE_BYTES) {
                        plain = expanded;
                    }
                }
                let cls = classify_payload(&plain);
                let mut flags = cls.flags.clone();
                for flag in codec::find_flags(&String::from_utf8_lossy(&plain)) {
                    if !flags.contains(&flag) {
                        flags.push(flag);
                    }
                }
                if !acceptable(&plain, &cls, &flags) {
                    return None;
                }
                let envelope = detect_envelope(&source, actual_salt_len, Some(spec));
                let env_dict = match envelope {
                    Some(env)
                        if salt_override.is_none() || env.marker != "explicit-S" =>
                    {
                        env
                    }
                    _ => OpenSslEnvelope {
                        salt: salt_override.clone().unwrap_or_default(),
                        ciphertext: ciphertext.clone(),
                        salted: false,
                        encoding: encoding.clone(),
                        salt_len: actual_salt_len,
                        marker: if salt_override.is_some() {
                            "explicit-S".to_string()
                        } else {
                            "nosalt".to_string()
                        },
                        trailing: Vec::new(),
                    },
                };
                let score = cls.score + if !flags.is_empty() { 25.0 } else { 0.0 };
                Some(DecryptResult {
                    plaintext: plain,
                    recipe: recipe.clone(),
                    envelope: env_dict,
                    score,
                    flags,
                    signatures: cls.signatures.clone(),
                })
            })();
            if let Some(result) = candidate {
                return Some(result);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_w1f::{aes_cbc_encrypt, aes_ctr_crypt, aes_ecb_encrypt, evp_bytes_to_key};

    const FLAG: &[u8] = b"flag{openssl-enc-stdlib-core}\n";

    fn seal(
        plaintext: &[u8],
        password: &str,
        cipher: &str,
        kdf: &str,
        digest: &str,
        iterations: i64,
        salt: &[u8],
        base64_out: bool,
    ) -> Vec<u8> {
        let info = parse_cipher(Some(cipher));
        let (key, iv) = if kdf == "pbkdf2" {
            let material =
                crypto::pbkdf2_hmac(digest, password.as_bytes(), salt, iterations as u32, info.key_len + info.iv_len)
                    .unwrap();
            (
                material[..info.key_len].to_vec(),
                material[info.key_len..info.key_len + info.iv_len].to_vec(),
            )
        } else {
            let dgst = digest.replace('-', "").replace('_', "");
            evp_bytes_to_key(password.as_bytes(), Some(salt), info.key_len, info.iv_len, &dgst).unwrap()
        };
        let body = match info.mode.as_str() {
            "cbc" => aes_cbc_encrypt(plaintext, &key, &iv, true).unwrap(),
            "ecb" => aes_ecb_encrypt(plaintext, &key, true).unwrap(),
            _ => aes_ctr_crypt(plaintext, &key, &iv).unwrap(),
        };
        let mut blob = ENVELOPE_MAGIC.to_vec();
        blob.extend_from_slice(salt);
        blob.extend_from_slice(&body);
        if base64_out {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(blob).into_bytes()
        } else {
            blob
        }
    }

    #[test]
    fn cipher_and_recipes() {
        let info = parse_cipher(Some("aes-256-cbc"));
        assert_eq!(info.key_len, 32);
        assert_eq!(info.mode, "cbc");
        assert_eq!(info.iv_len, 16);
        let info = parse_cipher(Some("aes128ctr"));
        assert_eq!(info.key_len, 16);
        assert_eq!(info.mode, "ctr");
        let info = parse_cipher(Some("-aes-192-ecb"));
        assert_eq!(info.key_len, 24);
        assert_eq!(info.iv_len, 0);
        assert_eq!(parse_cipher(Some("des-ede3-cbc")).mode, "unknown");
        assert_eq!(parse_cipher(Some("aes-256-gcm")).mode, "unknown");
        let recipes = recipe_candidates(None);
        assert_eq!(recipes.len(), 24);
        let spec = Spec {
            cipher: Some("aes-192-ecb".to_string()),
            kdf: Some("pbkdf2".to_string()),
            digest: Some("sha256".to_string()),
            iterations: Some(500),
            salt_len: Some(16),
            zlib: Some(true),
            ..Default::default()
        };
        let recipes = recipe_candidates(Some(&spec));
        assert_eq!(recipes[0].cipher, "aes-192-ecb");
        assert_eq!(recipes[0].key_len, 24);
        assert_eq!(recipes[0].mode, "ecb");
        assert_eq!(recipes[0].iterations, 500);
        assert_eq!(recipes[0].salt_len, 16);
        assert!(recipes[0].zlib);
    }

    #[test]
    fn decrypt_raw_and_base64() {
        let blob = seal(FLAG, "pw", "aes-256-cbc", "evp", "md5", 1, b"\x01\x02\x03\x04\x05\x06\x07\x08", false);
        let result = decrypt_envelope(&blob, b"pw", None, 24).unwrap();
        assert_eq!(result.plaintext, FLAG);
        assert_eq!(result.recipe.digest, "md5");
        assert_eq!(result.envelope.marker, "Salted__");
        assert!(result.flags.contains(&"flag{openssl-enc-stdlib-core}".to_string()));

        let raw = seal(FLAG, "pw", "aes-128-cbc", "evp", "md5", 1, b"\x01\x02\x03\x04\x05\x06\x07\x08", false);
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
        let spec = Spec {
            cipher: Some("aes-128-cbc".to_string()),
            ..Default::default()
        };
        let result = decrypt_envelope(b64.as_bytes(), b"pw", Some(&spec), 24).unwrap();
        assert_eq!(result.plaintext, FLAG);
        assert_eq!(result.recipe.key_len, 16);
        assert_eq!(detect_envelope(b64.as_bytes(), 8, None).unwrap().encoding, "base64");

        let blob = seal(FLAG, "pw", "aes-256-ctr", "evp", "md5", 1, b"\x01\x02\x03\x04\x05\x06\x07\x08", false);
        let spec = Spec {
            cipher: Some("aes-256-ctr".to_string()),
            ..Default::default()
        };
        let result = decrypt_envelope(&blob, b"pw", Some(&spec), 24).unwrap();
        assert_eq!(result.plaintext, FLAG);
    }

    #[test]
    fn pbkdf2_explicit_salt_nosalt_and_zlib() {
        let blob = seal(FLAG, "pw", "aes-256-cbc", "pbkdf2", "sha256", 10000, &[0u8; 8], false);
        let spec = Spec {
            cipher: Some("aes-256-cbc".to_string()),
            kdf: Some("pbkdf2".to_string()),
            digest: Some("sha256".to_string()),
            iterations: Some(10000),
            salt_len: Some(8),
            ..Default::default()
        };
        let result = decrypt_envelope(&blob, b"pw", Some(&spec), 24).unwrap();
        assert_eq!(result.plaintext, FLAG);

        let salt = [0xaa_u8; 8];
        let (key, iv) = evp_bytes_to_key(b"pw", Some(&salt), 32, 16, "md5").unwrap();
        let body = aes_cbc_encrypt(FLAG, &key, &iv, true).unwrap();
        let spec = Spec {
            cipher: Some("aes-256-cbc".to_string()),
            salt_hex: Some(hex::encode(salt)),
            ..Default::default()
        };
        let result = decrypt_envelope(&body, b"pw", Some(&spec), 24).unwrap();
        assert_eq!(result.plaintext, FLAG);
        assert_eq!(result.envelope.marker, "explicit-S");

        let key = [0x33_u8; 32];
        let iv = [0x44_u8; 16];
        let body = aes_cbc_encrypt(FLAG, &key, &iv, true).unwrap();
        let spec = Spec {
            nosalt: Some(true),
            cipher: Some("aes-256-cbc".to_string()),
            key_hex: Some(hex::encode(key)),
            iv_hex: Some(hex::encode(iv)),
            ..Default::default()
        };
        let result = decrypt_envelope(&body, b"ignored", Some(&spec), 24).unwrap();
        assert_eq!(result.plaintext, FLAG);
        assert_eq!(result.envelope.marker, "nosalt");

        let compressed = {
            use flate2::write::ZlibEncoder;
            use std::io::Write;
            let mut encoder = ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(FLAG).unwrap();
            encoder.finish().unwrap()
        };
        let blob = seal(&compressed, "pw", "aes-256-cbc", "pbkdf2", "sha256", 10000, &[0u8; 8], false);
        let spec = Spec {
            cipher: Some("aes-256-cbc".to_string()),
            kdf: Some("pbkdf2".to_string()),
            zlib: Some(true),
            ..Default::default()
        };
        let result = decrypt_envelope(&blob, b"pw", Some(&spec), 24).unwrap();
        assert_eq!(result.plaintext, FLAG);

        let env = seal(FLAG, "pw", "aes-256-cbc", "pbkdf2", "sha256", 10000, &[0u8; 8], false);
        let outer = {
            use flate2::write::ZlibEncoder;
            use std::io::Write;
            let mut encoder = ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(&env).unwrap();
            encoder.finish().unwrap()
        };
        let result = decrypt_envelope(&outer, b"pw", None, 24).unwrap();
        assert_eq!(result.plaintext, FLAG);
    }

    #[test]
    fn classify_and_generated_text() {
        let cls = classify_payload(b"hello flag{abc123} world\n");
        assert!(cls.utf8_text);
        assert!(cls.high_printable);
        assert!(cls.flags.contains(&"flag{abc123}".to_string()));
        assert!(cls.score > 10.0);
        assert!(classify_payload(b"PK\x03\x04rest").zip);
        assert!(classify_payload(b"{\"a\": 1}").json);
        assert!(classify_payload(b"<?xml version='1.0'?><a/>").xml);
        assert!(looks_like_generated_text("c2_README.txt", b"# notes\nplain text\n"));
        assert!(looks_like_generated_text("job.json", b"{}"));
        assert!(!looks_like_generated_text(
            "blob.bin",
            &seal(FLAG, "pw", "aes-256-cbc", "evp", "md5", 1, &[1u8; 8], false)
        ));
        assert!(decrypt_envelope(b"just plain text", b"pw", None, 24).is_none());
    }
}
