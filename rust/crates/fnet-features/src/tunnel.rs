//! Covert-channel reassembly helpers (port of ``fnet/utils/tunnel.py``).
//!
//! Pure helpers that decode and stitch chunks DNS or ICMP tunnels split
//! across packets.  Malformed input yields best-effort results instead of
//! errors.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use sha2::{Digest, Sha256};

use fnet_core::flag::{canonical_flag, find_flags as codec_find_flags};
use fnet_core::pcap::{hex_to_bytes, to_text};

use crate::codec::{b32decode_strict, b64decode_strict, unquote_to_bytes};
use crate::util::{py_round, OrderedMap};

pub const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_MISSING: i64 = 10_000;

pub const FLAG_PREFIXES: &[&str] = &[
    "flag", "ctf", "nssctf", "ctfshow", "picoctf", "dasctf", "moectf", "hgame", "flagx",
    "n1ctf", "idf", "begin", "sctf", "iscc", "buuctf", "qwb", "de1ctf", "hfctf", "antctf",
    "starctf",
];

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const CHANNEL_MIN: i64 = 32;
const CHANNEL_MAX: i64 = 126;
const CHANNEL_MIN_SAMPLES: usize = 8;
const CHANNEL_MIN_RATIO: f64 = 0.9;
const CHANNEL_MIN_DISTINCT: usize = 6;
const CHANNEL_MIN_QUALITY: f64 = 0.9;
const CHANNEL_MIN_TEXT: usize = 8;
const TIMING_MIN_SAMPLES: usize = 24;
const TIMING_MIN_SPLIT: f64 = 0.2;
const TIMING_MIN_SEPARATION: f64 = 1.5;

fn flag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(&format!(
            r"(?i)(?:{})\{{[^{{}}\r\n]{{1,300}}\}}",
            FLAG_PREFIXES.join("|")
        ))
        .unwrap()
    })
}

fn flag_loose_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(&format!(
            r"(?i)(?:{})\{{[^{{}}\r\n]{{1,300}}\}}",
            FLAG_PREFIXES.join("|")
        ))
        .unwrap()
    })
}

fn b64_std_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9+/]+$").unwrap())
}

fn b64_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]+$").unwrap())
}

fn b32_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z2-7]+=*$").unwrap())
}

fn hex_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9A-Fa-f]+$").unwrap())
}

fn seq_of_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^0*(\d{1,6})[-_/ ]?(?:of|/)[-_/ ]?0*(\d{1,6})$").unwrap())
}

fn seq_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:seq|chunk|part|packet|pkt|frag|seg|idx|id|p|n|c|f|x)[-_ ]?0*(\d{1,6})$")
            .unwrap()
    })
}

fn prefix_of_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:seq|chunk|part|packet|pkt|frag|seg|idx|id|p|n|c|f|x)[-_ ]?0*(\d{1,6})[-_ ]?of[-_ ]?0*(\d{1,6})$").unwrap()
    })
}

fn pure_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^0*(\d{1,6})$").unwrap())
}

fn letter_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z]$").unwrap())
}

fn icmp_ident_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)^([A-Za-z0-9]{1,8})[:|](.+)$").unwrap())
}

#[derive(Debug, Clone, Default)]
pub struct Chunk {
    pub index: Option<i64>,
    pub total: Option<i64>,
    pub data: Vec<u8>,
    pub encoding: String,
    pub label: String,
    pub frame: String,
    pub time: f64,
    pub session: String,
}

#[derive(Debug, Clone, Default)]
pub struct ByteProfile {
    pub length: usize,
    pub printable_ratio: f64,
    pub entropy: f64,
    pub aligned_16: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CipherProfile {
    pub profile: ByteProfile,
    pub encoding: String,
}

#[derive(Debug, Clone, Default)]
pub struct DecodedAssembled {
    pub data: Vec<u8>,
    pub encoding: String,
    pub text: String,
    pub flags: Vec<String>,
    pub encrypted: bool,
    pub cipher: Option<CipherProfile>,
}

#[derive(Debug, Clone, Default)]
pub struct Layer {
    pub encoding: String,
    pub text: String,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ChannelResult {
    pub channel: bool,
    pub values: Vec<f64>,
    pub text: String,
    pub printable_ratio: f64,
    pub decodings: Vec<Layer>,
    pub decoded_text: String,
    pub flags: Vec<String>,
    pub order: String,
    pub variant: String,
    pub unit: String,
}

pub fn latin1_encode_replace(text: &str) -> Vec<u8> {
    text.chars()
        .map(|ch| {
            let code = ch as u32;
            if code <= 255 {
                code as u8
            } else {
                b'?'
            }
        })
        .collect()
}

fn is_py_printable(ch: char) -> bool {
    if ch == ' ' {
        return true;
    }
    if ch.is_control() {
        return false;
    }
    !matches!(
        ch,
        '\u{2028}' | '\u{2029}' | '\u{00ad}' | '\u{200b}' | '\u{feff}'
    )
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

pub fn find_flags_text(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut found: Vec<String> = Vec::new();
    for value in codec_find_flags(text) {
        let prefix = value
            .split_once('{')
            .map(|(head, _)| head.to_lowercase())
            .unwrap_or_default();
        if FLAG_PREFIXES.contains(&prefix.as_str()) && !found.contains(&value) {
            found.push(value);
        }
    }
    let bytes = text.as_bytes();
    for mat in flag_re().find_iter(text) {
        let start = mat.start();
        if start > 0 && is_word_byte(bytes[start - 1]) {
            continue;
        }
        let value = mat.as_str().to_string();
        if !found.contains(&value) {
            found.push(value);
        }
    }
    found
}

pub fn find_flags_bytes(data: &[u8]) -> Vec<String> {
    if data.is_empty() {
        return Vec::new();
    }
    find_flags_text(&to_text(data))
}

pub fn find_flags_loose_text(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut found: Vec<String> = Vec::new();
    for mat in flag_loose_re().find_iter(text) {
        let value = mat.as_str().to_string();
        if !found.contains(&value) {
            found.push(value);
        }
    }
    found
}

pub fn find_flags_loose_bytes(data: &[u8]) -> Vec<String> {
    if data.is_empty() {
        return Vec::new();
    }
    find_flags_loose_text(&to_text(data))
}

fn plausible(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let (good, total) = match std::str::from_utf8(data) {
        Ok(text) => {
            let total = text.chars().count().max(1);
            let good = text
                .chars()
                .filter(|ch| is_py_printable(*ch) || matches!(ch, '\t' | '\r' | '\n'))
                .count();
            (good, total)
        }
        Err(_) => {
            let text = crate::codec::latin1(data);
            let total = text.chars().count().max(1);
            let good = text
                .chars()
                .filter(|ch| {
                    let code = *ch as u32;
                    (32..127).contains(&code) || matches!(ch, '\t' | '\r' | '\n')
                })
                .count();
            (good, total)
        }
    };
    if good as f64 / total as f64 >= 0.90 {
        return true;
    }
    flag_re().find_iter(&to_text(data)).next().is_some()
}

fn strip_ws(text: &str) -> String {
    text.chars().filter(|ch| !ch.is_whitespace()).collect()
}

fn add_candidate(
    results: &mut Vec<(String, Vec<u8>)>,
    seen: &mut HashSet<Vec<u8>>,
    encoding: &str,
    raw: Option<Vec<u8>>,
    check_plausible: bool,
) {
    let Some(raw) = raw else { return };
    if raw.is_empty() || seen.contains(&raw) || raw.len() > MAX_TOTAL_BYTES {
        return;
    }
    if check_plausible && !plausible(&raw) {
        return;
    }
    seen.insert(raw.clone());
    results.push((encoding.to_string(), raw));
}

fn decode_variants(label: &str, check_plausible: bool) -> Vec<(String, Vec<u8>)> {
    let label = label.trim();
    if label.is_empty() {
        return Vec::new();
    }
    let core = strip_ws(label);
    let mut results: Vec<(String, Vec<u8>)> = Vec::new();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let body = core.trim_end_matches('=');

    if body.chars().count() >= 4 && b64_std_re().is_match(body) {
        let mut padded = body.to_string();
        let pad = (4 - padded.len() % 4) % 4;
        padded.push_str(&"=".repeat(pad));
        if let Ok(raw) = b64decode_strict(&padded) {
            add_candidate(&mut results, &mut seen, "base64", Some(raw), check_plausible);
        }
    }
    if body.chars().count() >= 4 && b64_url_re().is_match(body) {
        let mut padded = body.replace('-', "+").replace('_', "/");
        let pad = (4 - padded.len() % 4) % 4;
        padded.push_str(&"=".repeat(pad));
        if let Ok(raw) = b64decode_strict(&padded) {
            add_candidate(&mut results, &mut seen, "base64url", Some(raw), check_plausible);
        }
    }
    if b32_re().is_match(&core) && core.trim_end_matches('=').chars().count() >= 8 {
        let mut upper = core.to_uppercase();
        let pad = (8 - upper.trim_end_matches('=').len() % 8) % 8;
        upper.push_str(&"=".repeat(pad));
        if let Ok(raw) = b32decode_strict(&upper) {
            add_candidate(&mut results, &mut seen, "base32", Some(raw), check_plausible);
        }
    }
    if core.chars().count() >= 8 && core.chars().count() % 2 == 0 && hex_re().is_match(&core) {
        let raw = hex_to_bytes(&core);
        add_candidate(&mut results, &mut seen, "hex", Some(raw), check_plausible);
    }
    if label.contains('%') {
        let raw = unquote_to_bytes(label);
        add_candidate(&mut results, &mut seen, "url", Some(raw), check_plausible);
    }
    results
}

pub fn decode_chunk(label: &str) -> Vec<(String, Vec<u8>)> {
    decode_variants(label, true)
}

fn decode_raw(label: &str) -> Vec<(String, Vec<u8>)> {
    decode_variants(label, false)
}

pub fn byte_profile(data: &[u8]) -> ByteProfile {
    let n = data.len();
    let printable = data
        .iter()
        .filter(|&&b| (32..127).contains(&b) || b == 9 || b == 10 || b == 13)
        .count();
    let printable_ratio = if n > 0 {
        printable as f64 / n as f64
    } else {
        0.0
    };
    let mut counts = [0u64; 256];
    let mut order: Vec<u8> = Vec::new();
    for &byte in data {
        if counts[byte as usize] == 0 {
            order.push(byte);
        }
        counts[byte as usize] += 1;
    }
    let entropy = if n > 0 {
        let total = n as f64;
        let mut acc = 0.0f64;
        for byte in &order {
            let p = counts[*byte as usize] as f64 / total;
            acc += -p * p.log2();
        }
        acc
    } else {
        0.0
    };
    ByteProfile {
        length: n,
        printable_ratio: py_round(printable_ratio, 4),
        entropy: py_round(entropy, 4),
        aligned_16: n > 0 && n % 16 == 0,
    }
}

fn looks_encrypted(data: &[u8]) -> bool {
    let profile = byte_profile(data);
    profile.length >= 32 && profile.printable_ratio < 0.5 && profile.entropy >= 7.5
}

pub fn decode_assembled(text: &str) -> DecodedAssembled {
    let mut result = DecodedAssembled::default();
    for (encoding, raw) in decode_raw(text) {
        let found = find_flags_bytes(&raw);
        if !found.is_empty() {
            result.text = to_text(&raw);
            result.data = raw;
            result.encoding = encoding;
            result.flags = found;
            return result;
        }
        if plausible(&raw) {
            result.text = to_text(&raw);
            result.data = raw;
            result.encoding = encoding;
            return result;
        }
        if (encoding == "base64" || encoding == "base64url") && looks_encrypted(&raw) {
            let profile = byte_profile(&raw);
            result.data = raw;
            result.encoding = encoding.clone();
            result.encrypted = true;
            result.cipher = Some(CipherProfile { profile, encoding });
            return result;
        }
    }
    result
}

fn printable_ratio_text(text: &str) -> f64 {
    if text.is_empty() {
        return 0.0;
    }
    let chars: Vec<char> = text.chars().collect();
    let good = chars
        .iter()
        .filter(|ch| {
            let code = **ch as u32;
            (32..127).contains(&code) || matches!(ch, '\t' | '\r' | '\n')
        })
        .count();
    good as f64 / chars.len() as f64
}

fn numeric_variants(numbers: &[i64]) -> Vec<(String, Vec<i64>)> {
    let mut out: Vec<(String, Vec<i64>)> = Vec::new();
    if numbers.is_empty() {
        return out;
    }
    let printable: Vec<i64> = numbers
        .iter()
        .copied()
        .filter(|v| (CHANNEL_MIN..=CHANNEL_MAX).contains(v))
        .collect();
    if !printable.is_empty() && printable.len() as f64 / numbers.len() as f64 >= CHANNEL_MIN_RATIO {
        out.push(("printable".to_string(), printable));
    }
    if numbers.iter().all(|v| (0..=255).contains(v)) {
        out.push(("raw".to_string(), numbers.to_vec()));
    }
    let mut dedup: Vec<i64> = Vec::new();
    for &value in numbers {
        if dedup.last().copied() != Some(value) {
            dedup.push(value);
        }
    }
    if !dedup.is_empty() && dedup != numbers {
        if dedup.iter().all(|v| (CHANNEL_MIN..=CHANNEL_MAX).contains(v)) {
            out.push(("dedup".to_string(), dedup.clone()));
        }
        if dedup.iter().all(|v| (0..=255).contains(v)) {
            out.push(("dedup_raw".to_string(), dedup));
        }
    }
    out
}

fn b64_index_variants(numbers: &[i64]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    if numbers.is_empty() {
        return out;
    }
    let mut dedup: Vec<i64> = Vec::new();
    for (index, &value) in numbers.iter().enumerate() {
        if index == 0 || value != numbers[index - 1] {
            dedup.push(value);
        }
    }
    for (suffix, sequence) in [("", numbers), ("-dedup", &dedup[..])] {
        if !suffix.is_empty() && sequence == numbers {
            continue;
        }
        if sequence.iter().all(|v| (0..=63).contains(v)) {
            let text: String = sequence
                .iter()
                .map(|v| B64_ALPHABET[*v as usize] as char)
                .collect();
            out.push((format!("b64-index{suffix}"), text));
        }
        if sequence.iter().all(|v| (1..=64).contains(v)) {
            let text: String = sequence
                .iter()
                .map(|v| B64_ALPHABET[(*v - 1) as usize] as char)
                .collect();
            out.push((format!("b64-index-1{suffix}"), text));
        }
    }
    out
}

fn peel_layers(sequence: &str) -> (String, Vec<Layer>, Vec<String>) {
    let mut layers: Vec<Layer> = Vec::new();
    let mut best = String::new();
    let mut found = find_flags_text(sequence);
    if found.is_empty() {
        found = find_flags_loose_text(sequence);
    }
    if !found.is_empty() {
        best = sequence.to_string();
    }
    let decoded = decode_assembled(sequence);
    if !decoded.text.is_empty() || !decoded.flags.is_empty() {
        let decoded_text = decoded.text.clone();
        let mut decoded_flags = decoded.flags.clone();
        if decoded_flags.is_empty() {
            decoded_flags = find_flags_loose_text(&decoded_text);
        }
        layers.push(Layer {
            encoding: if decoded.encoding.is_empty() {
                "text".to_string()
            } else {
                decoded.encoding.clone()
            },
            text: decoded_text.clone(),
            flags: decoded_flags.clone(),
        });
        if !decoded_flags.is_empty() || found.is_empty() {
            best = if decoded_text.is_empty() {
                sequence.to_string()
            } else {
                decoded_text
            };
            if !decoded_flags.is_empty() {
                found = decoded_flags;
            }
        }
    }
    if found.is_empty() && sequence.chars().count() % 4 != 0 {
        for ch in B64_ALPHABET.iter() {
            let probe = decode_assembled(&format!("{sequence}{}", *ch as char));
            let mut flags = probe.flags.clone();
            if flags.is_empty() {
                flags = find_flags_loose_text(&probe.text);
            }
            if flags.is_empty() {
                continue;
            }
            layers.push(Layer {
                encoding: format!(
                    "{}+尾部补全",
                    if probe.encoding.is_empty() {
                        "base64"
                    } else {
                        probe.encoding.as_str()
                    }
                ),
                text: probe.text.clone(),
                flags: flags.clone(),
            });
            best = if probe.text.is_empty() {
                sequence.to_string()
            } else {
                probe.text.clone()
            };
            found = flags;
            break;
        }
    }
    (best, layers, found)
}

struct Reading {
    score: f64,
    variant: String,
    order: String,
    text: String,
    decoded_text: String,
    layers: Vec<Layer>,
    flags: Vec<String>,
}

fn score_readings(candidates: &[(String, String, String)]) -> Option<Reading> {
    let mut best: Option<Reading> = None;
    for (variant, order, text) in candidates {
        let (decoded_text, layers, flags) = peel_layers(text);
        let quality = printable_ratio_text(&decoded_text);
        if flags.is_empty()
            && (quality < CHANNEL_MIN_QUALITY || decoded_text.chars().count() < CHANNEL_MIN_TEXT)
        {
            continue;
        }
        let score = (if flags.is_empty() { 0.0 } else { 1000.0 })
            + quality * 100.0
            + decoded_text.chars().count().min(400) as f64 / 10.0;
        if best.as_ref().map(|item| score > item.score).unwrap_or(true) {
            best = Some(Reading {
                score,
                variant: variant.clone(),
                order: order.clone(),
                text: text.clone(),
                decoded_text,
                layers,
                flags,
            });
        }
    }
    best
}

pub fn length_channel(values: &[i64]) -> ChannelResult {
    let mut result = ChannelResult {
        order: "forward".to_string(),
        ..Default::default()
    };
    let numbers: Vec<i64> = values.to_vec();
    result.values = numbers.iter().map(|v| *v as f64).collect();
    if numbers.len() < CHANNEL_MIN_SAMPLES {
        return result;
    }
    let mut candidates: Vec<(String, String, String)> = Vec::new();
    let mut ratios: HashMap<String, f64> = HashMap::new();
    for (variant, sequence) in numeric_variants(&numbers) {
        let distinct: HashSet<i64> = sequence
            .iter()
            .copied()
            .filter(|v| (CHANNEL_MIN..=CHANNEL_MAX).contains(v))
            .collect();
        if distinct.len() < CHANNEL_MIN_DISTINCT {
            continue;
        }
        let printable = sequence
            .iter()
            .filter(|v| (CHANNEL_MIN..=CHANNEL_MAX).contains(*v))
            .count();
        ratios.insert(
            variant.clone(),
            py_round(printable as f64 / sequence.len().max(1) as f64, 4),
        );
        let text: String = sequence
            .iter()
            .map(|v| char::from_u32(*v as u32).unwrap_or('\u{fffd}'))
            .collect();
        let reversed: String = text.chars().rev().collect();
        candidates.push((variant.clone(), "forward".to_string(), text));
        candidates.push((variant, "reversed".to_string(), reversed));
    }
    let distinct_all: HashSet<i64> = numbers.iter().copied().collect();
    if distinct_all.len() >= CHANNEL_MIN_DISTINCT {
        for (variant, sequence) in b64_index_variants(&numbers) {
            ratios.insert(variant.clone(), 1.0);
            let reversed: String = sequence.chars().rev().collect();
            candidates.push((variant.clone(), "forward".to_string(), sequence));
            candidates.push((variant, "reversed".to_string(), reversed));
        }
    }
    let Some(best) = score_readings(&candidates) else {
        return result;
    };
    result.channel = true;
    result.text = best.text;
    result.decodings = best.layers;
    result.decoded_text = best.decoded_text;
    result.flags = best.flags;
    result.order = best.order;
    result.printable_ratio = ratios.get(&best.variant).copied().unwrap_or(0.0);
    result.variant = best.variant;
    result
}

fn bits_to_text(bits: &str, bit_order: &str) -> String {
    let usable = bits.len() - bits.len() % 8;
    if usable < 16 {
        return String::new();
    }
    let bytes = bits.as_bytes();
    let mut raw: Vec<u8> = Vec::with_capacity(usable / 8);
    for chunk in bytes[..usable].chunks(8) {
        let mut value = 0u8;
        if bit_order == "lsb" {
            for &b in chunk.iter().rev() {
                value = (value << 1) | if b == b'1' { 1 } else { 0 };
            }
        } else {
            for &b in chunk {
                value = (value << 1) | if b == b'1' { 1 } else { 0 };
            }
        }
        raw.push(value);
    }
    to_text(&raw)
}

pub fn timing_channel(times: &[f64]) -> ChannelResult {
    let mut result = ChannelResult {
        order: "forward".to_string(),
        unit: "s".to_string(),
        ..Default::default()
    };
    let numbers: Vec<f64> = times
        .iter()
        .copied()
        .filter(|value| value.is_finite())
        .collect();
    let mut deltas: Vec<f64> = Vec::new();
    for pair in numbers.windows(2) {
        let before = pair[0];
        let after = pair[1];
        if after >= before {
            let delta = after - before;
            if delta.is_finite() {
                deltas.push(delta);
            }
        }
    }
    result.values = deltas.iter().map(|v| py_round(*v, 6)).collect();
    if deltas.len() < TIMING_MIN_SAMPLES {
        return result;
    }

    let mut candidates: Vec<(String, String, String)> = Vec::new();
    let mut ratios: HashMap<String, f64> = HashMap::new();
    for (unit, scale) in [("ms", 1000.0), ("cs", 100.0), ("ds", 10.0)] {
        let scaled: Vec<f64> = deltas.iter().map(|d| d * scale).collect();
        if scaled.iter().any(|v| !v.is_finite()) {
            continue;
        }
        let numbers_i: Vec<i64> = scaled.iter().map(|v| py_round(*v, 0) as i64).collect();
        for (variant, sequence) in numeric_variants(&numbers_i) {
            let distinct: HashSet<i64> = sequence
                .iter()
                .copied()
                .filter(|v| (CHANNEL_MIN..=CHANNEL_MAX).contains(v))
                .collect();
            if distinct.len() < CHANNEL_MIN_DISTINCT {
                continue;
            }
            let key = format!("{variant}/{unit}");
            let printable = sequence
                .iter()
                .filter(|v| (CHANNEL_MIN..=CHANNEL_MAX).contains(*v))
                .count();
            ratios.insert(
                key.clone(),
                py_round(printable as f64 / sequence.len().max(1) as f64, 4),
            );
            let text: String = sequence
                .iter()
                .map(|v| char::from_u32(*v as u32).unwrap_or('\u{fffd}'))
                .collect();
            let reversed: String = text.chars().rev().collect();
            candidates.push((key.clone(), "forward".to_string(), text));
            candidates.push((key, "reversed".to_string(), reversed));
        }
    }

    let mut ordered = deltas.clone();
    ordered.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median = ordered[ordered.len() / 2];
    let max_delta = *ordered.last().unwrap_or(&0.0);
    if median > 0.0 && max_delta / median >= TIMING_MIN_SEPARATION {
        for (polarity, invert) in [("high=1", false), ("high=0", true)] {
            let mut bits = String::with_capacity(deltas.len());
            for &item in &deltas {
                let is_high = (item > median) != invert;
                bits.push(if is_high { '1' } else { '0' });
            }
            let high = bits.chars().filter(|c| *c == '1').count();
            let low = bits.len() - high;
            if (high.min(low) as f64) < bits.len() as f64 * TIMING_MIN_SPLIT {
                continue;
            }
            for offset in 0..8 {
                if offset > bits.len() {
                    continue;
                }
                let trimmed = &bits[offset..];
                for bit_order in ["msb", "lsb"] {
                    let text = bits_to_text(trimmed, bit_order);
                    if !text.is_empty() {
                        let key = format!("bits/{polarity}/{bit_order}/+{offset}");
                        ratios.insert(key.clone(), 1.0);
                        candidates.push((key, "forward".to_string(), text));
                    }
                }
            }
        }
    }

    let Some(best) = score_readings(&candidates) else {
        return result;
    };
    result.channel = true;
    result.text = best.text;
    result.decodings = best.layers;
    result.decoded_text = best.decoded_text;
    result.flags = best.flags;
    result.order = best.order;
    result.printable_ratio = ratios.get(&best.variant).copied().unwrap_or(0.0);
    result.variant = best.variant;
    result
}

pub fn parse_sequence(label: &str) -> (Option<i64>, Option<i64>) {
    let value: String = label
        .trim()
        .chars()
        .filter(|ch| !(ch.is_whitespace() || *ch == '.' || *ch == '_' || *ch == '-'))
        .collect();
    if value.is_empty() {
        return (None, None);
    }
    if let Some(caps) = seq_of_re().captures(&value) {
        if let (Ok(a), Ok(b)) = (caps[1].parse::<i64>(), caps[2].parse::<i64>()) {
            return (Some(a), Some(b));
        }
    }
    if let Some(caps) = prefix_of_re().captures(&value) {
        if let (Ok(a), Ok(b)) = (caps[1].parse::<i64>(), caps[2].parse::<i64>()) {
            return (Some(a), Some(b));
        }
    }
    if let Some(caps) = pure_re().captures(&value) {
        if let Ok(a) = caps[1].parse::<i64>() {
            return (Some(a), None);
        }
    }
    if let Some(caps) = seq_prefix_re().captures(&value) {
        if let Ok(a) = caps[1].parse::<i64>() {
            return (Some(a), None);
        }
    }
    if letter_re().is_match(&value) {
        let lower = value.to_lowercase();
        if let Some(ch) = lower.chars().next() {
            return (Some(ch as i64 - 'a' as i64), None);
        }
    }
    (None, None)
}

#[derive(Debug, Clone, Default)]
pub struct Reassembled {
    pub data: Vec<u8>,
    pub ordered: Vec<Chunk>,
    pub missing: Vec<i64>,
    pub duplicates: Vec<i64>,
    pub encodings: Vec<String>,
    pub text: String,
    pub complete: bool,
    pub index_mode: String,
}

pub fn reassemble(chunks: Vec<Chunk>) -> Reassembled {
    let mut indexed: Vec<(i64, Chunk)> = Vec::new();
    let mut unindexed: Vec<Chunk> = Vec::new();
    let mut totals: Vec<i64> = Vec::new();
    for chunk in chunks {
        if let Some(total) = chunk.total {
            totals.push(total);
        }
        match chunk.index {
            Some(index) => indexed.push((index, chunk)),
            None => unindexed.push(chunk),
        }
    }
    let total = totals.into_iter().max();
    let echo_id_mode = !indexed.is_empty()
        && indexed.len() > 1
        && total.is_none()
        && indexed
            .iter()
            .map(|(idx, _)| *idx)
            .collect::<HashSet<_>>()
            .len()
            == 1;

    let mut ordered: Vec<Chunk> = Vec::new();
    let mut seen: OrderedMap<i64, Chunk> = OrderedMap::new();
    let mut duplicate_indices: BTreeSet<i64> = BTreeSet::new();
    if echo_id_mode {
        ordered.extend(indexed.into_iter().map(|(_, chunk)| chunk));
        ordered.extend(unindexed);
    } else {
        indexed.sort_by(|a, b| {
            a.0.cmp(&b.0).then_with(|| {
                a.1.time
                    .partial_cmp(&b.1.time)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
        });
        for (index, chunk) in indexed {
            if seen.contains_key(&index) {
                duplicate_indices.insert(index);
                continue;
            }
            seen.insert(index, chunk.clone());
            ordered.push(chunk);
        }
        ordered.extend(unindexed);
    }

    let mut indices: Vec<i64> = seen.keys().copied().collect();
    indices.sort_unstable();
    let mut missing: Vec<i64> = Vec::new();
    if !indices.is_empty() && !echo_id_mode {
        let start = if indices[0] == 0 { 0 } else { 1 };
        let mut end = *indices.last().unwrap();
        if let Some(total) = total {
            end = end.max(total);
        }
        if end - start + 1 > MAX_MISSING {
            end = start + MAX_MISSING - 1;
        }
        if end >= start {
            for i in start..=end {
                if !seen.contains_key(&i) {
                    missing.push(i);
                }
            }
        }
    }

    let mut data: Vec<u8> = Vec::new();
    let mut encodings: Vec<String> = Vec::new();
    for chunk in &ordered {
        data.extend_from_slice(&chunk.data);
        if !chunk.encoding.is_empty() && !encodings.contains(&chunk.encoding) {
            encodings.push(chunk.encoding.clone());
        }
    }
    let text = to_text(&data);
    let complete = !ordered.is_empty() && (echo_id_mode || missing.is_empty());
    let index_mode = if echo_id_mode {
        "echo_id"
    } else if !seen.is_empty() {
        "fragmented"
    } else {
        "none"
    };
    Reassembled {
        data,
        ordered,
        missing,
        duplicates: duplicate_indices.into_iter().collect(),
        encodings,
        text,
        complete,
        index_mode: index_mode.to_string(),
    }
}

pub fn parent_domain(name: &str) -> String {
    let trimmed = name.trim_matches('.');
    let lowered = trimmed.to_lowercase();
    let labels: Vec<&str> = lowered.split('.').filter(|p| !p.is_empty()).collect();
    if labels.len() <= 2 {
        labels.join(".")
    } else {
        labels[labels.len() - 2..].join(".")
    }
}

pub fn group_sessions(entries: &[(String, String)]) -> OrderedMap<String, Vec<(String, String)>> {
    let mut groups: OrderedMap<String, Vec<(String, String)>> = OrderedMap::new();
    for (name, qname) in entries {
        if qname.is_empty() {
            continue;
        }
        let key = parent_domain(qname);
        groups
            .get_or_insert_with(key, Vec::new)
            .push((name.clone(), qname.clone()));
    }
    groups
}

fn refine(data: Vec<u8>, flags: Vec<String>, encrypted: bool) -> (Vec<u8>, String, Vec<String>) {
    if encrypted || !flags.is_empty() {
        let text = if encrypted { String::new() } else { to_text(&data) };
        return (data, text, flags);
    }
    let text = to_text(&data);
    if !text.is_empty() {
        let truncated: String = text.chars().take(1_048_576).collect();
        for (_, decoded) in decode_chunk(&truncated) {
            let found = find_flags_bytes(&decoded);
            if !found.is_empty() {
                let decoded_text = to_text(&decoded);
                return (decoded, decoded_text, found);
            }
        }
    }
    (data, text, flags)
}

#[derive(Debug, Clone, Default)]
pub struct DnsDecoded {
    pub session: String,
    pub data: Vec<u8>,
    pub text: String,
    pub flags: Vec<String>,
    pub complete: bool,
    pub missing: Vec<i64>,
    pub duplicates: Vec<i64>,
    pub encodings: Vec<String>,
    pub chunks: usize,
}

#[derive(Debug, Clone, Default)]
pub struct DnsAnalysis {
    pub decoded: Vec<DnsDecoded>,
    pub sessions: OrderedMap<String, Vec<(String, String)>>,
    pub long_labels: usize,
    pub suspicious: usize,
    pub flags: Vec<String>,
    pub rows: usize,
}

fn as_float(value: &str) -> f64 {
    value.trim().parse::<f64>().unwrap_or(0.0)
}

pub fn analyse_dns(rows: &[Vec<String>]) -> DnsAnalysis {
    let mut chunks_by_domain: OrderedMap<String, Vec<Chunk>> = OrderedMap::new();
    let mut session_entries: Vec<(String, String)> = Vec::new();
    let mut long_labels = 0usize;
    let mut suspicious = 0usize;
    let mut total_rows = 0usize;

    for row in rows {
        if row.len() < 2 {
            continue;
        }
        total_rows += 1;
        let frame = row.first().cloned().unwrap_or_default();
        let qname = row
            .get(1)
            .cloned()
            .unwrap_or_default()
            .trim()
            .trim_matches('.')
            .to_string();
        let time = if row.len() > 2 { as_float(&row[2]) } else { 0.0 };
        if qname.is_empty() {
            continue;
        }
        let parent = parent_domain(&qname);
        let labels: Vec<&str> = qname.split('.').filter(|p| !p.is_empty()).collect();
        let chain: &[&str] = if labels.len() > 2 {
            &labels[..labels.len() - 2]
        } else {
            &[]
        };
        if chain.is_empty() {
            continue;
        }
        session_entries.push((chain[0].to_string(), qname.clone()));
        let lengths: Vec<usize> = chain.iter().map(|p| p.chars().count()).collect();
        long_labels += lengths.iter().filter(|len| **len >= 16).count();
        let (index, total) = parse_sequence(chain[0]);
        let payload: &[&str] = if index.is_some() { &chain[1..] } else { chain };
        let joined: String = payload.concat();
        let candidates = if !joined.is_empty() {
            decode_chunk(&joined)
        } else {
            Vec::new()
        };
        let mut data: Vec<u8> = Vec::new();
        let mut encoding = String::new();
        if !candidates.is_empty() {
            encoding = candidates[0].0.clone();
            data = candidates[0].1.clone();
        } else if payload.len() > 1 {
            let mut parts: Vec<Vec<u8>> = Vec::new();
            for label in payload {
                let decoded = decode_chunk(label);
                if !decoded.is_empty() {
                    if encoding.is_empty() {
                        encoding = decoded[0].0.clone();
                    }
                    parts.push(decoded[0].1.clone());
                }
            }
            if !parts.is_empty() {
                data = parts.concat();
            }
        }
        if data.is_empty() && !joined.is_empty() && joined.chars().count() >= 8 {
            let raw = latin1_encode_replace(&joined);
            if plausible(&raw) {
                data = raw;
                encoding = "raw".to_string();
            }
        }
        let decoded_ok = !candidates.is_empty() || (encoding != "" && encoding != "raw");
        if decoded_ok || lengths.iter().copied().max().unwrap_or(0) >= 24 {
            suspicious += 1;
        }
        if data.is_empty() {
            continue;
        }
        let chunk = Chunk {
            index,
            total,
            data,
            encoding,
            label: joined,
            frame,
            time,
            session: parent.clone(),
        };
        chunks_by_domain
            .get_or_insert_with(parent, Vec::new)
            .push(chunk);
    }

    let sessions = group_sessions(&session_entries);
    let mut decoded: Vec<DnsDecoded> = Vec::new();
    let mut all_flags: Vec<String> = Vec::new();
    for (domain, chunks) in chunks_by_domain.into_entries() {
        let result = reassemble(chunks);
        let flags = find_flags_text(&result.text);
        let (data, text, flags) = refine(result.data, flags, false);
        for flag in &flags {
            if !all_flags.contains(flag) {
                all_flags.push(flag.clone());
            }
        }
        decoded.push(DnsDecoded {
            session: domain,
            data,
            text,
            flags,
            complete: result.complete,
            missing: result.missing,
            duplicates: result.duplicates,
            encodings: result.encodings,
            chunks: result.ordered.len(),
        });
    }
    DnsAnalysis {
        decoded,
        sessions,
        long_labels,
        suspicious,
        flags: all_flags,
        rows: total_rows,
    }
}

fn icmp_ident(text: &str) -> (Option<i64>, Option<i64>, String) {
    let Some(caps) = icmp_ident_re().captures(text) else {
        return (None, None, text.to_string());
    };
    let (index, total) = parse_sequence(&caps[1]);
    if index.is_none() {
        return (None, None, text.to_string());
    }
    (index, total, caps[2].to_string())
}

#[derive(Debug, Clone, Default)]
pub struct IcmpDecoded {
    pub session: String,
    pub data: Vec<u8>,
    pub text: String,
    pub raw_text: String,
    pub flags: Vec<String>,
    pub complete: bool,
    pub missing: Vec<i64>,
    pub duplicates: Vec<i64>,
    pub encodings: Vec<String>,
    pub chunks: usize,
    pub index_mode: String,
    pub packets: usize,
    pub payload_bytes: usize,
    pub frame_range: String,
    pub encrypted: bool,
    pub cipher: Option<CipherProfile>,
}

#[derive(Debug, Clone, Default)]
pub struct IcmpAnalysis {
    pub decoded: Vec<IcmpDecoded>,
    pub sessions: OrderedMap<String, Vec<f64>>,
    pub flags: Vec<String>,
    pub rows: usize,
    pub text: String,
}

pub fn analyse_icmp(rows: &[Vec<String>]) -> IcmpAnalysis {
    let mut groups: OrderedMap<String, Vec<(Chunk, String)>> = OrderedMap::new();
    let mut total_rows = 0usize;
    for row in rows {
        if row.len() < 3 {
            continue;
        }
        total_rows += 1;
        let frame = row.first().cloned().unwrap_or_default();
        let src = row.get(1).cloned().unwrap_or_default();
        let dst = row.get(2).cloned().unwrap_or_default();
        let icmp_type = row.get(3).cloned().unwrap_or_default();
        let seq = row.get(4).cloned().unwrap_or_default();
        let raw_hex = row.get(5).cloned().unwrap_or_default();
        let mut raw = hex_to_bytes(&raw_hex);
        if raw.is_empty() {
            continue;
        }
        let mut text = to_text(&raw);
        let (mut index, mut total) = parse_sequence(&seq);
        let (embedded_index, embedded_total, payload_text) = icmp_ident(&text);
        if index.is_none() && embedded_index.is_some() {
            index = embedded_index;
            total = embedded_total;
            raw = latin1_encode_replace(&payload_text);
            text = payload_text;
        }
        let mut data = raw;
        let mut encoding = "raw".to_string();
        if text.chars().count() >= 4 && plausible(&latin1_encode_replace(&text)) {
            let candidates = decode_chunk(&text);
            if !candidates.is_empty() {
                encoding = candidates[0].0.clone();
                data = candidates[0].1.clone();
            }
        }
        let time = if row.len() > 6 {
            as_float(&row[6])
        } else {
            as_float(&frame)
        };
        let mut key = format!("{src}>{dst}");
        if index.is_none() && !seq.is_empty() {
            key.push('#');
            key.push_str(&seq);
        }
        let chunk = Chunk {
            index,
            total,
            data,
            encoding,
            label: text.chars().take(120).collect(),
            frame,
            time,
            session: key.clone(),
        };
        groups.get_or_insert_with(key, Vec::new).push((chunk, icmp_type));
    }

    let mut sessions: OrderedMap<String, Vec<f64>> = OrderedMap::new();
    for (key, pairs) in groups.iter() {
        sessions.insert(
            key.clone(),
            pairs.iter().map(|(chunk, _)| chunk.time).collect(),
        );
    }

    let mut decoded: Vec<IcmpDecoded> = Vec::new();
    let mut all_flags: Vec<String> = Vec::new();
    for (key, pairs) in groups.into_entries() {
        let has_requests = pairs.iter().any(|(_, t)| t == "8");
        let chosen: Vec<Chunk> = pairs
            .into_iter()
            .filter(|(_, t)| !has_requests || t == "8")
            .map(|(chunk, _)| chunk)
            .collect();
        let result = reassemble(chosen);
        let flags = find_flags_text(&result.text);
        let second = decode_assembled(&result.text);
        let (data, text, flags, encrypted, cipher) = if second.encrypted {
            let (data, text, flags) = refine(second.data, Vec::new(), true);
            (data, text, flags, true, second.cipher)
        } else if !second.data.is_empty() {
            let mut next_flags = second.flags;
            if next_flags.is_empty() {
                next_flags = flags;
            }
            let (data, text, flags) = refine(second.data, next_flags, false);
            (data, text, flags, false, None)
        } else {
            let (data, text, flags) = refine(result.data, flags, false);
            (data, text, flags, false, None)
        };
        for flag in &flags {
            if !all_flags.contains(flag) {
                all_flags.push(flag.clone());
            }
        }
        let frames: Vec<String> = result
            .ordered
            .iter()
            .map(|chunk| chunk.frame.clone())
            .filter(|frame| !frame.is_empty())
            .collect();
        let frame_range = if frames.len() > 1 {
            format!("{}-{}", frames[0], frames[frames.len() - 1])
        } else {
            frames.first().cloned().unwrap_or_default()
        };
        let payload_bytes: usize = result.ordered.iter().map(|chunk| chunk.data.len()).sum();
        let raw_text: String = result.text.chars().take(8000).collect();
        let chunks_count = result.ordered.len();
        decoded.push(IcmpDecoded {
            session: key,
            data,
            text,
            raw_text,
            flags,
            complete: result.complete,
            missing: result.missing,
            duplicates: result.duplicates,
            encodings: result.encodings,
            chunks: chunks_count,
            index_mode: result.index_mode,
            packets: chunks_count,
            payload_bytes,
            frame_range,
            encrypted,
            cipher,
        });
    }
    let text = decoded
        .iter()
        .map(|entry| entry.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    IcmpAnalysis {
        decoded,
        sessions,
        flags: all_flags,
        rows: total_rows,
        text,
    }
}

#[derive(Debug, Clone, Default)]
pub struct TimelineChunk {
    pub frame: String,
    pub time: f64,
    pub data_len: usize,
}

#[derive(Debug, Clone, Default)]
pub struct TimelineBucket {
    pub start: f64,
    pub end: f64,
    pub time: f64,
    pub frames: usize,
    pub frame_ids: Vec<String>,
    pub bytes: usize,
    pub min: Option<f64>,
    pub max: Option<f64>,
}

pub fn timeline(chunks: &[TimelineChunk], buckets: i64) -> Vec<TimelineBucket> {
    if chunks.is_empty() {
        return Vec::new();
    }
    let count = buckets.clamp(1, 1000) as usize;
    let times: Vec<f64> = chunks.iter().map(|c| c.time).collect();
    let start = times.iter().copied().fold(f64::INFINITY, f64::min);
    let end = times.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let span = end - start;
    if span <= 0.0 {
        return vec![TimelineBucket {
            start,
            end,
            time: start,
            frames: chunks.len(),
            frame_ids: chunks.iter().map(|c| c.frame.clone()).collect(),
            bytes: chunks.iter().map(|c| c.data_len).sum(),
            min: Some(start),
            max: Some(end),
        }];
    }
    let mut result: Vec<TimelineBucket> = (0..count)
        .map(|i| {
            let bucket_start = start + span * i as f64 / count as f64;
            let bucket_end = start + span * (i + 1) as f64 / count as f64;
            TimelineBucket {
                start: bucket_start,
                end: bucket_end,
                time: bucket_start,
                frames: 0,
                frame_ids: Vec::new(),
                bytes: 0,
                min: None,
                max: None,
            }
        })
        .collect();
    for (chunk, moment) in chunks.iter().zip(times.iter()) {
        let offset = (((moment - start) / span) * count as f64) as i64;
        let idx = offset.clamp(0, count as i64 - 1) as usize;
        let bucket = &mut result[idx];
        bucket.frames += 1;
        bucket.bytes += chunk.data_len;
        if !chunk.frame.is_empty() {
            bucket.frame_ids.push(chunk.frame.clone());
        }
        bucket.min = Some(bucket.min.map(|m| m.min(*moment)).unwrap_or(*moment));
        bucket.max = Some(bucket.max.map(|m| m.max(*moment)).unwrap_or(*moment));
    }
    result
}

pub fn sanitise_session(name: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"[^A-Za-z0-9._-]+").unwrap());
    let safe = re.replace_all(name, "_");
    let trimmed = safe.trim_matches(|ch| ch == '.' || ch == '_');
    let clipped: String = trimmed.chars().take(80).collect();
    if clipped.is_empty() {
        "session".to_string()
    } else {
        clipped
    }
}

#[derive(Debug, Clone, Default)]
pub struct WrittenFile {
    pub name: String,
    pub path: String,
    pub size: usize,
    pub sha256: String,
}

pub fn write_decoded(
    entries: &[(String, Vec<u8>)],
    outdir: &Path,
    prefix: &str,
) -> Vec<WrittenFile> {
    let mut written: Vec<WrittenFile> = Vec::new();
    let mut budget = MAX_TOTAL_BYTES;
    if fs::create_dir_all(outdir).is_err() {
        return written;
    }
    for (number, (session_in, data)) in entries.iter().enumerate() {
        if data.is_empty() || data.len() > MAX_FILE_BYTES || data.len() > budget {
            continue;
        }
        let session = if session_in.is_empty() {
            format!("entry{}", number + 1)
        } else {
            session_in.clone()
        };
        let stem = format!(
            "{}_{}",
            sanitise_session(prefix),
            sanitise_session(&session)
        );
        let mut path: PathBuf = outdir.join(format!("{stem}.bin"));
        let mut suffix = 2usize;
        while path.exists() {
            path = outdir.join(format!("{stem}_{suffix}.bin"));
            suffix += 1;
        }
        if fs::write(&path, data).is_err() {
            continue;
        }
        budget -= data.len();
        let digest = Sha256::digest(data);
        written.push(WrittenFile {
            name: path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default(),
            path: path.to_string_lossy().to_string(),
            size: data.len(),
            sha256: hex::encode(digest),
        });
    }
    written
}

/// Canonicalise a matched flag (delegates to the core implementation).
pub fn canonicalise(value: &str) -> String {
    canonical_flag(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn decode_chunk_base64_urlsafe_base32_hex() {
        let label = base64::engine::general_purpose::STANDARD
            .encode(b"flag{dns_tunnel}")
            .trim_end_matches('=')
            .to_string();
        assert!(decode_chunk(&label)
            .iter()
            .any(|(enc, data)| enc == "base64" && data == b"flag{dns_tunnel}"));
        let label =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"\xfb\xffflag{dns_tunnel}");
        let decoded = decode_chunk(&label);
        assert!(decoded
            .iter()
            .any(|(_, data)| data.ends_with(b"flag{dns_tunnel}")));
        let label = "mzxw6ytboi"; // "foobar"
        assert!(decode_chunk(label)
            .iter()
            .any(|(enc, data)| enc == "base32" && data == b"foobar"));
        let hex = hex::encode(b"flag{dns_tunnel}");
        assert!(decode_chunk(&hex)
            .iter()
            .any(|(enc, data)| enc == "hex" && data == b"flag{dns_tunnel}"));
        assert!(decode_chunk("0001").is_empty());
        assert!(decode_chunk("").is_empty());
    }

    #[test]
    fn parse_sequence_forms() {
        for (label, expected) in [
            ("0007", (Some(7), None)),
            ("7", (Some(7), None)),
            ("c007", (Some(7), None)),
            ("seq7", (Some(7), None)),
            ("7of20", (Some(7), Some(20))),
            ("p7", (Some(7), None)),
            ("a", (Some(0), None)),
            ("z", (Some(25), None)),
            ("C", (Some(2), None)),
            ("seq03of09", (Some(3), Some(9))),
            ("not-a-number", (None, None)),
        ] {
            assert_eq!(parse_sequence(label), expected, "label {label}");
        }
    }

    #[test]
    fn reassemble_out_of_order_duplicate_gap() {
        let chunks = vec![
            Chunk {
                index: Some(4),
                total: Some(4),
                data: b"}".to_vec(),
                time: 4.0,
                ..Default::default()
            },
            Chunk {
                index: Some(2),
                total: Some(4),
                data: b"chunk".to_vec(),
                time: 2.0,
                ..Default::default()
            },
            Chunk {
                index: Some(1),
                total: Some(4),
                data: b"flag{".to_vec(),
                time: 1.0,
                ..Default::default()
            },
            Chunk {
                index: Some(2),
                total: Some(4),
                data: b"chunk".to_vec(),
                time: 5.0,
                ..Default::default()
            },
        ];
        let result = reassemble(chunks);
        assert_eq!(result.data, b"flag{chunk}");
        assert_eq!(result.missing, vec![3]);
        assert_eq!(result.duplicates, vec![2]);
        assert!(!result.complete);
        let idx: Vec<Option<i64>> = result.ordered.iter().map(|c| c.index).collect();
        assert_eq!(idx, vec![Some(1), Some(2), Some(4)]);
    }

    #[test]
    fn reassemble_echo_id_keeps_all_chunks() {
        let chunks: Vec<Chunk> = (0..5)
            .map(|i| Chunk {
                index: Some(0),
                data: vec![b'a' + i as u8],
                frame: (i + 1).to_string(),
                time: i as f64,
                ..Default::default()
            })
            .collect();
        let result = reassemble(chunks);
        assert_eq!(result.index_mode, "echo_id");
        assert_eq!(result.ordered.len(), 5);
        assert!(result.missing.is_empty());
        assert!(result.complete);
        assert_eq!(result.data, b"abcde");
    }

    #[test]
    fn analyse_dns_chunked_flag() {
        let parts = [b"flag{c".as_slice(), b"hunked_".as_slice(), b"dns}".as_slice()];
        let mut rows: Vec<Vec<String>> = Vec::new();
        for (number, part) in parts.iter().enumerate() {
            let label = base64::engine::general_purpose::STANDARD
                .encode(part)
                .trim_end_matches('=')
                .to_string();
            rows.push(vec![
                (number + 1).to_string(),
                format!("{:04}.{}.evil.com", number + 1, label),
                (number + 1).to_string(),
            ]);
        }
        let hello = base64::engine::general_purpose::STANDARD
            .encode(b"hello")
            .trim_end_matches('=')
            .to_string();
        rows.push(vec![
            "9".into(),
            format!("0001.{hello}.other.com"),
            "9".into(),
        ]);
        let result = analyse_dns(&rows);
        assert_eq!(result.sessions.len(), 2);
        let evil = result
            .decoded
            .iter()
            .find(|entry| entry.session == "evil.com")
            .unwrap();
        assert!(evil.text.contains("flag{chunked_dns}"));
        assert_eq!(evil.chunks, 3);
        assert!(evil.complete);
        assert!(result.flags.contains(&"flag{chunked_dns}".to_string()));
        assert!(result.suspicious >= 1);
    }

    #[test]
    fn analyse_icmp_plain_and_echo_id() {
        let parts = [
            b"flag{icmp".as_slice(),
            b"_tunnel".as_slice(),
            b"}".as_slice(),
        ];
        let rows: Vec<Vec<String>> = parts
            .iter()
            .enumerate()
            .map(|(i, part)| {
                vec![
                    (i + 1).to_string(),
                    "10.0.0.1".into(),
                    "10.0.0.2".into(),
                    "8".into(),
                    (i + 1).to_string(),
                    hex::encode(part),
                ]
            })
            .collect();
        let result = analyse_icmp(&rows);
        assert!(result
            .decoded
            .iter()
            .any(|entry| entry.text.contains("flag{icmp_tunnel}")));
        assert!(result.flags.contains(&"flag{icmp_tunnel}".to_string()));

        let mut rng_state: u64 = 12345;
        let cipher: Vec<u8> = (0..4096)
            .map(|_| {
                rng_state = rng_state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1);
                (rng_state >> 33) as u8
            })
            .collect();
        let blob = base64::engine::general_purpose::STANDARD.encode(&cipher);
        let rows: Vec<Vec<String>> = blob
            .as_bytes()
            .chunks(60)
            .enumerate()
            .map(|(i, part)| {
                vec![
                    (i + 1).to_string(),
                    "192.168.3.73".into(),
                    "54.199.175.227".into(),
                    "8".into(),
                    "0".into(),
                    hex::encode(part),
                ]
            })
            .collect();
        let result = analyse_icmp(&rows);
        let entry = &result.decoded[0];
        assert_eq!(entry.chunks, rows.len());
        assert!(entry.complete);
        assert_eq!(entry.index_mode, "echo_id");
        assert_eq!(entry.data, cipher);
        assert!(entry.encrypted);
    }

    #[test]
    fn length_channel_decodes_base64_text_and_embedded_flag() {
        let shadow = "::\\nmongodb:!:17843:0:99999:7:::\\nubuntu:$6$LhHRomTE$M7C4n84UcFLAG{embedded_in_hash}::";
        let encoded = base64::engine::general_purpose::STANDARD.encode(shadow.as_bytes());
        let lengths: Vec<i64> = encoded.chars().map(|ch| ch as i64).collect();
        let result = length_channel(&lengths);
        assert!(result.channel);
        assert_eq!(result.printable_ratio, 1.0);
        assert!(result.decoded_text.contains("ubuntu"));
        assert_eq!(result.flags, vec!["FLAG{embedded_in_hash}".to_string()]);
        assert_eq!(result.variant, "printable");
        assert_eq!(
            result
                .decodings
                .iter()
                .map(|l| l.encoding.clone())
                .collect::<Vec<_>>(),
            vec!["base64".to_string()]
        );
        assert!(!length_channel(&vec![56; 40]).channel);
        assert!(!length_channel(&[65, 66, 67]).channel);
    }

    #[test]
    fn length_channel_small_values_and_truncated_tail() {
        let message = "flag{dns_label_len_channel}";
        let encoded = base64::engine::general_purpose::STANDARD.encode(message.as_bytes());
        let indexes: Vec<i64> = encoded
            .bytes()
            .map(|b| B64_ALPHABET.iter().position(|c| *c == b).unwrap() as i64)
            .collect();
        let result = length_channel(&indexes);
        assert!(result.channel);
        assert_eq!(result.variant, "b64-index");
        assert_eq!(result.flags, vec![message.to_string()]);
        let plus1: Vec<i64> = indexes.iter().map(|v| v + 1).collect();
        let result = length_channel(&plus1);
        assert_eq!(result.variant, "b64-index-1");
        let encoded = base64::engine::general_purpose::STANDARD.encode(b"flag{truncated_channel}");
        let truncated: Vec<i64> = encoded[..encoded.len() - 1]
            .chars()
            .map(|c| c as i64)
            .collect();
        let result = length_channel(&truncated);
        assert!(result.channel);
        assert_eq!(result.flags, vec!["flag{truncated_channel}".to_string()]);
    }

    #[test]
    fn timing_channel_numeric_and_binary() {
        let message = "flag{timing_channel}";
        let encoded = base64::engine::general_purpose::STANDARD.encode(message.as_bytes());
        let mut times = vec![0.0f64];
        for ch in encoded.chars() {
            let last = *times.last().unwrap();
            times.push(last + ch as u32 as f64 / 1000.0);
        }
        let result = timing_channel(&times);
        assert!(result.channel);
        assert_eq!(result.flags, vec![message.to_string()]);
        assert!(result.variant.ends_with("/ms"));

        let bits: String = encoded.bytes().map(|b| format!("{b:08b}")).collect();
        let mut times = vec![0.0f64];
        for bit in bits.chars() {
            let last = *times.last().unwrap();
            times.push(last + if bit == '0' { 0.1 } else { 0.3 });
        }
        let result = timing_channel(&times);
        assert!(result.channel);
        assert_eq!(result.flags, vec![message.to_string()]);
        assert!(result.variant.starts_with("bits/"));
        assert!(!timing_channel(&(0..60).map(|i| i as f64).collect::<Vec<_>>()).channel);
    }

    #[test]
    fn timeline_buckets_and_write_decoded() {
        let chunks: Vec<TimelineChunk> = (0..5)
            .map(|i| TimelineChunk {
                frame: i.to_string(),
                time: i as f64,
                data_len: i + 1,
            })
            .collect();
        let buckets = timeline(&chunks, 4);
        assert_eq!(buckets.len(), 4);
        assert_eq!(buckets.iter().map(|b| b.frames).sum::<usize>(), 5);
        assert_eq!(buckets.iter().map(|b| b.bytes).sum::<usize>(), 15);
        assert!(timeline(&[], 20).is_empty());

        let dir = tempfile::tempdir().unwrap();
        let entries = vec![("evil.com".to_string(), b"flag{written}".to_vec())];
        let written = write_decoded(&entries, dir.path(), "tunnel");
        assert_eq!(written.len(), 1);
        assert_eq!(written[0].name, "tunnel_evil.com.bin");
        assert_eq!(
            fs::read(dir.path().join("tunnel_evil.com.bin")).unwrap(),
            b"flag{written}"
        );
        assert_eq!(written[0].sha256.len(), 64);
    }
}
