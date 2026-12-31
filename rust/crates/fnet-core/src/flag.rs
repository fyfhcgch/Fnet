//! Flag detection and canonicalisation.
//!
//! Ports the tier-1 flag policy from ``fnet/utils/codec.py`` (used by the
//! keyword scanner) and ``canonical_flag`` from ``fnet/utils/tunnel.py``.

use regex::Regex;
use std::sync::OnceLock;

pub const FLAG_TIER_FLAG: &str = "flag";
pub const FLAG_TIER_CANDIDATE: &str = "candidate";
pub const FLAG_TIER_CODE: &str = "code";
pub const FLAG_TIER_CIPHERTEXT: &str = "ciphertext";

/// Competition prefixes used by the codec flag policy.
pub const FLAG_PREFIXES: &[&str] = &[
    "ctfshow", "picoctf", "nssctf", "dasctf", "moectf", "newstar", "dest0g3", "glacier",
    "hgame", "n1ctf", "vnctf", "utctf", "suctf", "buu", "buuctf", "xman", "iscc", "nss",
    "flagx", "begin", "flag", "idf", "ctf",
];

const FLAG_NAME_SUFFIXES: &[&str] = &["flag", "ctf"];
const FLAG_FAMILIES: &[&str] = &["bsides"];

const FLAG_CODE_CHARS: &[char] = &[';', '<', '>', '=', '$', '(', ')'];
const FLAG_CODE_KEYWORDS: &[&str] = &[
    "width", "height", "margin", "padding", "display", "font", "color", "background",
    "array_map", "strtolower", "function", "else", "return", "var ", "document", "style",
];

fn flag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9_]{2,20}\{[^{}\r\n]{1,120}\}").unwrap())
}

fn canonical_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)^([A-Za-z]+)(\{.*\})$").unwrap())
}

fn css_decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^\s*-{0,2}[a-z][a-z-]*\s*:\s*[^;{}]+;?\s*$").unwrap()
    })
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn leet_normalise(name: &str) -> String {
    name.to_lowercase()
        .chars()
        .map(|ch| match ch {
            '4' => 'a',
            '1' => 'l',
            '0' => 'o',
            '3' => 'e',
            '5' => 's',
            '7' => 't',
            '8' => 'b',
            '9' => 'g',
            '@' => 'a',
            '$' => 's',
            other => other,
        })
        .collect()
}

/// Local copy of ``printable_ratio`` (ASCII 32..126 + tab/LF/CR only).
pub fn printable_ratio_bytes(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let good = data
        .iter()
        .filter(|&&b| (32..127).contains(&b) || b == 9 || b == 10 || b == 13)
        .count();
    good as f64 / data.len() as f64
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
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f64 / total;
            -p * p.log2()
        })
        .sum()
}

fn looks_like_ciphertext(body: &str) -> bool {
    if body.is_empty() {
        return false;
    }
    let data = body.as_bytes();
    let chars: Vec<char> = body.chars().collect();
    let text_ratio = chars
        .iter()
        .filter(|ch| **ch == ' ' || !ch.is_control())
        .count() as f64
        / chars.len().max(1) as f64;
    if text_ratio.max(printable_ratio_bytes(data)) < 0.85 {
        return true;
    }
    // Only text that round-trips through latin-1 can be latin-1 mojibake.
    let mut mojibake = Vec::with_capacity(chars.len());
    for ch in &chars {
        let code = *ch as u32;
        if code > 0xFF {
            return false;
        }
        mojibake.push(code as u8);
    }
    let non_ascii = mojibake.iter().filter(|&&b| b > 126).count();
    non_ascii > 0 && shannon_entropy(&mojibake) > 3.5
}

fn looks_like_code(body: &str) -> bool {
    if body.is_empty() {
        return false;
    }
    if body.chars().any(|ch| FLAG_CODE_CHARS.contains(&ch)) {
        return true;
    }
    if body.trim_end().ends_with(';') {
        return true;
    }
    let lowered = body.to_lowercase();
    if FLAG_CODE_KEYWORDS.iter().any(|kw| lowered.contains(kw)) {
        return true;
    }
    css_decl_re().is_match(body)
}

fn is_known_flag_name(name: &str) -> bool {
    let raw = name.to_lowercase();
    if raw.is_empty() {
        return false;
    }
    for candidate in [raw.clone(), leet_normalise(&raw)] {
        if FLAG_PREFIXES.contains(&candidate.as_str()) {
            return true;
        }
        if FLAG_FAMILIES.iter().any(|family| candidate.starts_with(family)) {
            return true;
        }
        if FLAG_NAME_SUFFIXES.iter().any(|suffix| candidate.ends_with(suffix)) {
            return true;
        }
    }
    false
}

pub fn classify_flag(value: &str) -> &'static str {
    let Some((name, rest)) = value.split_once('{') else {
        return FLAG_TIER_CANDIDATE;
    };
    let body = rest.strip_suffix('}').unwrap_or(rest);
    if looks_like_ciphertext(body) {
        return FLAG_TIER_CIPHERTEXT;
    }
    if is_known_flag_name(name) {
        return FLAG_TIER_FLAG;
    }
    if looks_like_code(body) {
        return FLAG_TIER_CODE;
    }
    FLAG_TIER_CANDIDATE
}

fn before_ok(head: &str) -> bool {
    if head.is_empty() {
        return false;
    }
    let chars: Vec<char> = head.chars().collect();
    let has_cased = chars.iter().any(|c| c.is_uppercase() || c.is_lowercase());
    let all_upper = has_cased && chars.iter().all(|c| !c.is_lowercase());
    if chars.len() <= 2 && (all_upper || !chars.iter().any(|c| c.is_alphanumeric())) {
        return true;
    }
    false
}

fn trim_echo_prefix(value: &str) -> String {
    let lowered = value.to_lowercase();
    for prefix in FLAG_PREFIXES {
        let needle = format!("{}{{", prefix);
        let Some(index) = lowered.find(&needle) else {
            continue;
        };
        if index == 0 || !value.is_char_boundary(index) {
            continue;
        }
        let head = &value[..index];
        if before_ok(head) {
            return value[index..].to_string();
        }
    }
    value.to_string()
}

/// Return conservative tier-1 flags (known prefix, textual body).
pub fn find_flags(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let bytes = text.as_bytes();
    let mut found: Vec<String> = Vec::new();
    for mat in flag_re().find_iter(text) {
        let start = mat.start();
        if start > 0 && is_word_byte(bytes[start - 1]) {
            continue;
        }
        let value = trim_echo_prefix(mat.as_str());
        if classify_flag(&value) != FLAG_TIER_FLAG {
            continue;
        }
        if !found.contains(&value) {
            found.push(value);
        }
    }
    found
}

/// Plausible but unproven flags (unknown name, readable body).
pub fn find_flag_candidates(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let bytes = text.as_bytes();
    let mut found: Vec<String> = Vec::new();
    for mat in flag_re().find_iter(text) {
        let start = mat.start();
        if start > 0 && is_word_byte(bytes[start - 1]) {
            continue;
        }
        let value = trim_echo_prefix(mat.as_str());
        if classify_flag(&value) != FLAG_TIER_CANDIDATE {
            continue;
        }
        if !found.contains(&value) {
            found.push(value);
        }
    }
    found
}

/// Normalise a matched flag to the conventional lowercase ``flag{}`` form.
///
/// Only the ``flag`` prefix is lowercased; other prefixes (``CTF{}`` …) are
/// preserved verbatim.
pub fn canonical_flag(value: &str) -> String {
    let text = value.trim();
    if let Some(caps) = canonical_re().captures(text) {
        let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let rest = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        if prefix.to_lowercase() == "flag" {
            return format!("flag{}", rest);
        }
    }
    text.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_known_flags_and_skips_code() {
        assert_eq!(find_flags("x flag{hello} y"), vec!["flag{hello}"]);
        assert_eq!(find_flags("FLAG{upper}"), vec!["FLAG{upper}"]);
        assert_eq!(find_flags("ctfshow{abc}"), vec!["ctfshow{abc}"]);
        assert!(find_flags("else{$R.=\"/\";}").is_empty());
        assert!(find_flags("width:40px;").is_empty());
        assert_eq!(find_flags("notaflag{hello}"), vec!["notaflag{hello}"]);
        assert_eq!(find_flags("prefixUcFLAG{abc}"), vec!["prefixUcFLAG{abc}"]);
        assert_eq!(find_flags("X@Yflag{abc}"), vec!["flag{abc}"]);
        assert_eq!(find_flags("flag{a} and flag{a}"), vec!["flag{a}"]);
        assert_eq!(find_flags("fl4g{leet}"), vec!["fl4g{leet}"]);
    }

    #[test]
    fn candidates_keep_unknown_names() {
        let candidates = find_flag_candidates("foo{bar}");
        assert_eq!(candidates, vec!["foo{bar}"]);
    }

    #[test]
    fn canonicalises_only_flag_prefix() {
        assert_eq!(canonical_flag("FLAG{abc}"), "flag{abc}");
        assert_eq!(canonical_flag("  Flag{x}  "), "flag{x}");
        assert_eq!(canonical_flag("CTF{abc}"), "CTF{abc}");
        assert_eq!(canonical_flag("flag{multi\nline}"), "flag{multi\nline}");
        assert_eq!(canonical_flag("flag{unclosed"), "flag{unclosed");
    }

    #[test]
    fn ciphertext_bodies_are_rejected() {
        let body = "\u{00d7}B\u{00ad}\u{00cc}\u{00cd}\u{00bd}\u{00eb}rg\u{00b7}J\u{00cc}\u{00a2}Ox\u{0080}";
        let value = format!("flag{{{}}}", body);
        assert_eq!(classify_flag(&value), FLAG_TIER_CIPHERTEXT);
        assert!(find_flags(&value).is_empty());
    }
}
