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

/// Cheap necessary-and-sufficient prefilter for the `flag_re` pattern.
fn has_flag_candidate(text: &str) -> bool {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut index = 0usize;
    while index < len {
        if bytes[index] == b'{' {
            let mut word = 0usize;
            let mut back = index;
            while back > 0 && word < 2 {
                if is_word_byte(bytes[back - 1]) {
                    word += 1;
                    back -= 1;
                } else {
                    break;
                }
            }
            if word >= 2 {
                let mut chars = 0usize;
                for ch in text[index + 1..].chars() {
                    if ch == '}' {
                        if chars >= 1 {
                            return true;
                        }
                        break;
                    }
                    if ch == '{' || ch == '\r' || ch == '\n' || chars >= 120 {
                        break;
                    }
                    chars += 1;
                }
            }
        }
        index += 1;
    }
    false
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
    if body.is_ascii() {
        let mut text_good = 0usize;
        let mut print_good = 0usize;
        for &byte in body.as_bytes() {
            let control = byte < 0x20 || byte == 0x7f;
            if byte == b' ' || !control {
                text_good += 1;
            }
            if (32..127).contains(&byte) || byte == 9 || byte == 10 || byte == 13 {
                print_good += 1;
            }
        }
        let len = body.len() as f64;
        let text_ratio = text_good as f64 / len;
        let print_ratio = print_good as f64 / len;
        return text_ratio.max(print_ratio) < 0.85;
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

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let hay = haystack.as_bytes();
    let pat = needle.as_bytes();
    if pat.is_empty() {
        return true;
    }
    if pat.len() > hay.len() {
        return false;
    }
    hay.windows(pat.len())
        .any(|window| window.eq_ignore_ascii_case(pat))
}

fn looks_like_code(body: &str) -> bool {
    if body.is_empty() {
        return false;
    }
    if body.is_ascii() {
        if body
            .bytes()
            .any(|byte| matches!(byte, b';' | b'<' | b'>' | b'=' | b'$' | b'(' | b')'))
        {
            return true;
        }
        if body.trim_end().ends_with(';') {
            return true;
        }
        if FLAG_CODE_KEYWORDS
            .iter()
            .any(|keyword| contains_ascii_ci(body, keyword))
        {
            return true;
        }
        return css_decl_re().is_match(body);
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

fn flag_name_eq(name: &str, target: &str, leet: bool) -> bool {
    if name.len() != target.len() {
        return false;
    }
    for (&byte, &want) in name.as_bytes().iter().zip(target.as_bytes()) {
        let mut value = byte.to_ascii_lowercase();
        if leet {
            value = match value {
                b'4' => b'a',
                b'1' => b'l',
                b'0' => b'o',
                b'3' => b'e',
                b'5' => b's',
                b'7' => b't',
                b'8' => b'b',
                b'9' => b'g',
                b'@' => b'a',
                b'$' => b's',
                other => other,
            };
        }
        if value != want {
            return false;
        }
    }
    true
}

fn is_known_flag_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if name.is_ascii() {
        for leet in [false, true] {
            if FLAG_PREFIXES
                .iter()
                .any(|prefix| flag_name_eq(name, prefix, leet))
            {
                return true;
            }
            if FLAG_FAMILIES
                .iter()
                .any(|family| name.len() >= family.len() && flag_name_eq(&name[..family.len()], family, leet))
            {
                return true;
            }
            if FLAG_NAME_SUFFIXES
                .iter()
                .any(|suffix| name.len() >= suffix.len() && flag_name_eq(&name[name.len() - suffix.len()..], suffix, leet))
            {
                return true;
            }
        }
        return false;
    }
    let raw = name.to_lowercase();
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
    let mut len = 0usize;
    let mut has_cased = false;
    let mut has_lower = false;
    let mut any_alnum = false;
    for ch in head.chars() {
        len += 1;
        if ch.is_uppercase() || ch.is_lowercase() {
            has_cased = true;
        }
        if ch.is_lowercase() {
            has_lower = true;
        }
        if ch.is_alphanumeric() {
            any_alnum = true;
        }
    }
    let all_upper = has_cased && !has_lower;
    len <= 2 && (all_upper || !any_alnum)
}

fn starts_with_known_prefix(value: &str) -> bool {
    let bytes = value.as_bytes();
    FLAG_PREFIXES.iter().any(|prefix| {
        bytes.len() > prefix.len()
            && bytes[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
            && bytes[prefix.len()] == b'{'
    })
}

fn find_ascii_prefix_brace(value: &str, prefix: &str) -> Option<usize> {
    let hay = value.as_bytes();
    let pat = prefix.as_bytes();
    if pat.is_empty() || hay.len() <= pat.len() {
        return None;
    }
    for start in 0..=hay.len() - pat.len() - 1 {
        if hay[start..start + pat.len()].eq_ignore_ascii_case(pat)
            && hay[start + pat.len()] == b'{'
        {
            return Some(start);
        }
    }
    None
}

fn trim_echo_prefix(value: &str) -> &str {
    if starts_with_known_prefix(value) {
        return value;
    }
    if value.is_ascii() {
        for prefix in FLAG_PREFIXES {
            let Some(index) = find_ascii_prefix_brace(value, prefix) else {
                continue;
            };
            if index == 0 || !value.is_char_boundary(index) {
                continue;
            }
            if before_ok(&value[..index]) {
                return &value[index..];
            }
        }
        return value;
    }
    let lowered = value.to_lowercase();
    for prefix in FLAG_PREFIXES {
        let Some(index) = find_lower_prefix_brace(&lowered, prefix) else {
            continue;
        };
        if index == 0 || !value.is_char_boundary(index) {
            continue;
        }
        let head = &value[..index];
        if before_ok(head) {
            return &value[index..];
        }
    }
    value
}

fn find_lower_prefix_brace(lowered: &str, prefix: &str) -> Option<usize> {
    let hay = lowered.as_bytes();
    let pat = prefix.as_bytes();
    if pat.is_empty() || hay.len() <= pat.len() {
        return None;
    }
    for start in 0..=hay.len() - pat.len() - 1 {
        if &hay[start..start + pat.len()] == pat && hay[start + pat.len()] == b'{' {
            return Some(start);
        }
    }
    None
}

/// Return conservative tier-1 flags (known prefix, textual body).
pub fn find_flags(text: &str) -> Vec<String> {
    if text.is_empty() || !has_flag_candidate(text) {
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
        if classify_flag(value) != FLAG_TIER_FLAG {
            continue;
        }
        if !found.iter().any(|existing| existing.as_str() == value) {
            found.push(value.to_string());
        }
    }
    found
}

/// Plausible but unproven flags (unknown name, readable body).
pub fn find_flag_candidates(text: &str) -> Vec<String> {
    if text.is_empty() || !has_flag_candidate(text) {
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
        if classify_flag(value) != FLAG_TIER_CANDIDATE {
            continue;
        }
        if !found.iter().any(|existing| existing.as_str() == value) {
            found.push(value.to_string());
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
    fn flag_prefilter_matches_regex_presence() {
        let cases = [
            "plain text",
            "x flag{hello} y",
            "a{short}",
            "ab{}",
            "ab{\n}",
            "ab{x{y}}",
            "ab{a}b{cd}",
            "{\u{4e2d}\u{6587}}",
            "ab{\u{4e2d}\u{6587}}",
            "\u{4e2d}\u{6587}{x}",
            "ab{",
            "ab{123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890}",
            "ab{1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901}",
            "a b{ok}",
            "__{x}",
        ];
        for case in cases {
            let expected = flag_re().find_iter(case).next().is_some();
            assert_eq!(has_flag_candidate(case), expected, "case {case:?}");
        }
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
