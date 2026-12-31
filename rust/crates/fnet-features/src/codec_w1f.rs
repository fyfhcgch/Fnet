//! Flag scanning and small Python-compatible formatting helpers.
//!
//! Port of the flag policy in ``fnet/utils/codec.py`` (plus the tunnel
//! helper in ``fnet/utils/tunnel.py``) used by the crypto handlers.

use std::sync::OnceLock;

use fnet_core::pcap::printable_ratio;
use regex::Regex;

const FLAG_PREFIXES: &[&str] = &[
    "ctfshow", "picoctf", "nssctf", "dasctf", "moectf", "newstar", "dest0g3",
    "glacier", "hgame", "n1ctf", "vnctf", "utctf", "suctf", "buu", "buuctf",
    "xman", "iscc", "nss", "flagx", "begin", "flag", "idf", "ctf",
];

const FLAG_PREFIX_FAMILIES: &[&str] = &["bsides"];

const FLAG_NAME_SUFFIXES: &[&str] = &["flag", "ctf"];

const FLAG_CODE_CHARS: &str = ";<>=$()";

const FLAG_CODE_KEYWORDS: &[&str] = &[
    "width", "height", "margin", "padding", "display", "font", "color",
    "background", "array_map", "strtolower", "function", "else", "return",
    "var ", "document", "style",
];

pub const FLAG_TIER_FLAG: &str = "flag";
pub const FLAG_TIER_CANDIDATE: &str = "candidate";
pub const FLAG_TIER_CODE: &str = "code";
pub const FLAG_TIER_CIPHERTEXT: &str = "ciphertext";

const TUNNEL_PREFIXES: &[&str] = &[
    "flag", "ctf", "nssctf", "ctfshow", "picoctf", "dasctf", "moectf",
    "hgame", "flagx", "n1ctf", "idf", "begin", "sctf", "iscc", "buuctf",
    "qwb", "de1ctf", "hfctf", "antctf", "starctf",
];

fn flag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9_]{2,20}\{[^{}\r\n]{1,120}\}").expect("valid regex")
    })
}

fn flag_re_long() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9_]{2,20}\{[^{}\r\n]{1,400}\}").expect("valid regex")
    })
}

fn css_decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^\s*-{0,2}[a-z][a-z-]*\s*:\s*[^;{}]+;?\s*$")
            .expect("valid regex")
    })
}

fn tunnel_loose_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let prefixes = TUNNEL_PREFIXES.join("|");
        Regex::new(&format!(
            r"(?i)(?:{prefixes})\{{[^{{\}}\r\n]{{1,300}}\}}"
        ))
        .expect("valid regex")
    })
}

/// Approximate Python's ``str.isprintable``.
pub fn is_printable_char(ch: char) -> bool {
    if ch == ' ' {
        return true;
    }
    if ch.is_control() {
        return false;
    }
    // Unicode line/paragraph separators and common format chars.
    !matches!(
        ch,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
    )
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

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0;
    for count in counts {
        if count > 0 {
            let p = count as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn looks_like_ciphertext(body: &str) -> bool {
    if body.is_empty() {
        return false;
    }
    let data = body.as_bytes();
    let chars: Vec<char> = body.chars().collect();
    let text_ratio = chars.iter().filter(|&&ch| is_printable_char(ch)).count() as f64
        / chars.len() as f64;
    if text_ratio.max(printable_ratio(data)) < 0.85 {
        return true;
    }
    let mut mojibake: Vec<u8> = Vec::with_capacity(chars.len());
    for &ch in &chars {
        let code = ch as u32;
        if code > 0xFF {
            return false;
        }
        mojibake.push(code as u8);
    }
    let non_ascii = mojibake.iter().filter(|&&byte| byte > 126).count();
    non_ascii > 0 && shannon_entropy(&mojibake) > 3.5
}

fn looks_like_code(body: &str) -> bool {
    if body.is_empty() {
        return false;
    }
    if body.chars().any(|ch| FLAG_CODE_CHARS.contains(ch)) {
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

fn before_ok(head: &str) -> bool {
    if head.is_empty() {
        return false;
    }
    if head.chars().count() <= 2 {
        let has_cased = head.chars().any(|ch| ch.is_alphabetic());
        let all_upper = head
            .chars()
            .filter(|ch| ch.is_alphabetic())
            .all(|ch| ch.is_uppercase());
        let is_upper = has_cased && all_upper;
        if is_upper || !head.chars().any(|ch| ch.is_alphanumeric()) {
            return true;
        }
    }
    false
}

fn trim_echo_prefix(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let lowered: Vec<char> = value.to_lowercase().chars().collect();
    for prefix in FLAG_PREFIXES {
        let needle: Vec<char> = format!("{prefix}{{").chars().collect();
        let mut found: Option<usize> = None;
        if lowered.len() >= needle.len() {
            for index in 0..=lowered.len() - needle.len() {
                if lowered[index..index + needle.len()] == needle[..] {
                    found = Some(index);
                    break;
                }
            }
        }
        let Some(index) = found else {
            continue;
        };
        if index == 0 {
            continue;
        }
        let head: String = chars[..index.min(chars.len())].iter().collect();
        if before_ok(&head) {
            return chars[index.min(chars.len())..].iter().collect();
        }
    }
    value.to_string()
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
        if FLAG_PREFIX_FAMILIES
            .iter()
            .any(|family| candidate.starts_with(family))
        {
            return true;
        }
        if FLAG_NAME_SUFFIXES
            .iter()
            .any(|suffix| candidate.ends_with(suffix))
        {
            return true;
        }
    }
    false
}

pub fn classify_flag(value: &str) -> &'static str {
    if !value.contains('{') {
        return FLAG_TIER_CANDIDATE;
    }
    let (name, rest) = value.split_once('{').unwrap_or((value, ""));
    let body = if rest.ends_with('}') {
        &rest[..rest.len() - 1]
    } else {
        rest
    };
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

fn iter_matches(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for mat in flag_re().find_iter(text) {
        let start = mat.start();
        let before = text[..start].chars().next_back();
        if let Some(ch) = before {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                continue;
            }
        }
        out.push(trim_echo_prefix(mat.as_str()));
    }
    out
}

pub fn find_flags(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for value in iter_matches(text) {
        if classify_flag(&value) != FLAG_TIER_FLAG {
            continue;
        }
        if !found.contains(&value) {
            found.push(value);
        }
    }
    found
}

pub fn find_flag_candidates(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for value in iter_matches(text) {
        if classify_flag(&value) != FLAG_TIER_CANDIDATE {
            continue;
        }
        if !found.contains(&value) {
            found.push(value);
        }
    }
    found
}

/// ``fnet.utils.tunnel.find_flags`` (bytes or already-decoded text).
pub fn tunnel_find_flags_bytes(data: &[u8]) -> Vec<String> {
    let text = fnet_core::pcap::payload_text_bytes(data);
    tunnel_find_flags_text(&text)
}

pub fn tunnel_find_flags_text(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut found: Vec<String> = Vec::new();
    for value in find_flags(text) {
        let prefix = value.split('{').next().unwrap_or("").to_lowercase();
        if TUNNEL_PREFIXES.contains(&prefix.as_str()) && !found.contains(&value) {
            found.push(value);
        }
    }
    for mat in tunnel_loose_re().find_iter(text) {
        let value = mat.as_str().to_string();
        if !found.contains(&value) {
            found.push(value);
        }
    }
    found
}

/// Long flag regex used for URL/body scanning in a few handlers.
pub fn find_long_flags(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for mat in flag_re_long().find_iter(text) {
        let start = mat.start();
        let before = text[..start].chars().next_back();
        if let Some(ch) = before {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                continue;
            }
        }
        let value = trim_echo_prefix(mat.as_str());
        if !found.contains(&value) {
            found.push(value);
        }
    }
    found
}

// ---------------------------------------------------------------------------
// Python-compatible string formatting for logs / findings extra
// ---------------------------------------------------------------------------

pub fn python_bool_str(value: bool) -> &'static str {
    if value {
        "True"
    } else {
        "False"
    }
}

pub fn python_float_str(value: f64) -> String {
    if value.is_finite() && value.fract() == 0.0 && value.abs() < 1e16 {
        format!("{value:.1}")
    } else {
        format!("{value}")
    }
}

pub fn python_str_repr(value: &str) -> String {
    let quote = if value.contains('\'') && !value.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if !is_printable_char(c) => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

pub fn python_list_str(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|item| python_str_repr(item)).collect();
    format!("[{}]", parts.join(", "))
}

pub fn python_bytes_repr(data: &[u8]) -> String {
    let mut out = String::from("b'");
    for &byte in data {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("\\'"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            32..=126 => out.push(byte as char),
            _ => out.push_str(&format!("\\x{byte:02x}")),
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_known_flags_and_demotes_candidates() {
        assert_eq!(
            find_flags("hello flag{abc123} world ctf{xyz}"),
            vec!["flag{abc123}".to_string(), "ctf{xyz}".to_string()]
        );
        assert!(find_flags("other{value}").is_empty());
        assert_eq!(
            find_flag_candidates("other{value}"),
            vec!["other{value}".to_string()]
        );
        assert!(find_flags("x{color:red;}").is_empty());
        assert_eq!(
            find_flags("X@Yflag{echo}"),
            vec!["flag{echo}".to_string()]
        );
    }

    #[test]
    fn trims_echo_prefix_and_ignores_code() {
        assert_eq!(classify_flag("flag{ok}"), FLAG_TIER_FLAG);
        assert_eq!(classify_flag("bsidessf{ok}"), FLAG_TIER_FLAG);
        assert_eq!(classify_flag("fl4g{leet}"), FLAG_TIER_FLAG);
        assert_eq!(classify_flag("x{color: red}"), FLAG_TIER_CODE);
        assert_eq!(classify_flag("x{a;b}"), FLAG_TIER_CODE);
    }

    #[test]
    fn python_repr_helpers() {
        assert_eq!(python_bool_str(true), "True");
        assert_eq!(python_float_str(7.0), "7.0");
        assert_eq!(python_float_str(7.9876), "7.9876");
        assert_eq!(python_str_repr("abc"), "'abc'");
        assert_eq!(
            python_list_str(&["flag{a}".to_string(), "flag{b}".to_string()]),
            "['flag{a}', 'flag{b}']"
        );
    }
}
