//! Small text/crypto helpers ported from ``fnet/utils/codec.py``.
//!
//! Only the decode helpers used by the feature handlers are implemented
//! here: Base64/Base32/hex/URL decoding, the ``_best_effort`` text decoder
//! and the ``decode_chain`` BFS helper.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

fn whitespace_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+").unwrap())
}

fn hex_clean_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)0x|[\s:,]").unwrap())
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode like Python's ``urllib.parse.unquote`` (UTF-8 replace).
pub fn url_unquote(text: &str) -> String {
    if !text.contains('%') {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex_val(bytes[index + 1]), hex_val(bytes[index + 2])) {
                out.push(high * 16 + low);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Tolerant Base64 decode matching ``base64.b64decode(..., validate=False)``.
///
/// Python discards every character outside the base64 alphabet (except that
/// ``=`` only counts as padding when it trails the cleaned string; stray
/// ``=`` in the middle is ignored).  Padding validation follows the cleaned
/// data length: 2 leftover chars need ``>=2`` trailing ``=``, 3 need ``>=1``.
pub fn tolerant_base64_decode(input: &str) -> Option<Vec<u8>> {
    tolerant_base64_decode_with_padding(input, 0)
}

/// Like [`tolerant_base64_decode`], but behaves as if ``extra_padding``
/// trailing ``=`` characters had been appended to ``input`` without building
/// an intermediate padded string.
pub fn tolerant_base64_decode_with_padding(input: &str, extra_padding: usize) -> Option<Vec<u8>> {
    if !input.is_ascii() {
        return None;
    }
    let bytes = input.as_bytes();
    let mut data_count = 0usize;
    let mut trailing_pad = 0usize;
    for &byte in bytes {
        if byte == b'=' {
            trailing_pad += 1;
        } else if base64_byte_value(byte).is_some() {
            data_count += 1;
            trailing_pad = 0;
        }
    }
    trailing_pad += extra_padding;
    let remainder = data_count % 4;
    match remainder {
        1 => return None,
        2 if trailing_pad < 2 => return None,
        3 if trailing_pad < 1 => return None,
        _ => {}
    }
    let mut out: Vec<u8> = Vec::with_capacity(data_count / 4 * 3 + 2);
    let mut group = [0u8; 4];
    let mut count = 0usize;
    for &byte in bytes {
        let Some(value) = base64_byte_value(byte) else {
            continue;
        };
        group[count] = value;
        count += 1;
        if count == 4 {
            let combined = ((group[0] as u32) << 18)
                | ((group[1] as u32) << 12)
                | ((group[2] as u32) << 6)
                | group[3] as u32;
            out.push((combined >> 16) as u8);
            out.push((combined >> 8) as u8);
            out.push(combined as u8);
            count = 0;
        }
    }
    if count == 2 {
        let combined = ((group[0] as u32) << 18) | ((group[1] as u32) << 12);
        out.push((combined >> 16) as u8);
    } else if count == 3 {
        let combined =
            ((group[0] as u32) << 18) | ((group[1] as u32) << 12) | ((group[2] as u32) << 6);
        out.push((combined >> 16) as u8);
        out.push((combined >> 8) as u8);
    }
    Some(out)
}

fn base64_byte_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn py_isprintable_unicode(ch: char) -> bool {
    if ch == ' ' {
        return true;
    }
    if ch.is_control() {
        return false;
    }
    !matches!(
        ch,
        '\u{00a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
    )
}

fn py_printable(ch: char) -> bool {
    let code = ch as u32;
    if (32..=126).contains(&code) || matches!(code, 9 | 10 | 11 | 12 | 13) {
        return true;
    }
    py_isprintable_unicode(ch)
}

fn printable_ratio_text(text: &str) -> f64 {
    let total = text.chars().count();
    if total == 0 {
        return 0.0;
    }
    let good = text.chars().filter(|ch| py_printable(*ch)).count();
    good as f64 / total as f64
}

/// ``codec._best_effort``: utf-8 → gbk → latin-1 with a printable check.
pub fn best_effort(raw: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(raw) {
        if printable_ratio_text(text) > 0.85 {
            return text.to_string();
        }
    }
    if let Some(text) = crate::pcap::decode_gbk_strict(raw) {
        if printable_ratio_text(&text) > 0.85 {
            return text;
        }
    }
    raw.iter().map(|&byte| byte as char).collect()
}

/// ``codec.b64decode_text``: strip whitespace, pad, decode, best-effort text.
pub fn b64decode_text(value: &str) -> String {
    let stripped = whitespace_re().replace_all(value, "");
    let mut padded = stripped.into_owned();
    let length = padded.chars().count();
    let padding = (4 - length % 4) % 4;
    padded.push_str(&"=".repeat(padding));
    match tolerant_base64_decode(&padded) {
        Some(raw) => best_effort(&raw),
        None => padded,
    }
}

fn base32_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'2'..=b'7' => Some(byte - b'2' + 26),
        _ => None,
    }
}

fn base32_decode_strict(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    if bytes.len() % 8 != 0 {
        return None;
    }
    let mut data_bytes: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut pad_start: Option<usize> = None;
    for (index, &byte) in bytes.iter().enumerate() {
        if byte == b'=' {
            if pad_start.is_none() {
                pad_start = Some(index);
            }
            continue;
        }
        if pad_start.is_some() {
            return None;
        }
        let _ = base32_value(byte)?;
        data_bytes.push(byte);
    }
    let data_len = data_bytes.len();
    let pad_count = bytes.len() - data_len;
    let expected_pad = match data_len % 8 {
        0 => 0,
        2 => 6,
        4 => 4,
        5 => 3,
        7 => 1,
        _ => return None,
    };
    if pad_count != expected_pad {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(data_len * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in data_bytes {
        let value = base32_value(byte)? as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// ``codec.b32decode_text``: strip whitespace, uppercase, pad, decode.
pub fn b32decode_text(value: &str) -> String {
    let stripped = whitespace_re().replace_all(value, "");
    let mut padded = stripped.to_uppercase();
    let length = padded.chars().count();
    let padding = (8 - length % 8) % 8;
    padded.push_str(&"=".repeat(padding));
    match base32_decode_strict(&padded) {
        Some(raw) => best_effort(&raw),
        None => padded,
    }
}

/// ``codec.hexdecode_text``: strip ``0x``/separators, drop odd nibble, decode.
pub fn hexdecode_text(value: &str) -> String {
    let cleaned = hex_clean_re().replace_all(value, "");
    let mut text = cleaned.into_owned();
    if text.chars().count() % 2 == 1 {
        text.pop();
    }
    match hex::decode(&text) {
        Ok(raw) => best_effort(&raw),
        Err(_) => text,
    }
}

/// ``codec.decode_chain``: breadth-first decode candidates.
pub fn decode_chain(value: &str, rounds: usize) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    let mut seen_set: HashSet<String> = HashSet::new();
    let mut frontier: Vec<String> = vec![value.to_string()];
    let funcs: [fn(&str) -> String; 4] = [
        b64decode_text,
        b32decode_text,
        hexdecode_text,
        url_unquote,
    ];
    for _ in 0..rounds {
        let mut next: Vec<String> = Vec::new();
        for item in &frontier {
            for func in funcs {
                let out = func(item);
                if !out.is_empty() && out != *item && seen_set.insert(out.clone()) {
                    seen.push(out.clone());
                    next.push(out);
                }
            }
        }
        frontier = next;
        if frontier.is_empty() {
            break;
        }
    }
    seen
}

/// Byte-level Shannon entropy in bits per byte (0..8).
pub fn shannon_entropy(data: &[u8]) -> f64 {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_unquote_matches_python() {
        assert_eq!(url_unquote("a%20b"), "a b");
        assert_eq!(url_unquote("%E4%B8%AD"), "中");
        assert_eq!(url_unquote("100%zz"), "100%zz");
        assert_eq!(url_unquote("%"), "%");
        assert_eq!(url_unquote("%2"), "%2");
        assert_eq!(url_unquote("%FF"), "\u{fffd}");
        assert_eq!(url_unquote("%FF%FE"), "\u{fffd}\u{fffd}");
        assert_eq!(url_unquote("中%20文"), "中 文");
        assert_eq!(url_unquote("a%2fb"), "a/b");
        assert_eq!(url_unquote("%00"), "\0");
        assert_eq!(url_unquote("a+b"), "a+b");
    }

    #[test]
    fn b64decode_text_matches_python() {
        assert_eq!(b64decode_text("!!!!"), "");
        assert_eq!(b64decode_text("Zg"), "f");
        assert_eq!(b64decode_text("Zg="), "f");
        assert_eq!(b64decode_text("Zg=="), "f");
        assert_eq!(b64decode_text("Zm9v="), "foo");
        assert_eq!(b64decode_text("aGVsbG8"), "hello");
        assert_eq!(b64decode_text("aGVsbG8="), "hello");
        assert_eq!(b64decode_text("ZmxhZ3t4fQ=="), "flag{x}");
        assert_eq!(b64decode_text("ZmxhZ3t4fQ"), "flag{x}");
        assert_eq!(b64decode_text("\x01ZmxhZ3t4fQ==\x07"), "flag{x}");
        assert_eq!(b64decode_text("pass=QGluaV9z"), "カ,@ini_s");
        assert_eq!(b64decode_text("ZmxhZ3tiNjR9\n"), "flag{b64}");
    }

    #[test]
    fn b32decode_text_matches_python() {
        assert_eq!(b32decode_text(""), "");
        assert_eq!(b32decode_text("MZWGCZ33G56Q===="), "flag{7}");
        assert_eq!(b32decode_text("mzwgcz33g56q"), "flag{7}");
        assert_eq!(b32decode_text("!!!"), "!!!=====");
        assert_eq!(b32decode_text("A"), "A=======");
        assert_eq!(b32decode_text("AB"), "\0");
        assert_eq!(b32decode_text("MZXW6==="), "foo");
        assert_eq!(b32decode_text("MZXW6YQ="), "foob");
        assert_eq!(b32decode_text("MZXW6YTB"), "fooba");
        assert_eq!(b32decode_text("MZXW6YTBOI======"), "foobar");
    }

    #[test]
    fn hexdecode_text_matches_python() {
        assert_eq!(hexdecode_text("666c61677b6865787d"), "flag{hex}");
        assert_eq!(hexdecode_text("66 6c 61 67"), "flag");
        assert_eq!(hexdecode_text("0x66 6c:61,67"), "flag");
        assert_eq!(hexdecode_text("666"), "f");
        assert_eq!(hexdecode_text("zz"), "zz");
    }

    #[test]
    fn decode_chain_matches_python_order() {
        assert_eq!(
            decode_chain("ZmxhZ3tjaGFpbn0=", 2),
            vec![
                "flag{chain}",
                "ZMXHZ3TJAGFPBN0=",
                "flag{chain}=",
                "FLAG{CHAIN}=====",
                "flag{chain",
                "dÅÇgtÉ\0aO\u{4}Ý",
            ]
        );
        assert_eq!(
            decode_chain("666c61677b6865787d", 2),
            vec![
                "ë®\u{9c}ë^»í¾¼ë\u{9e}üí",
                "666C61677B6865787D======",
                "flag{hex}",
                "ë®\u{9c}ë^»í¾¼ë\u{9e}üí===",
                "Ë®\u{9c}Ë^»Í¾¼Ë\u{9e}ÜÍ===",
                "ë®\u{9c}ë^»í¾¼ë\u{9e}ü",
                "ë®\u{82}ë^»ì\u{1e}¼ë\u{9e}üì",
                "~V\u{a0}\u{85}ì",
                "FLAG{HEX}=======",
                "flag{hex",
            ]
        );
    }

    #[test]
    fn best_effort_and_entropy() {
        assert_eq!(best_effort(b""), "");
        assert_eq!(best_effort(b"\xff\xfe"), "ÿþ");
        assert_eq!(best_effort(b"flag{x}"), "flag{x}");
        assert_eq!(best_effort(b"\xc4\xe3\xba\xc3"), "你好");
        assert_eq!(best_effort(b"\x80"), "\u{80}");
        assert!((shannon_entropy(b"abcd") - 2.0).abs() < 1e-9);
        assert_eq!(shannon_entropy(b""), 0.0);
    }
    fn tolerant_base64_reference(input: &str) -> Option<Vec<u8>> {
        if !input.is_ascii() {
            return None;
        }
        fn value(ch: char) -> Option<u8> {
            match ch {
                'A'..='Z' => Some(ch as u8 - b'A'),
                'a'..='z' => Some(ch as u8 - b'a' + 26),
                '0'..='9' => Some(ch as u8 - b'0' + 52),
                '+' => Some(62),
                '/' => Some(63),
                _ => None,
            }
        }
        let cleaned: Vec<char> = input
            .chars()
            .filter(|ch| *ch == '=' || value(*ch).is_some())
            .collect();
        let data_count = cleaned.iter().filter(|ch| **ch != '=').count();
        let trailing_pad = cleaned.iter().rev().take_while(|ch| **ch == '=').count();
        match data_count % 4 {
            1 => return None,
            2 if trailing_pad < 2 => return None,
            3 if trailing_pad < 1 => return None,
            _ => {}
        }
        let data: Vec<u8> = cleaned.iter().filter_map(|ch| value(*ch)).collect();
        let mut out = Vec::with_capacity(data.len() / 4 * 3);
        let mut index = 0usize;
        while index + 4 <= data.len() {
            let combined = ((data[index] as u32) << 18)
                | ((data[index + 1] as u32) << 12)
                | ((data[index + 2] as u32) << 6)
                | data[index + 3] as u32;
            out.push((combined >> 16) as u8);
            out.push((combined >> 8) as u8);
            out.push(combined as u8);
            index += 4;
        }
        let remaining = data.len() - index;
        if remaining == 2 {
            let combined = ((data[index] as u32) << 18) | ((data[index + 1] as u32) << 12);
            out.push((combined >> 16) as u8);
        } else if remaining == 3 {
            let combined = ((data[index] as u32) << 18)
                | ((data[index + 1] as u32) << 12)
                | ((data[index + 2] as u32) << 6);
            out.push((combined >> 16) as u8);
            out.push((combined >> 8) as u8);
        }
        Some(out)
    }

    #[test]
    fn tolerant_base64_fast_path_matches_reference() {
        let alphabet: Vec<char> =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=!@ \t\r\n"
                .chars()
                .collect();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            state >> 33
        };
        let mut samples: Vec<String> = vec![
            String::new(),
            "Zg".into(),
            "Zg=".into(),
            "Zg==".into(),
            "Zm9v".into(),
            "Zm9v=".into(),
            "pass=QGluaV9z".into(),
            "!!!".into(),
            "\x01ZmxhZ3t4fQ==\x07".into(),
            "Z m x h Z 3 t 0 f Q = =".into(),
            "AAAA".into(),
            "AAA=".into(),
            "AA==".into(),
            "A===".into(),
            "AAAA====".into(),
            "AA=AA".into(),
            "中文".into(),
            "ZmxhZ3t4fQ==中文".into(),
        ];
        for _ in 0..600 {
            let len = (next() % 28) as usize;
            let mut sample = String::with_capacity(len);
            for _ in 0..len {
                sample.push(alphabet[(next() as usize) % alphabet.len()]);
            }
            samples.push(sample);
        }
        for sample in samples {
            let expected = tolerant_base64_reference(&sample);
            assert_eq!(
                tolerant_base64_decode(&sample),
                expected,
                "sample={sample:?}"
            );
            assert_eq!(
                tolerant_base64_decode_with_padding(&sample, 0),
                expected,
                "sample={sample:?}"
            );
            for extra in 1..=4usize {
                let padded = format!("{}{}", sample, "=".repeat(extra));
                assert_eq!(
                    tolerant_base64_decode_with_padding(&sample, extra),
                    tolerant_base64_decode(&padded),
                    "sample={sample:?} extra={extra}"
                );
            }
        }
    }

}
