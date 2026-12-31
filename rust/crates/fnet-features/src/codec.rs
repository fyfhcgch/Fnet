//! Small text/codec helpers used by the flow handlers (port of the subset of
//! ``fnet/utils/codec.py`` and ``fnet/utils/pcap.py`` they rely on).

use base64::Engine;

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

fn printable_char(ch: char) -> bool {
    let code = ch as u32;
    (0x20..0x7f).contains(&code) || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\u{0b}' || ch == '\u{0c}'
}

pub fn text_printable_ratio(text: &str) -> f64 {
    if text.is_empty() {
        return 0.0;
    }
    let good = text
        .chars()
        .filter(|ch| printable_char(*ch) || is_py_printable(*ch))
        .count();
    good as f64 / text.chars().count() as f64
}

pub fn latin1(data: &[u8]) -> String {
    data.iter().map(|&b| b as char).collect()
}

fn best_effort(raw: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(raw) {
        if text_printable_ratio(text) > 0.85 {
            return text.to_string();
        }
    }
    if let Some(text) = encoding_rs::GBK.decode_without_bom_handling_and_without_replacement(raw) {
        if text_printable_ratio(&text) > 0.85 {
            return text.into_owned();
        }
    }
    let text = latin1(raw);
    if text_printable_ratio(&text) > 0.85 {
        return text;
    }
    latin1(raw)
}

/// Forgiving base64 decode matching Python ``base64.b64decode(validate=False)``.
pub fn b64decode_forgiving(text: &str) -> Result<Vec<u8>, ()> {
    let mut cleaned: Vec<u8> = Vec::new();
    for byte in text.bytes() {
        if byte == b'=' {
            break;
        }
        if byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/' {
            cleaned.push(byte);
        }
    }
    let rem = cleaned.len() % 4;
    if rem == 1 {
        return Err(());
    }
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut lookup = [255u8; 256];
    for (i, ch) in TABLE.iter().enumerate() {
        lookup[*ch as usize] = i as u8;
    }
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4);
    let mut i = 0usize;
    while i + 4 <= cleaned.len() {
        let a = lookup[cleaned[i] as usize] as u32;
        let b = lookup[cleaned[i + 1] as usize] as u32;
        let c = lookup[cleaned[i + 2] as usize] as u32;
        let d = lookup[cleaned[i + 3] as usize] as u32;
        out.push(((a << 2) | (b >> 4)) as u8);
        out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
        out.push((((c & 0x03) << 6) | d) as u8);
        i += 4;
    }
    match rem {
        2 => {
            let a = lookup[cleaned[i] as usize] as u32;
            let b = lookup[cleaned[i + 1] as usize] as u32;
            out.push(((a << 2) | (b >> 4)) as u8);
        }
        3 => {
            let a = lookup[cleaned[i] as usize] as u32;
            let b = lookup[cleaned[i + 1] as usize] as u32;
            let c = lookup[cleaned[i + 2] as usize] as u32;
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
        }
        _ => {}
    }
    Ok(out)
}

/// Strict base64 decode matching ``base64.b64decode(..., validate=True)``.
pub fn b64decode_strict(text: &str) -> Result<Vec<u8>, ()> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err(());
    }
    let pad = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 {
        return Err(());
    }
    let body = &bytes[..bytes.len() - pad];
    if body.iter().any(|b| !(b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')) {
        return Err(());
    }
    let mut cleaned = body.to_vec();
    cleaned.extend(std::iter::repeat(b'=').take(pad));
    let mut lookup = [255u8; 256];
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (i, ch) in TABLE.iter().enumerate() {
        lookup[*ch as usize] = i as u8;
    }
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4);
    let mut i = 0usize;
    while i < cleaned.len() {
        let a = lookup[cleaned[i] as usize];
        let b = lookup[cleaned[i + 1] as usize];
        if a == 255 || b == 255 {
            return Err(());
        }
        let c_byte = cleaned[i + 2];
        let d_byte = cleaned[i + 3];
        let c = if c_byte == b'=' { 0 } else { lookup[c_byte as usize] };
        let d = if d_byte == b'=' { 0 } else { lookup[d_byte as usize] };
        if c == 255 || d == 255 {
            return Err(());
        }
        if c_byte == b'=' && d_byte != b'=' {
            return Err(());
        }
        out.push(((a as u32) << 2 | (b as u32) >> 4) as u8);
        if c_byte != b'=' {
            out.push((((b as u32 & 0x0f) << 4) | (c as u32) >> 2) as u8);
        }
        if d_byte != b'=' {
            out.push((((c as u32 & 0x03) << 6) | d as u32) as u8);
        }
        i += 4;
    }
    Ok(out)
}

/// Strict base32 decode (uppercase, padded to a multiple of 8).
pub fn b32decode_strict(text: &str) -> Result<Vec<u8>, ()> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() % 8 != 0 {
        return Err(());
    }
    let mut out = Vec::with_capacity(bytes.len() * 5 / 8);
    for chunk in bytes.chunks(8) {
        let mut values = [0u8; 8];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                pad += 1;
                values[i] = 0;
                continue;
            }
            if pad > 0 {
                return Err(());
            }
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'2'..=b'7' => b - b'2' + 26,
                _ => return Err(()),
            };
            values[i] = v;
        }
        if pad > 6 {
            return Err(());
        }
        let mut bits: u64 = 0;
        for v in values {
            bits = (bits << 5) | v as u64;
        }
        let nbytes = match pad {
            0 => 5,
            1 => 4,
            3 => 3,
            4 => 2,
            6 => 1,
            _ => return Err(()),
        };
        for j in 0..nbytes {
            out.push((bits >> (32 - 8 * j)) as u8);
        }
    }
    Ok(out)
}

fn strip_ws(text: &str) -> String {
    text.chars().filter(|ch| !ch.is_whitespace()).collect()
}

pub fn b64decode_text(value: &str) -> String {
    let mut text = strip_ws(value);
    let pad = (4 - text.len() % 4) % 4;
    text.push_str(&"=".repeat(pad));
    match b64decode_forgiving(&text) {
        Ok(raw) => best_effort(&raw),
        Err(()) => text,
    }
}

pub fn b32decode_text(value: &str) -> String {
    let mut text = strip_ws(value).to_uppercase();
    let pad = (8 - text.len() % 8) % 8;
    text.push_str(&"=".repeat(pad));
    match b32decode_strict(&text) {
        Ok(raw) => best_effort(&raw),
        Err(()) => text,
    }
}

pub fn hexdecode_text(value: &str) -> String {
    let mut cleaned = String::new();
    let chars: Vec<char> = value.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '0' && i + 1 < chars.len() && (chars[i + 1] == 'x' || chars[i + 1] == 'X') {
            i += 2;
            continue;
        }
        if ch.is_whitespace() || ch == ':' || ch == ',' {
            i += 1;
            continue;
        }
        cleaned.push(ch);
        i += 1;
    }
    if cleaned.len() % 2 == 1 {
        cleaned.pop();
    }
    match hex::decode(&cleaned) {
        Ok(raw) => best_effort(&raw),
        Err(_) => cleaned,
    }
}

pub fn urldecode_text(value: &str) -> String {
    if !value.contains('%') {
        return value.to_string();
    }
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'%' {
            out.push(b'%');
            i += 1;
            continue;
        }
        // Preserve the UTF-8 bytes of the literal character.
        let ch = value[i..].chars().next().unwrap();
        let mut buf = [0u8; 4];
        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        i += ch.len_utf8();
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// RFC 3986 percent decoding to bytes (``urllib.parse.unquote_to_bytes``).
pub fn unquote_to_bytes(value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'%' {
            out.push(b'%');
            i += 1;
            continue;
        }
        let ch = value[i..].chars().next().unwrap();
        let mut buf = [0u8; 4];
        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        i += ch.len_utf8();
    }
    out
}

/// Base64 encoding helper used by tests and transcripts.
pub fn b64_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_text_roundtrip_and_tolerant() {
        assert_eq!(b64decode_text("ZmxhZ3tkbnNfdHVubmVsfQ"), "flag{dns_tunnel}");
        assert_eq!(b64decode_text(" Zmxh Z3tk\nbnNf dHVu bmVs fQ== "), "flag{dns_tunnel}");
        assert_eq!(b64decode_text("!!!"), "");
    }

    #[test]
    fn hex_base32_and_url_helpers() {
        assert_eq!(hexdecode_text("666c6167"), "flag");
        assert_eq!(hexdecode_text("0x66:6c 6167"), "flag");
        assert_eq!(b32decode_text("mzxw6==="), "foo");
        assert_eq!(urldecode_text("flag%7Burl%7D"), "flag{url}");
        assert_eq!(unquote_to_bytes("a%20b"), b"a b");
    }

    #[test]
    fn strict_base64_rejects_bad_input() {
        assert!(b64decode_strict("abc").is_err());
        assert!(b64decode_strict("ab!d").is_err());
        assert_eq!(b64decode_strict("ZmxhZw==").unwrap(), b"flag");
    }
}
