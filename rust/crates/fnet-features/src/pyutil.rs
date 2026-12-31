//! Small Python-compatibility helpers shared by the ported handlers.

use serde_json::{Map, Value};

fn b64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Tolerant Base64 decode matching ``base64.b64decode(..., validate=False)``.
///
/// Every byte outside the Base64 alphabet is ignored (``=`` only counts as
/// padding when it trails the cleaned string), and the padding validation
/// follows the number of data characters: 2 leftover characters need at
/// least two trailing ``=``, 3 need at least one, 1 is always an error.
pub fn tolerant_b64_decode(input: &[u8]) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = input
        .iter()
        .copied()
        .filter(|&byte| byte == b'=' || b64_value(byte).is_some())
        .collect();
    let data_count = cleaned.iter().filter(|&&byte| byte != b'=').count();
    let trailing_pad = cleaned.iter().rev().take_while(|&&byte| byte == b'=').count();
    match data_count % 4 {
        1 => return None,
        2 if trailing_pad < 2 => return None,
        3 if trailing_pad < 1 => return None,
        _ => {}
    }
    let data: Vec<u8> = cleaned
        .iter()
        .filter_map(|&byte| b64_value(byte))
        .collect();
    let mut out: Vec<u8> = Vec::with_capacity(data.len() / 4 * 3 + 2);
    let mut index = 0usize;
    while index + 4 <= data.len() {
        let value = ((data[index] as u32) << 18)
            | ((data[index + 1] as u32) << 12)
            | ((data[index + 2] as u32) << 6)
            | data[index + 3] as u32;
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
        index += 4;
    }
    let remaining = data.len() - index;
    if remaining == 2 {
        let value = ((data[index] as u32) << 18) | ((data[index + 1] as u32) << 12);
        out.push((value >> 16) as u8);
    } else if remaining == 3 {
        let value = ((data[index] as u32) << 18)
            | ((data[index + 1] as u32) << 12)
            | ((data[index + 2] as u32) << 6);
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
    }
    Some(out)
}

/// Python ``base64.b64decode(text, validate=False)`` on a ``str``: non-ASCII
/// input raises ``ValueError`` there, which callers treat as failure.
pub fn b64_decode_str(input: &str) -> Option<Vec<u8>> {
    if !input.is_ascii() {
        return None;
    }
    tolerant_b64_decode(input.as_bytes())
}

/// Remove all Unicode whitespace like ``re.sub(r"\s+", "", text)``.
pub fn strip_whitespace(text: &str) -> String {
    text.chars().filter(|ch| !ch.is_whitespace()).collect()
}

/// Collapse every whitespace run to one ASCII space (no trimming).
pub fn collapse_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_space = false;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !in_space {
                out.push(' ');
                in_space = true;
            }
        } else {
            out.push(ch);
            in_space = false;
        }
    }
    out
}

fn is_line_break(ch: char) -> bool {
    matches!(
        ch,
        '\n' | '\r'
            | '\u{000b}'
            | '\u{000c}'
            | '\u{001c}'
            | '\u{001d}'
            | '\u{001e}'
            | '\u{0085}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// Python ``str.splitlines()`` (Unicode line boundaries, no trailing empty).
pub fn py_splitlines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0usize;
    let mut index = 0usize;
    while index < text.len() {
        let ch = text[index..].chars().next().unwrap();
        if is_line_break(ch) {
            lines.push(&text[start..index]);
            index += ch.len_utf8();
            if ch == '\r' && index < bytes.len() && bytes[index] == b'\n' {
                index += 1;
            }
            start = index;
        } else {
            index += ch.len_utf8();
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// Approximate Python ``str.isprintable()`` for the characters we meet.
pub fn is_printable_char(ch: char) -> bool {
    if ch == ' ' {
        return true;
    }
    if ch.is_control() {
        return false;
    }
    let code = ch as u32;
    if matches!(
        code,
        0x00a0 | 0x1680 | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000
    ) {
        return false;
    }
    if (0x2000..=0x200a).contains(&code) {
        return false;
    }
    if matches!(
        code,
        0x00ad | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x206f | 0xfeff
    ) {
        return false;
    }
    if (0xe000..=0xf8ff).contains(&code) || code >= 0xf0000 {
        return false;
    }
    true
}

/// Python ``repr()`` for a string (quotes and escapes).
pub fn py_repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(text.len() + 2);
    out.push(quote);
    for ch in text.chars() {
        if ch == '\\' {
            out.push_str("\\\\");
        } else if ch == quote {
            out.push('\\');
            out.push(quote);
        } else if ch == '\n' {
            out.push_str("\\n");
        } else if ch == '\r' {
            out.push_str("\\r");
        } else if ch == '\t' {
            out.push_str("\\t");
        } else if is_printable_char(ch) {
            out.push(ch);
        } else {
            let code = ch as u32;
            if code < 0x100 {
                out.push_str(&format!("\\x{code:02x}"));
            } else if code < 0x10000 {
                out.push_str(&format!("\\u{code:04x}"));
            } else {
                out.push_str(&format!("\\U{code:08x}"));
            }
        }
    }
    out.push(quote);
    out
}

/// Python ``str(list_of_str)``.
pub fn py_list_repr(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|item| py_repr(item)).collect();
    format!("[{}]", parts.join(", "))
}

fn py_repr_value(value: &Value) -> String {
    match value {
        Value::String(text) => py_repr(text),
        other => py_str_value(other),
    }
}

/// Python ``str(value)`` for JSON parameter values.
pub fn py_str_value(value: &Value) -> String {
    match value {
        Value::Null => "None".to_string(),
        Value::Bool(flag) => {
            if *flag {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(py_repr_value).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Object(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(key, item)| format!("{}: {}", py_repr(key), py_repr_value(item)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

/// Python truthiness of a JSON value.
pub fn py_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().map(|n| n != 0.0).unwrap_or(false),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

/// Python ``str(params.get(key) or default)``.
pub fn param_or_str(params: &Map<String, Value>, key: &str, default: &str) -> String {
    match params.get(key) {
        Some(value) if py_truthy(value) => py_str_value(value),
        _ => default.to_string(),
    }
}

/// Python ``bool(params.get(key))``.
pub fn param_truthy(params: &Map<String, Value>, key: &str) -> bool {
    params.get(key).map(py_truthy).unwrap_or(false)
}

/// Python ``str(float)`` for the threshold values logged in SQL strategies.
pub fn py_float_str(value: f64) -> String {
    if value.is_finite() && value == value.trunc() && value.abs() < 1e16 {
        format!("{value:.1}")
    } else {
        format!("{value}")
    }
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn take_chars(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tolerant_base64_matches_python() {
        assert_eq!(tolerant_b64_decode(b"QQ==").unwrap(), b"A");
        assert!(tolerant_b64_decode(b"QQ").is_none());
        assert_eq!(tolerant_b64_decode(b"abc=").unwrap(), b"i\xb7");
        assert_eq!(tolerant_b64_decode(b"a b c d").unwrap(), b"i\xb7\x1d");
        assert_eq!(tolerant_b64_decode(b"ab==cd").unwrap(), b"i\xb7\x1d");
        assert_eq!(tolerant_b64_decode(b"QQ==QQ==").unwrap(), b"A\x04\x10");
        assert!(tolerant_b64_decode(b"abc").is_none());
        assert!(tolerant_b64_decode(b"ab=").is_none());
        assert!(tolerant_b64_decode(b"a===").is_none());
        assert_eq!(tolerant_b64_decode(b"!!!!").unwrap(), Vec::<u8>::new());
        assert!(b64_decode_str("éééé").is_none());
    }

    #[test]
    fn splitlines_handles_python_boundaries() {
        assert_eq!(py_splitlines("a\nb\r\nc\rd"), vec!["a", "b", "c", "d"]);
        assert_eq!(py_splitlines("a\n"), vec!["a"]);
        assert_eq!(py_splitlines("a\n\n"), vec!["a", ""]);
        assert_eq!(py_splitlines(""), Vec::<&str>::new());
        assert_eq!(py_splitlines("a\u{2028}b\u{0085}c"), vec!["a", "b", "c"]);
    }

    #[test]
    fn repr_matches_python() {
        assert_eq!(py_repr("f"), "'f'");
        assert_eq!(py_repr("it's"), "\"it's\"");
        assert_eq!(py_repr("a'b\"c"), "'a\\'b\"c'");
        assert_eq!(py_repr("a\nb"), "'a\\nb'");
        assert_eq!(py_repr("\u{0008}"), "'\\x08'");
        assert_eq!(py_repr("内存马"), "'内存马'");
        assert_eq!(
            py_list_repr(&["/html".to_string(), "内存马".to_string()]),
            "['/html', '内存马']"
        );
        assert_eq!(py_list_repr(&[]), "[]");
    }

    #[test]
    fn param_helpers_follow_python_truthiness() {
        let mut params = Map::new();
        params.insert("a".into(), json!(""));
        params.insert("b".into(), json!(false));
        params.insert("c".into(), json!("0"));
        params.insert("d".into(), json!(2.5));
        assert_eq!(param_or_str(&params, "a", "fallback"), "fallback");
        assert_eq!(param_or_str(&params, "b", "fallback"), "fallback");
        assert_eq!(param_or_str(&params, "c", "fallback"), "0");
        assert_eq!(param_or_str(&params, "d", "fallback"), "2.5");
        assert!(param_truthy(&params, "c"));
        assert!(!param_truthy(&params, "b"));
        assert_eq!(py_float_str(1.0), "1.0");
        assert_eq!(py_float_str(0.5), "0.5");
    }
}
