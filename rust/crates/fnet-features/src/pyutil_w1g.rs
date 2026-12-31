//! Small Python-compatibility helpers shared by the ICS/USB/misc handlers.

use std::collections::HashMap;
use std::hash::Hash;

/// Insertion-ordered counter mirroring Python's ``collections.Counter``.
///
/// ``most_common`` breaks ties by first-appearance order, matching CPython's
/// stable descending sort (and its ``n == 1`` fast path).
pub struct OrderedCounter<T> {
    order: Vec<T>,
    index: HashMap<T, usize>,
    counts: Vec<usize>,
}

impl<T: Eq + Hash + Clone> Default for OrderedCounter<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Eq + Hash + Clone> OrderedCounter<T> {
    pub fn new() -> Self {
        OrderedCounter {
            order: Vec::new(),
            index: HashMap::new(),
            counts: Vec::new(),
        }
    }

    pub fn add(&mut self, key: T) {
        if let Some(&position) = self.index.get(&key) {
            self.counts[position] += 1;
            return;
        }
        let position = self.order.len();
        self.index.insert(key.clone(), position);
        self.order.push(key);
        self.counts.push(1);
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub fn contains_key(&self, key: &T) -> bool {
        self.index.contains_key(key)
    }

    pub fn get(&self, key: &T) -> Option<usize> {
        self.index.get(key).map(|&position| self.counts[position])
    }

    pub fn iter(&self) -> impl Iterator<Item = (&T, usize)> + '_ {
        self.order
            .iter()
            .zip(self.counts.iter().copied())
    }

    pub fn most_common(&self, limit: Option<usize>) -> Vec<(T, usize)> {
        let mut items: Vec<(T, usize)> = self
            .order
            .iter()
            .cloned()
            .zip(self.counts.iter().copied())
            .collect();
        items.sort_by(|left, right| right.1.cmp(&left.1));
        if let Some(limit) = limit {
            items.truncate(limit);
        }
        items
    }
}

/// Python ``f"{ratio:.0%}"`` formatting (round-half-even).
pub fn format_percent0(ratio: f64) -> String {
    format!("{:.0}%", ratio * 100.0)
}

fn strip_underscores(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    for (index, &ch) in chars.iter().enumerate() {
        if ch == '_' {
            let prev_ok = index > 0 && chars[index - 1].is_ascii_alphanumeric();
            let next_ok = index + 1 < chars.len() && chars[index + 1].is_ascii_alphanumeric();
            if !prev_ok || !next_ok {
                return None;
            }
            continue;
        }
        out.push(ch);
    }
    Some(out)
}

/// Python ``int(text)`` for base-10 integers (whitespace, sign, underscores).
pub fn parse_py_int10(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (sign, body) = match trimmed.as_bytes()[0] {
        b'+' => (1i64, &trimmed[1..]),
        b'-' => (-1i64, &trimmed[1..]),
        _ => (1i64, trimmed),
    };
    if body.is_empty() {
        return None;
    }
    if body.bytes().all(|byte| byte.is_ascii_digit()) {
        let value = body.parse::<i64>().ok()?;
        return Some(sign * value);
    }
    let cleaned = strip_underscores(body)?;
    if cleaned.is_empty() || !cleaned.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let value = cleaned.parse::<i64>().ok()?;
    Some(sign * value)
}

/// Python ``int(text, 0)`` (auto-detected base, leading zeros rejected).
pub fn parse_py_int0(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (sign, body) = match trimmed.as_bytes()[0] {
        b'+' => (1i64, &trimmed[1..]),
        b'-' => (-1i64, &trimmed[1..]),
        _ => (1i64, trimmed),
    };
    if body.is_empty() {
        return None;
    }
    if body.bytes().all(|byte| byte.is_ascii_digit()) {
        if body.len() > 1 && body.starts_with('0') && body.bytes().any(|byte| byte != b'0') {
            return None;
        }
        let value = body.parse::<i64>().ok()?;
        return Some(sign * value);
    }
    let lower = body.to_ascii_lowercase();
    for (prefix, radix) in [("0x", 16u32), ("0o", 8), ("0b", 2)] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let rest = rest.strip_prefix('_').unwrap_or(rest);
            let cleaned = strip_underscores(rest)?;
            if cleaned.is_empty() {
                return None;
            }
            if !cleaned.chars().all(|ch| ch.is_digit(radix)) {
                return None;
            }
            let value = i64::from_str_radix(&cleaned, radix).ok()?;
            return Some(sign * value);
        }
    }
    let cleaned = strip_underscores(body)?;
    if cleaned.is_empty() || !cleaned.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    if cleaned.len() > 1 && cleaned.starts_with('0') && cleaned.chars().any(|ch| ch != '0') {
        return None;
    }
    let value = cleaned.parse::<i64>().ok()?;
    Some(sign * value)
}

fn parse_py_int16(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (sign, body) = match trimmed.chars().next()? {
        '+' => (1i64, &trimmed[1..]),
        '-' => (-1i64, &trimmed[1..]),
        _ => (1i64, trimmed),
    };
    let had_prefix = body.starts_with("0x") || body.starts_with("0X");
    let body = body
        .strip_prefix("0x")
        .or_else(|| body.strip_prefix("0X"))
        .unwrap_or(body);
    let body = if had_prefix {
        body.strip_prefix('_').unwrap_or(body)
    } else {
        body
    };
    let cleaned = strip_underscores(body)?;
    if cleaned.is_empty() || !cleaned.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    let value = i64::from_str_radix(&cleaned, 16).ok()?;
    Some(sign * value)
}

/// Python ``misc._hex_int``: base-0 then base-16 fallback, else 0.
pub fn hex_int(text: &str) -> i64 {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return 0;
    }
    if let Some(value) = parse_py_int0(trimmed) {
        return value;
    }
    parse_py_int16(trimmed).unwrap_or(0)
}

/// Python ``str.splitlines()`` including the extra Unicode line boundaries.
pub fn splitlines_py(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut iter = text.char_indices().peekable();
    while let Some((index, ch)) = iter.next() {
        let is_break = matches!(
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
        );
        if !is_break {
            continue;
        }
        lines.push(text[start..index].to_string());
        let mut end = index + ch.len_utf8();
        if ch == '\r' {
            if let Some(&(next_index, '\n')) = iter.peek() {
                iter.next();
                end = next_index + 1;
            }
        }
        start = end;
    }
    if start < text.len() {
        lines.push(text[start..].to_string());
    }
    lines
}

/// Decode bytes as latin-1 (each byte maps to the same Unicode code point).
pub fn latin1_decode(data: &[u8]) -> String {
    data.iter().map(|&byte| byte as char).collect()
}

/// Python ``str.isprintable()`` for one character.
pub fn py_str_isprintable(ch: char) -> bool {
    if ch.is_ascii() {
        return ch == ' ' || ch.is_ascii_graphic();
    }
    !ch.is_control() && !ch.is_whitespace()
}

/// ``ch in string.printable or ch.isprintable()`` as used by codec._best_effort.
pub fn is_printable_or_ascii_set(ch: char) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_graphic()
            || ch == ' '
            || matches!(ch, '\t' | '\n' | '\r' | '\u{000b}' | '\u{000c}');
    }
    py_str_isprintable(ch)
}

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub fn find_subslice_from(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if start > haystack.len() {
        return None;
    }
    find_subslice(&haystack[start..], needle).map(|offset| offset + start)
}

pub fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    find_subslice(haystack, needle).is_some()
}

pub fn truncate_chars(text: &str, limit: usize) -> String {
    if text.chars().count() > limit {
        text.chars().take(limit).collect()
    } else {
        text.to_string()
    }
}

pub fn py_opt_i64(value: Option<i64>) -> String {
    match value {
        Some(number) => number.to_string(),
        None => "None".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_counter_ties_keep_insertion_order() {
        let mut counter: OrderedCounter<char> = OrderedCounter::new();
        for ch in "edcba".chars() {
            counter.add(ch);
        }
        let top = counter.most_common(Some(2));
        assert_eq!(top, vec![('e', 1), ('d', 1)]);
        let mut counter: OrderedCounter<i64> = OrderedCounter::new();
        for value in [5, 3, 5, 3, 9] {
            counter.add(value);
        }
        assert_eq!(
            counter.most_common(None),
            vec![(5, 2), (3, 2), (9, 1)]
        );
    }

    #[test]
    fn python_int_parsers() {
        assert_eq!(parse_py_int10(" 42 "), Some(42));
        assert_eq!(parse_py_int10("+7"), Some(7));
        assert_eq!(parse_py_int10("-3"), Some(-3));
        assert_eq!(parse_py_int10("1_000"), Some(1000));
        assert_eq!(parse_py_int10("abc"), None);
        assert_eq!(parse_py_int0("0x10"), Some(16));
        assert_eq!(parse_py_int0("02"), None);
        assert_eq!(parse_py_int0("00"), Some(0));
        assert_eq!(parse_py_int0("755"), Some(755));
        assert_eq!(hex_int("0x80"), 128);
        assert_eq!(hex_int("00000080"), 128);
        assert_eq!(hex_int("1128410965"), 1128410965);
        assert_eq!(hex_int(""), 0);
        assert_eq!(hex_int("nope"), 0);
    }

    #[test]
    fn splitlines_and_percent() {
        assert_eq!(
            splitlines_py("a\r\nb\rc\nd\n"),
            vec!["a", "b", "c", "d"]
        );
        assert_eq!(splitlines_py("a\n\nb"), vec!["a", "", "b"]);
        assert!(splitlines_py("").is_empty());
        assert_eq!(format_percent0(0.875), "88%");
        assert_eq!(format_percent0(0.125), "12%");
        assert_eq!(format_percent0(0.6), "60%");
    }
}
