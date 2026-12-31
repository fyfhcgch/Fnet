//! Small shared helpers: insertion-ordered maps and Python-compatible string
//! formatting for finding extras and log lines.

use std::collections::HashMap;
use std::hash::Hash;

#[derive(Debug, Clone)]
pub struct OrderedMap<K, V> {
    entries: Vec<(K, V)>,
    index: HashMap<K, usize>,
}

impl<K: Eq + Hash + Clone, V> Default for OrderedMap<K, V> {
    fn default() -> Self {
        OrderedMap {
            entries: Vec::new(),
            index: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash + Clone, V> OrderedMap<K, V> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains_key(&self, key: &K) -> bool {
        self.index.contains_key(key)
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.index.get(key).map(|idx| &self.entries[*idx].1)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self.index.get(key) {
            Some(idx) => Some(&mut self.entries[*idx].1),
            None => None,
        }
    }

    pub fn get_or_insert_with<F: FnOnce() -> V>(&mut self, key: K, build: F) -> &mut V {
        if let Some(idx) = self.index.get(&key) {
            return &mut self.entries[*idx].1;
        }
        let idx = self.entries.len();
        self.index.insert(key.clone(), idx);
        self.entries.push((key, build()));
        &mut self.entries[idx].1
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        if let Some(idx) = self.index.get(&key) {
            let old = std::mem::replace(&mut self.entries[*idx].1, value);
            return Some(old);
        }
        let idx = self.entries.len();
        self.index.insert(key.clone(), idx);
        self.entries.push((key, value));
        None
    }

    pub fn entry_index(&self, key: &K) -> Option<usize> {
        self.index.get(key).copied()
    }

    pub fn get_index(&self, idx: usize) -> Option<&(K, V)> {
        self.entries.get(idx)
    }

    pub fn get_index_mut(&mut self, idx: usize) -> Option<&mut (K, V)> {
        self.entries.get_mut(idx)
    }

    pub fn iter(&self) -> impl Iterator<Item = &(K, V)> {
        self.entries.iter()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut (K, V)> {
        self.entries.iter_mut()
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.iter().map(|(_, v)| v)
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.iter().map(|(k, _)| k)
    }

    pub fn into_entries(self) -> Vec<(K, V)> {
        self.entries
    }
}

/// Format a float the way Python ``str(float)`` does (always keeps a decimal
/// point for integral values).
pub fn py_float_str(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 { "inf" } else { "-inf" }.to_string();
    }
    if value == 0.0 {
        return if value.is_sign_negative() { "-0.0" } else { "0.0" }.to_string();
    }
    let text = format!("{}", value);
    if !text.contains('.') && !text.contains('e') && !text.contains('E') {
        format!("{text}.0")
    } else {
        text
    }
}

/// Python ``x or 0`` followed by ``str``: zero (including -0.0) becomes "0".
pub fn py_or_zero_num(value: f64) -> String {
    if value == 0.0 {
        "0".to_string()
    } else {
        py_float_str(value)
    }
}

/// Round half-to-even like Python's ``round(value, digits)`` (best effort).
pub fn py_round(value: f64, digits: i32) -> f64 {
    if !value.is_finite() {
        return value;
    }
    let text = format!("{:.*}", digits.max(0) as usize, value);
    text.parse::<f64>().unwrap_or(value)
}

/// Python ``str(list_of_strings)`` representation.
pub fn py_list_str(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|item| py_repr_string(item)).collect();
    format!("[{}]", parts.join(", "))
}

/// Python ``str(list_of_ints)`` representation.
pub fn py_list_int(items: &[i64]) -> String {
    let parts: Vec<String> = items.iter().map(|item| item.to_string()).collect();
    format!("[{}]", parts.join(", "))
}

pub fn py_repr_string(value: &str) -> String {
    let has_single = value.contains('\'');
    let has_double = value.contains('"');
    let quote = if has_single && !has_double { '"' } else { '\'' };
    let mut out = String::new();
    out.push(quote);
    for ch in value.chars() {
        if ch == '\\' {
            out.push_str("\\\\");
        } else if ch == quote {
            out.push('\\');
            out.push(ch);
        } else if ch == '\n' {
            out.push_str("\\n");
        } else if ch == '\r' {
            out.push_str("\\r");
        } else if ch == '\t' {
            out.push_str("\\t");
        } else if (ch as u32) < 0x20 || (ch as u32) == 0x7f {
            out.push_str(&format!("\\x{:02x}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out.push(quote);
    out
}

/// Python ``str(dict)`` for the small MySQL ERR record.
pub fn py_mysql_err_str(code: u16, sql_state: &str, message: &str) -> String {
    format!(
        "{{'code': {}, 'sql_state': {}, 'message': {}}}",
        code,
        py_repr_string(sql_state),
        py_repr_string(message)
    )
}

/// IPv4/IPv6 public-address test mirroring Python's ``ipaddress`` flags used
/// by ``flows._is_public_ip``.
pub fn is_public_ip(value: &str) -> bool {
    let text = value.trim();
    if text.is_empty() {
        return false;
    }
    let Ok(addr) = text.parse::<std::net::IpAddr>() else {
        return false;
    };
    match addr {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            let a = octets[0];
            let b = octets[1];
            let c = octets[2];
            let private = a == 0
                || a == 10
                || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 0 && c == 2)
                || (a == 192 && b == 168)
                || (a == 198 && (b == 18 || b == 19))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113)
                || a >= 240;
            let loopback = a == 127;
            let link_local = a == 169 && b == 254;
            let multicast = (224..=239).contains(&a);
            let reserved = a >= 240;
            !(private || loopback || link_local || multicast || reserved)
        }
        std::net::IpAddr::V6(v6) => {
            let segs = v6.segments();
            if v6.is_loopback() || v6.is_unspecified() {
                return false;
            }
            // IPv4-mapped addresses: classify the embedded IPv4 address.
            if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0xffff {
                let octets = v6.octets();
                let embedded = format!("{}.{}.{}.{}", octets[12], octets[13], octets[14], octets[15]);
                return is_public_ip(&embedded);
            }
            let unique_local = (segs[0] & 0xfe00) == 0xfc00;
            let link_local = (segs[0] & 0xffc0) == 0xfe80;
            let multicast = (segs[0] & 0xff00) == 0xff00;
            let documentation = segs[0] == 0x2001 && segs[1] == 0x0db8;
            let reserved = (segs[0] & 0xff00) == 0;
            !(unique_local || link_local || multicast || documentation || reserved)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_map_keeps_insertion_order() {
        let mut map: OrderedMap<String, i32> = OrderedMap::new();
        map.insert("b".into(), 2);
        map.insert("a".into(), 1);
        map.insert("b".into(), 3);
        let keys: Vec<&str> = map.keys().map(|k| k.as_str()).collect();
        assert_eq!(keys, vec!["b", "a"]);
        assert_eq!(map.get(&"b".to_string()), Some(&3));
    }

    #[test]
    fn python_formatting_helpers() {
        assert_eq!(py_float_str(2.0), "2.0");
        assert_eq!(py_float_str(0.0), "0.0");
        assert_eq!(py_float_str(1.25), "1.25");
        assert_eq!(py_or_zero_num(0.0), "0");
        assert_eq!(py_list_int(&[22, 80, 443]), "[22, 80, 443]");
        assert_eq!(py_list_str(&["base64".into(), "gzip".into()]), "['base64', 'gzip']");
        assert_eq!(py_round(1.23456, 3), 1.235);
    }

    #[test]
    fn public_ip_classification() {
        assert!(is_public_ip("54.199.175.227"));
        assert!(!is_public_ip("10.0.0.5"));
        assert!(!is_public_ip("192.168.3.73"));
        assert!(!is_public_ip("127.0.0.1"));
        assert!(!is_public_ip("not-an-ip"));
        assert!(is_public_ip("2606:4700::1"));
        assert!(!is_public_ip("fe80::1"));
    }
}
