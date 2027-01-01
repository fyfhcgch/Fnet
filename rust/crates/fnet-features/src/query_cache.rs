//! Process-wide cache for tshark field queries.
//!
//! Many handlers ask tshark for overlapping rows (same display filter, a
//! different subset of fields).  This module fetches a per-filter superset of
//! fields once, caches the rows in a bounded LRU, and projects the columns
//! each caller asked for.  Results, ordering, truncation limits and
//! missing-protocol logging match [`crate::common::tshark_rows`].

use std::collections::HashMap;
use std::fs;
use std::sync::OnceLock;
use std::time::UNIX_EPOCH;

use fnet_core::context::FeatureContext;
use fnet_core::pcap::{hex_to_bytes, payload_text_bytes, printable_ratio};
use parking_lot::Mutex;

use crate::common::tshark_rows;

const MAX_CACHE_ENTRIES: usize = 64;
const MAX_CACHE_BYTES: usize = 160 * 1024 * 1024;

fn superset_fields(display_filter: &str) -> &'static [&'static str] {
    match display_filter {
        "http" => &[
            "frame.number",
            "tcp.stream",
            "http.request.method",
            "http.host",
            "http.request.uri",
            "http.request.full_uri",
            "http.user_agent",
            "http.cookie",
            "http.authorization",
            "http.www_authenticate",
            "http.response.code",
            "http.content_type",
            "http.referer",
            "http.response_in",
            "http.request_in",
            "http.file_data",
            "urlencoded-form.key",
            "urlencoded-form.value",
        ],
        "http.request" => &[
            "frame.number",
            "tcp.stream",
            "http.request.method",
            "http.request.full_uri",
            "http.request.uri",
            "http.response_in",
            "http.cookie",
            "http.file_data",
            "http.host",
            "urlencoded-form.value",
            "http.content_type",
            "http.user_agent",
        ],
        "http.response" => &[
            "frame.number",
            "tcp.stream",
            "http.response.code",
            "http.file_data",
            "frame.time_delta_displayed",
            "http.content_type",
            "http.response_in",
        ],
        "tcp" => &[
            "frame.number",
            "tcp.payload",
            "ip.src",
            "ip.dst",
            "tcp.srcport",
            "tcp.dstport",
            "data.len",
            "frame.time_epoch",
            "tcp.flags.syn",
            "tcp.flags.ack",
            "tcp.flags.reset",
            "tcp.flags.str",
            "tcp.len",
            "ipv6.src",
            "ipv6.dst",
            "tcp.stream",
        ],
        "udp" => &[
            "frame.number",
            "udp.payload",
            "ip.src",
            "ip.dst",
            "udp.srcport",
            "udp.dstport",
            "data.len",
            "frame.time_epoch",
        ],
        "icmp" => &[
            "frame.number",
            "ip.src",
            "ip.dst",
            "icmp.type",
            "icmp.seq",
            "data.data",
            "frame.time_epoch",
            "data.len",
        ],
        "dns" => &[
            "frame.number",
            "dns.qry.name",
            "dns.qry.type",
            "dns.a",
            "dns.aaaa",
            "dns.flags.rcode",
            "frame.time_epoch",
            "dns.flags.response",
        ],
        "smtp" => &[
            "frame.number",
            "smtp.req.command",
            "smtp.req.parameter",
            "smtp.response.code",
            "smtp.response.parameter",
            "data.data",
        ],
        "modbus" => &[
            "frame.number",
            "ip.src",
            "ip.dst",
            "modbus.func_code",
            "modbus.reference_num",
            "modbus.word_cnt",
            "modbus.exception_code",
            "mbtcp.unit_id",
            "modbus.regval_uint16",
            "tcp.srcport",
            "tcp.dstport",
            "tcp.stream",
        ],
        "mysql" => &[
            "frame.number",
            "mysql.query",
            "mysql.user",
            "mysql.schema",
            "mysql.packet_length",
            "tcp.payload",
        ],
        "tls.handshake" => &[
            "frame.number",
            "ip.src",
            "tcp.srcport",
            "ip.dst",
            "tcp.dstport",
            "tcp.stream",
            "tls.handshake.version",
            "tls.handshake.legacy_version",
            "tls.record.version",
            "tls.handshake.ciphersuite",
            "tls.handshake.extension.type",
            "tls.handshake.extensions_supported_group",
            "tls.handshake.extensions_ec_point_format",
            "tls.handshake.extensions.supported_version",
            "tls.handshake.sig_hash_alg",
            "tls.handshake.extensions_server_name",
            "tls.handshake.extensions_alpn_str",
            "tls.handshake.type",
            "tls.handshake.certificate",
            "tls.handshake.certificates",
            "tls.handshake.random",
        ],
        "quic" => &[
            "frame.number",
            "frame.time_relative",
            "ip.src",
            "udp.srcport",
            "ip.dst",
            "udp.dstport",
            "quic.version",
            "quic.dcid",
            "quic.scid",
            "quic.long.packet_type",
            "quic.long.packet_type_v2",
            "tls.handshake.extensions_server_name",
            "tls.handshake.extensions_alpn_str",
            "quic.connection.number",
            "frame.len",
            "quic.decryption_failed",
            "udp.payload",
        ],
        "ip" => &[
            "frame.number",
            "ip.src",
            "ip.dst",
            "ip.id",
            "ip.len",
            "ip.proto",
            "_ws.col.protocol",
            "_ws.col.info",
        ],
        "tcp.len > 0" => &[
            "frame.number",
            "tcp.stream",
            "ip.src",
            "tcp.srcport",
            "ip.dst",
            "tcp.dstport",
            "tcp.seq",
            "tcp.payload",
        ],
        _ => &[],
    }
}

fn superset_limit(display_filter: &str) -> usize {
    match display_filter {
        "tls.handshake" => 2_000_000,
        "tcp" => 400_000,
        "http" | "http.request" | "http.response" | "udp" | "icmp" | "dns" | "ip" => 200_000,
        "smtp" | "mysql" | "quic" | "tcp.len > 0" => 100_000,
        "modbus" => 50_000,
        _ => 0,
    }
}

fn scoped_filter(ctx: &FeatureContext, display_filter: &str) -> String {
    ctx.scoped_display_filter(display_filter)
}

fn extra_key(extra: Option<&[String]>) -> String {
    match extra {
        Some(items) if !items.is_empty() => items.join("\u{1f}"),
        _ => String::new(),
    }
}

fn pcap_identity(pcap: &str) -> String {
    match fs::metadata(pcap) {
        Ok(meta) => {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("{pcap}\u{1f}{}\u{1f}{mtime}", meta.len())
        }
        Err(_) => format!("{pcap}\u{1f}0\u{1f}0"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    pcap: String,
    tshark: String,
    filter: String,
    extra: String,
}

struct Entry {
    fields: Vec<String>,
    rows: Vec<Vec<String>>,
    fetched_limit: usize,
    last_used: u64,
    bytes: usize,
}

struct CacheInner {
    entries: HashMap<CacheKey, Entry>,
    tick: u64,
    bytes: usize,
}

fn cache() -> &'static Mutex<CacheInner> {
    static CACHE: OnceLock<Mutex<CacheInner>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(CacheInner {
            entries: HashMap::new(),
            tick: 0,
            bytes: 0,
        })
    })
}

fn estimate_entry_bytes(fields: &[String], rows: &[Vec<String>]) -> usize {
    let mut total = 64usize;
    for field in fields {
        total += 49 + field.len();
    }
    for row in rows {
        total += 56;
        for value in row {
            total += 49 + value.len();
        }
    }
    total
}

fn merge_fields(base: &[String], extra: &[String]) -> Vec<String> {
    let mut out = base.to_vec();
    for field in extra {
        if !out.iter().any(|existing| existing == field) {
            out.push(field.clone());
        }
    }
    out
}

fn field_indices(fields: &[String], output_fields: &[String]) -> Vec<Option<usize>> {
    output_fields
        .iter()
        .map(|name| fields.iter().position(|field| field == name))
        .collect()
}

fn project_rows(
    fields: &[String],
    rows: &[Vec<String>],
    output_fields: &[String],
    limit: usize,
    keep: Option<&dyn Fn(&RowRef<'_>) -> bool>,
) -> Vec<Vec<String>> {
    let indices = field_indices(fields, output_fields);
    let mut out: Vec<Vec<String>> = Vec::new();
    let row_ref = RowRef { fields, row: &[] };
    let _ = &row_ref;
    for row in rows {
        if out.len() >= limit {
            break;
        }
        if let Some(predicate) = keep {
            let view = RowRef { fields, row };
            if !predicate(&view) {
                continue;
            }
        }
        let mut projected = Vec::with_capacity(indices.len());
        for index in &indices {
            let value = index
                .and_then(|idx| row.get(idx))
                .cloned()
                .unwrap_or_default();
            projected.push(value);
        }
        out.push(projected);
    }
    out
}

/// Borrowed view over one superset row with lookup by field name.
pub struct RowRef<'a> {
    fields: &'a [String],
    row: &'a [String],
}

impl<'a> RowRef<'a> {
    pub fn get(&self, name: &str) -> &str {
        for (index, field) in self.fields.iter().enumerate() {
            if field == name {
                return self
                    .row
                    .get(index)
                    .map(String::as_str)
                    .unwrap_or("");
            }
        }
        ""
    }

    pub fn has(&self, name: &str) -> bool {
        !self.get(name).is_empty()
    }

    /// True when a comma-joined occurrence value contains `needle`.
    pub fn occurrence_contains(&self, name: &str, needle: &str) -> bool {
        self.get(name)
            .split(',')
            .any(|value| value.trim() == needle)
    }
}

fn key_for(ctx: &FeatureContext, display_filter: &str, extra: Option<&[String]>) -> CacheKey {
    CacheKey {
        pcap: pcap_identity(&ctx.pcap),
        tshark: ctx
            .tshark
            .as_ref()
            .map(|tshark| tshark.path.clone())
            .unwrap_or_default(),
        filter: scoped_filter(ctx, display_filter),
        extra: extra_key(extra),
    }
}

/// True when the capture lacks a protocol required by `display_filter`
/// (same prefilter [`crate::common::tshark_rows`] uses).
pub fn protocol_missing(
    ctx: &FeatureContext,
    display_filter: &str,
    extra: Option<&[String]>,
) -> bool {
    if extra.map(|items| !items.is_empty()).unwrap_or(false) || display_filter.trim().is_empty() {
        return false;
    }
    let Some(tshark) = ctx.tshark.as_ref() else {
        return false;
    };
    let scoped = scoped_filter(ctx, display_filter);
    tshark
        .filter_missing_protocols(&ctx.pcap, &scoped, Some(&ctx.cancel))
        .map(|missing| !missing.is_empty())
        .unwrap_or(false)
}

fn desired_fields(display_filter: &str, requested: &[String]) -> Vec<String> {
    let superset = superset_fields(display_filter);
    let base: Vec<String> = superset.iter().map(|field| field.to_string()).collect();
    merge_fields(&base, requested)
}

fn desired_limit(display_filter: &str, requested_limit: usize) -> usize {
    requested_limit.max(superset_limit(display_filter))
}

struct Fetched {
    fields: Vec<String>,
    rows: Vec<Vec<String>>,
    fetched_limit: usize,
}

fn ensure_entry(
    ctx: &FeatureContext,
    display_filter: &str,
    requested_fields: &[String],
    requested_limit: usize,
    extra: Option<&[String]>,
) -> (CacheKey, Fetched) {
    let key = key_for(ctx, display_filter, extra);
    let wanted_fields = desired_fields(display_filter, requested_fields);
    let wanted_limit = desired_limit(display_filter, requested_limit);
    let (fetch_fields, fetch_limit) = {
        let inner = cache().lock();
        let mut fields = wanted_fields.clone();
        let mut limit = wanted_limit;
        if let Some(entry) = inner.entries.get(&key) {
            fields = merge_fields(&entry.fields, &wanted_fields);
            limit = limit.max(entry.fetched_limit);
        }
        (fields, limit)
    };
    let rows = tshark_rows(ctx, &fetch_fields, display_filter, fetch_limit, extra);
    let fetched = Fetched {
        fields: fetch_fields,
        rows,
        fetched_limit: fetch_limit,
    };
    (key, fetched)
}

fn store_entry(key: CacheKey, fetched: Fetched) {
    let bytes = estimate_entry_bytes(&fetched.fields, &fetched.rows);
    if bytes > MAX_CACHE_BYTES {
        return;
    }
    let mut inner = cache().lock();
    inner.tick += 1;
    let tick = inner.tick;
    if let Some(old) = inner.entries.remove(&key) {
        inner.bytes = inner.bytes.saturating_sub(old.bytes);
    }
    inner.entries.insert(
        key,
        Entry {
            fields: fetched.fields,
            rows: fetched.rows,
            fetched_limit: fetched.fetched_limit,
            last_used: tick,
            bytes,
        },
    );
    inner.bytes += bytes;
    while !inner.entries.is_empty()
        && (inner.entries.len() > MAX_CACHE_ENTRIES || inner.bytes > MAX_CACHE_BYTES)
    {
        let Some(oldest) = inner
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(key, _)| key.clone())
        else {
            break;
        };
        if let Some(removed) = inner.entries.remove(&oldest) {
            inner.bytes = inner.bytes.saturating_sub(removed.bytes);
        }
    }
}

fn lookup_projection(
    ctx: &FeatureContext,
    display_filter: &str,
    requested_fields: &[String],
    requested_limit: usize,
    extra: Option<&[String]>,
    keep: Option<&dyn Fn(&RowRef<'_>) -> bool>,
) -> Option<Vec<Vec<String>>> {
    let key = key_for(ctx, display_filter, extra);
    let mut inner = cache().lock();
    inner.tick += 1;
    let tick = inner.tick;
    let Some(entry) = inner.entries.get_mut(&key) else {
        return None;
    };
    let has_fields = requested_fields
        .iter()
        .all(|field| entry.fields.iter().any(|existing| existing == field));
    let truncated = requested_limit > entry.fetched_limit && entry.rows.len() >= entry.fetched_limit;
    if !has_fields || truncated {
        return None;
    }
    entry.last_used = tick;
    Some(project_rows(
        &entry.fields,
        &entry.rows,
        requested_fields,
        requested_limit,
        keep,
    ))
}

/// Fetch `fields` for `display_filter`, sharing cached superset rows across
/// handlers.  Mirrors [`crate::common::tshark_rows`] semantics.
pub fn rows(
    ctx: &FeatureContext,
    fields: &[String],
    display_filter: &str,
    limit: usize,
    extra: Option<&[String]>,
) -> Vec<Vec<String>> {
    if ctx.tshark.is_none() {
        return tshark_rows(ctx, fields, display_filter, limit, extra);
    }
    if ctx.check_cancel().is_err() {
        return Vec::new();
    }
    if protocol_missing(ctx, display_filter, extra) {
        return tshark_rows(ctx, fields, display_filter, limit, extra);
    }
    if let Some(projected) =
        lookup_projection(ctx, display_filter, fields, limit, extra, None)
    {
        return projected;
    }
    let (key, fetched) = ensure_entry(ctx, display_filter, fields, limit, extra);
    let projected = project_rows(&fetched.fields, &fetched.rows, fields, limit, None);
    store_entry(key, fetched);
    projected
}

/// Fetch rows derived from a cached superset query on `source_filter`.
///
/// `original_filter` is used for missing-protocol detection and logging so
/// skip messages stay identical to a direct query.
pub fn derived_rows(
    ctx: &FeatureContext,
    source_filter: &str,
    original_filter: &str,
    output_fields: &[String],
    limit: usize,
    extra: Option<&[String]>,
    keep: impl Fn(&RowRef<'_>) -> bool,
) -> Vec<Vec<String>> {
    if ctx.tshark.is_none() {
        return tshark_rows(ctx, output_fields, original_filter, limit, extra);
    }
    if ctx.check_cancel().is_err() {
        return Vec::new();
    }
    if protocol_missing(ctx, original_filter, extra) {
        return tshark_rows(ctx, output_fields, original_filter, limit, extra);
    }
    let keep_ref: &dyn Fn(&RowRef<'_>) -> bool = &keep;
    if let Some(projected) =
        lookup_projection(ctx, source_filter, output_fields, limit, extra, Some(keep_ref))
    {
        return projected;
    }
    let (key, fetched) = ensure_entry(ctx, source_filter, output_fields, limit, extra);
    let projected = project_rows(
        &fetched.fields,
        &fetched.rows,
        output_fields,
        limit,
        Some(keep_ref),
    );
    store_entry(key, fetched);
    projected
}

/// HTTP request rows derived from the shared `http` superset query.
///
/// tshark's `http.request` display filter selects the request frames of the
/// `http` dissector, which are exactly the rows carrying `http.request.method`
/// (responses may repeat `http.request.uri`/`http.request_in`, but not the
/// method).  Deriving them avoids a second full-capture tshark run.
pub fn http_request_rows(
    ctx: &FeatureContext,
    fields: &[String],
    limit: usize,
) -> Vec<Vec<String>> {
    derived_rows(ctx, "http", "http.request", fields, limit, None, |row| {
        row.has("http.request.method")
    })
}

/// Python ``str.splitlines()`` (splits on the Unicode line boundaries).
fn python_splitlines(text: &str) -> Vec<&str> {
    let mut lines: Vec<&str> = Vec::new();
    let mut start = 0usize;
    let mut chars = text.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        let is_break = matches!(
            ch,
            '\n' | '\r' | '\u{000b}' | '\u{000c}' | '\u{001c}' | '\u{001d}'
                | '\u{001e}' | '\u{0085}' | '\u{2028}' | '\u{2029}'
        );
        if !is_break {
            continue;
        }
        lines.push(&text[start..index]);
        let mut next = index + ch.len_utf8();
        if ch == '\r' {
            if let Some((next_index, '\n')) = chars.peek().copied() {
                chars.next();
                next = next_index + 1;
            }
        }
        start = next;
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// Cached variant of [`crate::common::payload_lines`].
pub fn payload_lines(
    ctx: &FeatureContext,
    title: &str,
    display_filter: &str,
    payload_fields: &[String],
    max_lines: usize,
    min_printable: f64,
) {
    let mut fields = vec!["frame.number".to_string()];
    fields.extend(payload_fields.iter().cloned());
    let rows = rows(ctx, &fields, display_filter, 5000, None);
    if rows.is_empty() {
        ctx.report(&format!("{title}: 没有匹配的流量"), "warn");
        return;
    }
    ctx.report(
        &format!("===== {title} ({} 条) =====", rows.len()),
        "good",
    );
    let mut count = 0usize;
    for row in &rows {
        let frame = row.first().map(String::as_str).unwrap_or("");
        for raw in row.iter().skip(1) {
            let data = hex_to_bytes(raw);
            if data.is_empty() || printable_ratio(&data) < min_printable {
                continue;
            }
            let text = payload_text_bytes(&data).replace('\r', "");
            for line in python_splitlines(&text) {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                ctx.report(&format!("[{frame}] {line}"), "info");
                count += 1;
                if count >= max_lines {
                    ctx.report("输出行数达到上限，停止显示", "warn");
                    return;
                }
            }
        }
        if ctx.check_cancel().is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_rows_reorders_and_truncates() {
        let fields: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        let rows = vec![
            vec!["1".to_string(), "2".to_string(), "3".to_string()],
            vec!["4".to_string(), "5".to_string(), "6".to_string()],
        ];
        let out_fields: Vec<String> = ["c", "a"].iter().map(|s| s.to_string()).collect();
        let projected = project_rows(&fields, &rows, &out_fields, 1, None);
        assert_eq!(projected, vec![vec!["3".to_string(), "1".to_string()]]);
        let keep = |row: &RowRef<'_>| row.get("b") == "5";
        let filtered = project_rows(&fields, &rows, &out_fields, 10, Some(&keep));
        assert_eq!(filtered, vec![vec!["6".to_string(), "4".to_string()]]);
    }

    #[test]
    fn superset_covers_known_filters() {
        for filter in ["http.request", "http.response", "tls.handshake", "quic", "dns"] {
            assert!(!superset_fields(filter).is_empty(), "{filter}");
            assert!(superset_limit(filter) > 0, "{filter}");
        }
        assert!(superset_fields("unknown").is_empty());
    }

    #[test]
    fn occurrence_contains_matches_comma_values() {
        let fields: Vec<String> = vec!["tls.handshake.type".to_string()];
        let row = vec!["2,11".to_string()];
        let view = RowRef { fields: &fields, row: &row };
        assert!(view.occurrence_contains("tls.handshake.type", "11"));
        assert!(!view.occurrence_contains("tls.handshake.type", "8"));
        assert_eq!(view.get("missing"), "");
    }

    #[test]
    fn http_superset_covers_http_and_request_fields() {
        let superset = superset_fields("http");
        assert_eq!(superset_limit("http"), 200_000);
        for field in crate::http::FIELDS
            .iter()
            .chain(crate::proto_winrm::FIELDS.iter())
            .chain(superset_fields("http.request").iter())
        {
            assert!(superset.contains(field), "http superset missing {field}");
        }
    }

    #[test]
    fn http_request_keep_predicate_excludes_responses() {
        let fields: Vec<String> = [
            "http.request.method",
            "http.request.uri",
            "http.response.code",
        ]
        .iter()
        .map(|item| item.to_string())
        .collect();
        let rows = vec![
            vec![
                "GET".to_string(),
                "/admin/".to_string(),
                String::new(),
            ],
            vec![
                String::new(),
                "/admin/".to_string(),
                "200".to_string(),
            ],
        ];
        let keep = |row: &RowRef<'_>| row.has("http.request.method");
        let out = project_rows(
            &fields,
            &rows,
            &["http.request.uri".to_string()],
            10,
            Some(&keep),
        );
        assert_eq!(out, vec![vec!["/admin/".to_string()]]);
    }
}
