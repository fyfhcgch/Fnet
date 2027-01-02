//! Process-wide cache for tshark field queries.
//!
//! Many handlers ask tshark for overlapping rows (same display filter, a
//! different subset of fields).  This module fetches a per-filter superset of
//! fields once, caches the rows in a bounded LRU, and projects the columns
//! each caller asked for.  Results, ordering, truncation limits and
//! missing-protocol logging match [`crate::common::tshark_rows`].

use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, OnceLock};
use std::time::UNIX_EPOCH;

use fnet_core::context::FeatureContext;
use fnet_core::pcap::{hex_to_bytes, payload_text_bytes, printable_ratio};
use parking_lot::Mutex;

use crate::common::{tshark_rows, tshark_rows_checked};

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
            "http.response",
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

/// Compact column-major-free row storage: all cell values live in one flat
/// buffer with a shared end-offset table.  Avoids one heap allocation per
/// non-empty cell and shrinks cached superset rows by ~3x while preserving
/// exact cell contents.
struct CompactRows {
    data: String,
    ends: Vec<u32>,
    columns: usize,
}

impl CompactRows {
    fn from_rows(fields: &[String], rows: &[Vec<String>]) -> Option<Self> {
        let columns = fields.len();
        if columns == 0 {
            return Some(CompactRows {
                data: String::new(),
                ends: Vec::new(),
                columns: 0,
            });
        }
        let total: usize = rows
            .iter()
            .flat_map(|row| row.iter().take(columns))
            .map(String::len)
            .sum();
        let mut data = String::with_capacity(total);
        let mut ends: Vec<u32> = Vec::with_capacity(rows.len().saturating_mul(columns) + 1);
        ends.push(0);
        for row in rows {
            for column in 0..columns {
                if let Some(value) = row.get(column) {
                    data.push_str(value);
                }
                let end = u32::try_from(data.len()).ok()?;
                ends.push(end);
            }
        }
        Some(CompactRows {
            data,
            ends,
            columns,
        })
    }

    fn row_count(&self) -> usize {
        if self.columns == 0 {
            0
        } else {
            self.ends.len().saturating_sub(1) / self.columns
        }
    }

    fn value(&self, row: usize, column: usize) -> &str {
        if column >= self.columns {
            return "";
        }
        let index = row.saturating_mul(self.columns).saturating_add(column);
        let Some(end) = self.ends.get(index + 1) else {
            return "";
        };
        let start = self.ends[index] as usize;
        self.data.get(start..*end as usize).unwrap_or("")
    }
}

struct Entry {
    fields: Vec<String>,
    rows: Arc<CompactRows>,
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

/// Per-query lock that collapses concurrent identical fetches: one handler
/// fetches and stores the superset rows while peers wait and project from
/// the populated entry.  Bounded by pruning idle gates when the table grows.
fn gate_for(key: &CacheKey) -> Arc<Mutex<()>> {
    static GATES: OnceLock<Mutex<HashMap<CacheKey, Arc<Mutex<()>>>>> = OnceLock::new();
    let mut gates = GATES.get_or_init(|| Mutex::new(HashMap::new())).lock();
    if gates.len() > 256 {
        gates.retain(|_, gate| Arc::strong_count(gate) > 1);
    }
    gates
        .entry(key.clone())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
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
    rows: &CompactRows,
    output_fields: &[String],
    limit: usize,
    keep: Option<&dyn Fn(&RowRef<'_>) -> bool>,
) -> Vec<Vec<String>> {
    let indices = field_indices(fields, output_fields);
    let mut out: Vec<Vec<String>> = Vec::new();
    for row in 0..rows.row_count() {
        if out.len() >= limit {
            break;
        }
        if let Some(predicate) = keep {
            let view = RowRef::compact(fields, rows, row);
            if !predicate(&view) {
                continue;
            }
        }
        let mut projected = Vec::with_capacity(indices.len());
        for index in &indices {
            let value = index
                .map(|idx| rows.value(row, idx).to_string())
                .unwrap_or_default();
            projected.push(value);
        }
        out.push(projected);
    }
    out
}

fn project_slice_rows(
    fields: &[String],
    rows: &[Vec<String>],
    output_fields: &[String],
    limit: usize,
    keep: Option<&dyn Fn(&RowRef<'_>) -> bool>,
) -> Vec<Vec<String>> {
    let indices = field_indices(fields, output_fields);
    let mut out: Vec<Vec<String>> = Vec::new();
    for row in rows {
        if out.len() >= limit {
            break;
        }
        if let Some(predicate) = keep {
            let view = RowRef::slice(fields, row);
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

enum RowData<'a> {
    Slice(&'a [String]),
    Compact(&'a CompactRows, usize),
}

/// Borrowed view over one superset row with lookup by field name.
pub struct RowRef<'a> {
    fields: &'a [String],
    row: RowData<'a>,
}

impl<'a> RowRef<'a> {
    fn slice(fields: &'a [String], row: &'a [String]) -> Self {
        RowRef {
            fields,
            row: RowData::Slice(row),
        }
    }

    fn compact(fields: &'a [String], rows: &'a CompactRows, row: usize) -> Self {
        RowRef {
            fields,
            row: RowData::Compact(rows, row),
        }
    }

    fn value(&self, index: usize) -> &str {
        match &self.row {
            RowData::Slice(row) => row.get(index).map(String::as_str).unwrap_or(""),
            RowData::Compact(rows, row) => rows.value(*row, index),
        }
    }

    pub fn get(&self, name: &str) -> &str {
        for (index, field) in self.fields.iter().enumerate() {
            if field == name {
                return self.value(index);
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
    missing: Vec<String>,
    source_missing: bool,
}

fn ensure_entry(
    ctx: &FeatureContext,
    key: &CacheKey,
    display_filter: &str,
    protocol_filter: &str,
    requested_fields: &[String],
    requested_limit: usize,
    extra: Option<&[String]>,
) -> Fetched {
    let wanted_fields = desired_fields(display_filter, requested_fields);
    let wanted_limit = desired_limit(display_filter, requested_limit);
    let (fetch_fields, fetch_limit) = {
        let inner = cache().lock();
        let mut fields = wanted_fields.clone();
        let mut limit = wanted_limit;
        if let Some(entry) = inner.entries.get(key) {
            fields = merge_fields(&entry.fields, &wanted_fields);
            limit = limit.max(entry.fetched_limit);
        }
        (fields, limit)
    };
    let checked = tshark_rows_checked(
        ctx,
        &fetch_fields,
        display_filter,
        protocol_filter,
        fetch_limit,
        extra,
    );
    Fetched {
        fields: fetch_fields,
        rows: checked.rows,
        fetched_limit: fetch_limit,
        missing: checked.missing,
        source_missing: checked.source_missing,
    }
}

fn store_entry(
    key: CacheKey,
    fields: Vec<String>,
    rows: Arc<CompactRows>,
    fetched_limit: usize,
    bytes: usize,
) {
    let mut inner = cache().lock();
    inner.tick += 1;
    let tick = inner.tick;
    if let Some(old) = inner.entries.remove(&key) {
        inner.bytes = inner.bytes.saturating_sub(old.bytes);
    }
    inner.entries.insert(
        key,
        Entry {
            fields,
            rows,
            fetched_limit,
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

struct Snapshot {
    fields: Vec<String>,
    rows: Arc<CompactRows>,
}

fn lookup_snapshot(
    key: &CacheKey,
    requested_fields: &[String],
    requested_limit: usize,
) -> Option<Snapshot> {
    let mut inner = cache().lock();
    inner.tick += 1;
    let tick = inner.tick;
    let entry = inner.entries.get_mut(key)?;
    let has_fields = requested_fields
        .iter()
        .all(|field| entry.fields.iter().any(|existing| existing == field));
    let truncated =
        requested_limit > entry.fetched_limit && entry.rows.row_count() >= entry.fetched_limit;
    if !has_fields || truncated {
        return None;
    }
    entry.last_used = tick;
    Some(Snapshot {
        fields: entry.fields.clone(),
        rows: entry.rows.clone(),
    })
}

fn lookup_projection(
    key: &CacheKey,
    requested_fields: &[String],
    requested_limit: usize,
    keep: Option<&dyn Fn(&RowRef<'_>) -> bool>,
) -> Option<Vec<Vec<String>>> {
    let snapshot = lookup_snapshot(key, requested_fields, requested_limit)?;
    Some(project_rows(
        &snapshot.fields,
        &snapshot.rows,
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
    let extra_empty = extra.map(|items| items.is_empty()).unwrap_or(true);
    if display_filter == "http.response"
        && extra_empty
        && !fields.iter().any(|field| field == "frame.time_delta_displayed")
    {
        return http_response_rows(ctx, fields, limit);
    }
    let key = key_for(ctx, display_filter, extra);
    if let Some(projected) = lookup_projection(&key, fields, limit, None) {
        if protocol_missing(ctx, display_filter, extra) {
            return tshark_rows(ctx, fields, display_filter, limit, extra);
        }
        return projected;
    }
    let gate = gate_for(&key);
    let _guard = gate.lock();
    if let Some(projected) = lookup_projection(&key, fields, limit, None) {
        if protocol_missing(ctx, display_filter, extra) {
            return tshark_rows(ctx, fields, display_filter, limit, extra);
        }
        return projected;
    }
    let Fetched {
        fields: fetched_fields,
        rows: fetched_rows,
        fetched_limit,
        missing,
        source_missing: _,
    } = ensure_entry(
        ctx,
        &key,
        display_filter,
        display_filter,
        fields,
        limit,
        extra,
    );
    if !missing.is_empty() {
        return Vec::new();
    }
    let bytes = estimate_entry_bytes(&fetched_fields, &fetched_rows);
    let compact = if bytes <= MAX_CACHE_BYTES {
        CompactRows::from_rows(&fetched_fields, &fetched_rows)
    } else {
        None
    };
    match compact {
        Some(compact) => {
            drop(fetched_rows);
            let compact = Arc::new(compact);
            let projected = project_rows(&fetched_fields, &compact, fields, limit, None);
            store_entry(key, fetched_fields, compact, fetched_limit, bytes);
            projected
        }
        None => project_slice_rows(&fetched_fields, &fetched_rows, fields, limit, None),
    }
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
    let keep_ref: &dyn Fn(&RowRef<'_>) -> bool = &keep;
    let key = key_for(ctx, source_filter, extra);
    if let Some(projected) = lookup_projection(&key, output_fields, limit, Some(keep_ref)) {
        if protocol_missing(ctx, original_filter, extra) {
            return tshark_rows(ctx, output_fields, original_filter, limit, extra);
        }
        return projected;
    }
    let gate = gate_for(&key);
    let _guard = gate.lock();
    if let Some(projected) = lookup_projection(&key, output_fields, limit, Some(keep_ref)) {
        if protocol_missing(ctx, original_filter, extra) {
            return tshark_rows(ctx, output_fields, original_filter, limit, extra);
        }
        return projected;
    }
    let Fetched {
        fields: fetched_fields,
        rows: fetched_rows,
        fetched_limit,
        missing,
        source_missing,
    } = ensure_entry(
        ctx,
        &key,
        source_filter,
        original_filter,
        output_fields,
        limit,
        extra,
    );
    if !missing.is_empty() && !source_missing {
        return Vec::new();
    }
    let bytes = estimate_entry_bytes(&fetched_fields, &fetched_rows);
    let compact = if bytes <= MAX_CACHE_BYTES {
        CompactRows::from_rows(&fetched_fields, &fetched_rows)
    } else {
        None
    };
    match compact {
        Some(compact) => {
            drop(fetched_rows);
            let compact = Arc::new(compact);
            let projected = project_rows(
                &fetched_fields,
                &compact,
                output_fields,
                limit,
                Some(keep_ref),
            );
            store_entry(key, fetched_fields, compact, fetched_limit, bytes);
            projected
        }
        None => project_slice_rows(
            &fetched_fields,
            &fetched_rows,
            output_fields,
            limit,
            Some(keep_ref),
        ),
    }
}

enum RowSetData {
    Compact {
        rows: Arc<CompactRows>,
        columns: Vec<Option<usize>>,
    },
    Slice(Vec<Vec<String>>),
}

/// Read-only projected rows backed by the compact cache entry.  Avoids
/// materialising a `Vec<Vec<String>>` for handlers that only iterate rows.
pub struct RowSet {
    data: RowSetData,
    len: usize,
    columns: usize,
}

impl RowSet {
    fn from_slice(rows: Vec<Vec<String>>) -> Self {
        let len = rows.len();
        let columns = rows.first().map(Vec::len).unwrap_or(0);
        RowSet {
            data: RowSetData::Slice(rows),
            len,
            columns,
        }
    }

    fn from_snapshot(
        snapshot: Snapshot,
        requested_fields: &[String],
        limit: usize,
    ) -> Self {
        let columns = field_indices(&snapshot.fields, requested_fields);
        let len = snapshot.rows.row_count().min(limit);
        RowSet {
            data: RowSetData::Compact {
                rows: snapshot.rows,
                columns,
            },
            len,
            columns: requested_fields.len(),
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn column_count(&self) -> usize {
        self.columns
    }

    pub fn row_len(&self, row: usize) -> usize {
        if row >= self.len {
            return 0;
        }
        match &self.data {
            RowSetData::Compact { .. } => self.columns,
            RowSetData::Slice(rows) => rows.get(row).map(Vec::len).unwrap_or(0),
        }
    }

    pub fn cell(&self, row: usize, column: usize) -> &str {
        if row >= self.len {
            return "";
        }
        match &self.data {
            RowSetData::Compact { rows, columns } => {
                let Some(Some(index)) = columns.get(column) else {
                    return "";
                };
                rows.value(row, *index)
            }
            RowSetData::Slice(rows) => rows
                .get(row)
                .and_then(|values| values.get(column))
                .map(String::as_str)
                .unwrap_or(""),
        }
    }
}

/// Fetch `fields` for `display_filter` and return compact-backed rows
/// without materialising a projection.  Semantics match [`rows`].
pub fn cached_rows(
    ctx: &FeatureContext,
    fields: &[String],
    display_filter: &str,
    limit: usize,
    extra: Option<&[String]>,
) -> RowSet {
    if ctx.tshark.is_none() {
        return RowSet::from_slice(tshark_rows(ctx, fields, display_filter, limit, extra));
    }
    if ctx.check_cancel().is_err() {
        return RowSet::from_slice(Vec::new());
    }
    let key = key_for(ctx, display_filter, extra);
    if let Some(snapshot) = lookup_snapshot(&key, fields, limit) {
        if protocol_missing(ctx, display_filter, extra) {
            return RowSet::from_slice(tshark_rows(ctx, fields, display_filter, limit, extra));
        }
        return RowSet::from_snapshot(snapshot, fields, limit);
    }
    let gate = gate_for(&key);
    let _guard = gate.lock();
    if let Some(snapshot) = lookup_snapshot(&key, fields, limit) {
        if protocol_missing(ctx, display_filter, extra) {
            return RowSet::from_slice(tshark_rows(ctx, fields, display_filter, limit, extra));
        }
        return RowSet::from_snapshot(snapshot, fields, limit);
    }
    let Fetched {
        fields: fetched_fields,
        rows: fetched_rows,
        fetched_limit,
        missing,
        source_missing: _,
    } = ensure_entry(
        ctx,
        &key,
        display_filter,
        display_filter,
        fields,
        limit,
        extra,
    );
    if !missing.is_empty() {
        return RowSet::from_slice(Vec::new());
    }
    let bytes = estimate_entry_bytes(&fetched_fields, &fetched_rows);
    let compact = if bytes <= MAX_CACHE_BYTES {
        CompactRows::from_rows(&fetched_fields, &fetched_rows)
    } else {
        None
    };
    match compact {
        Some(compact) => {
            drop(fetched_rows);
            let compact = Arc::new(compact);
            let set = RowSet {
                data: RowSetData::Compact {
                    rows: compact.clone(),
                    columns: field_indices(&fetched_fields, fields),
                },
                len: compact.row_count().min(limit),
                columns: fields.len(),
            };
            store_entry(key, fetched_fields, compact, fetched_limit, bytes);
            set
        }
        None => RowSet::from_slice(project_slice_rows(
            &fetched_fields,
            &fetched_rows,
            fields,
            limit,
            None,
        )),
    }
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

/// HTTP response rows derived from the shared `http` superset query.
///
/// tshark's `http.response` display filter selects the response frames of the
/// `http` dissector, which are exactly the rows carrying the `http.response`
/// protocol field.  Queries that need filter-relative fields such as
/// `frame.time_delta_displayed` keep their direct tshark run.
pub fn http_response_rows(
    ctx: &FeatureContext,
    fields: &[String],
    limit: usize,
) -> Vec<Vec<String>> {
    derived_rows(ctx, "http", "http.response", fields, limit, None, |row| {
        row.has("http.response")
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

    #[cfg(unix)]
    fn write_test_script(path: &std::path::Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    #[cfg(unix)]
    fn cache_test_ctx(
        dir: &std::path::Path,
        tool: &std::path::Path,
        pcap: &std::path::Path,
    ) -> FeatureContext {
        use fnet_core::config::Config;
        use fnet_core::context::CancelToken;
        use fnet_core::logger::{JobLog, LogSink};
        use fnet_core::tshark::{TShark, TSharkMemoryCache};
        let config = Arc::new(Config::new(Some(dir.join("config.ini"))));
        let log = Arc::new(JobLog::new("test", 100));
        let sink: Arc<dyn LogSink> = log.clone();
        let mut tshark = TShark::new(tool.to_string_lossy().to_string())
            .with_cache_root(dir.join("cache"));
        tshark.cache = false;
        tshark.protocol_prefilter = false;
        tshark.memory_cache = Arc::new(TSharkMemoryCache::new(0, 0));
        FeatureContext::new(
            config,
            sink,
            Some(tshark),
            pcap.to_string_lossy().to_string(),
            serde_json::Map::new(),
            None,
            CancelToken::new(),
            dir.to_path_buf(),
            "pcap".into(),
        )
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_rows_collapse_to_single_fetch() {
        use std::sync::Barrier;
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        std::fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_test_script(
            &tool,
            &format!(
                "if [ \"$1\" = \"-G\" ]; then\n  printf 'F\\tstring\\tframe.number\\nF\\tstring\\thttp.host\\n'\n  exit 0\nfi\nprintf 'x\\n' >> '{}'\nsleep 0.25\nprintf '\"1\"\\t\"a.example\"\\n\"2\"\\t\"b.example\"\\n'\n",
                calls.display()
            ),
        );
        let ctx_a = cache_test_ctx(dir.path(), &tool, &pcap);
        let ctx_b = cache_test_ctx(dir.path(), &tool, &pcap);
        let fields = vec!["frame.number".to_string(), "http.host".to_string()];
        let barrier = Barrier::new(2);
        let results = std::thread::scope(|scope| {
            let a = scope.spawn(|| {
                barrier.wait();
                super::rows(&ctx_a, &fields, "single-flight-test", 10, None)
            });
            let b = scope.spawn(|| {
                barrier.wait();
                super::rows(&ctx_b, &fields, "single-flight-test", 10, None)
            });
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_eq!(results.0, results.1);
        assert_eq!(
            results.0,
            vec![
                vec!["1".to_string(), "a.example".to_string()],
                vec!["2".to_string(), "b.example".to_string()],
            ]
        );
        assert_eq!(std::fs::read_to_string(&calls).unwrap().lines().count(), 1);
    }

    #[test]
    fn project_rows_reorders_and_truncates() {
        let fields: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        let rows = vec![
            vec!["1".to_string(), "2".to_string(), "3".to_string()],
            vec!["4".to_string(), "5".to_string(), "6".to_string()],
        ];
        let compact = CompactRows::from_rows(&fields, &rows).unwrap();
        assert_eq!(compact.row_count(), 2);
        assert_eq!(compact.value(1, 2), "6");
        assert_eq!(compact.value(9, 0), "");
        let out_fields: Vec<String> = ["c", "a"].iter().map(|s| s.to_string()).collect();
        let projected = project_rows(&fields, &compact, &out_fields, 1, None);
        assert_eq!(projected, vec![vec!["3".to_string(), "1".to_string()]]);
        let keep = |row: &RowRef<'_>| row.get("b") == "5";
        let filtered = project_rows(&fields, &compact, &out_fields, 10, Some(&keep));
        assert_eq!(filtered, vec![vec!["6".to_string(), "4".to_string()]]);
        let from_slice = project_slice_rows(&fields, &rows, &out_fields, 10, Some(&keep));
        assert_eq!(from_slice, filtered);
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
        let view = RowRef::slice(&fields, &row);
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
        let compact = CompactRows::from_rows(&fields, &rows).unwrap();
        let keep = |row: &RowRef<'_>| row.has("http.request.method");
        let out = project_rows(
            &fields,
            &compact,
            &["http.request.uri".to_string()],
            10,
            Some(&keep),
        );
        assert_eq!(out, vec![vec!["/admin/".to_string()]]);
    }

    #[test]
    fn row_set_reads_compact_projection() {
        let fields: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        let rows = vec![
            vec!["1".to_string(), "x".to_string(), "p".to_string()],
            vec!["2".to_string(), "y".to_string(), "q".to_string()],
        ];
        let compact = Arc::new(CompactRows::from_rows(&fields, &rows).unwrap());
        let requested: Vec<String> = ["c", "a", "missing"].iter().map(|s| s.to_string()).collect();
        let set = RowSet::from_snapshot(
            Snapshot {
                fields,
                rows: compact,
            },
            &requested,
            1,
        );
        assert_eq!(set.len(), 1);
        assert_eq!(set.column_count(), 3);
        assert_eq!(set.row_len(0), 3);
        assert_eq!(set.cell(0, 0), "p");
        assert_eq!(set.cell(0, 1), "1");
        assert_eq!(set.cell(0, 2), "");
        assert_eq!(set.cell(1, 0), "");
    }

    #[cfg(unix)]
    struct CollectLog {
        lines: Mutex<Vec<(String, String)>>,
    }

    #[cfg(unix)]
    impl fnet_core::logger::LogSink for CollectLog {
        fn log(&self, text: &str, level: &str) {
            self.lines
                .lock()
                .push((level.to_string(), text.to_string()));
        }
    }

    #[cfg(unix)]
    fn prefilter_ctx(
        dir: &std::path::Path,
        tool: &std::path::Path,
        pcap: &std::path::Path,
        logs: Arc<CollectLog>,
    ) -> FeatureContext {
        use fnet_core::config::Config;
        use fnet_core::context::CancelToken;
        use fnet_core::logger::LogSink;
        use fnet_core::tshark::{TShark, TSharkMemoryCache};
        let config = Arc::new(Config::new(Some(dir.join("config.ini"))));
        let sink: Arc<dyn LogSink> = logs;
        let mut tshark = TShark::new(tool.to_string_lossy().to_string())
            .with_cache_root(dir.join("cache"));
        tshark.cache = false;
        tshark.protocol_prefilter = true;
        tshark.memory_cache = Arc::new(TSharkMemoryCache::new(0, 0));
        FeatureContext::new(
            config,
            sink,
            Some(tshark),
            pcap.to_string_lossy().to_string(),
            serde_json::Map::new(),
            None,
            CancelToken::new(),
            dir.join("out"),
            "pcap".into(),
        )
    }

    #[cfg(unix)]
    #[test]
    fn derived_rows_source_missing_logs_once_and_caches_empty_entry() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        std::fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        write_test_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -z io,phs \"*) printf 'eth frames:1 bytes:10\\n  ip frames:1 bytes:10\\n  tcp frames:1 bytes:10\\n    http2 frames:1 bytes:10\\n'; exit 0 ;;\nesac\nprintf '\"1\"\\t\"x\"\\n'\n",
                calls = calls.display()
            ),
        );
        let logs = Arc::new(CollectLog {
            lines: Mutex::new(Vec::new()),
        });
        let ctx = prefilter_ctx(dir.path(), &tool, &pcap, logs.clone());
        let fields: Vec<String> = ["frame.number", "http.request.method"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let skip_count = || {
            logs.lines
                .lock()
                .iter()
                .filter(|(level, text)| {
                    level == "info" && text == "抓包中未出现 HTTP 协议，跳过"
                })
                .count()
        };
        let rows =
            super::derived_rows(&ctx, "http", "http.request", &fields, 100, None, |_| true);
        assert!(rows.is_empty());
        assert_eq!(skip_count(), 1);
        let calls_after_first = std::fs::read_to_string(&calls).unwrap().lines().count();
        let rows =
            super::derived_rows(&ctx, "http", "http.request", &fields, 100, None, |_| true);
        assert!(rows.is_empty());
        assert_eq!(
            skip_count(),
            1,
            "cached empty entry must not repeat the skip message"
        );
        assert_eq!(
            std::fs::read_to_string(&calls).unwrap().lines().count(),
            calls_after_first
        );
    }

    #[cfg(unix)]
    #[test]
    fn http_derived_queries_share_the_http_superset() {
        let dir = tempfile::tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        std::fs::write(&pcap, b"pcap").unwrap();
        let tool = dir.path().join("tshark");
        let calls = dir.path().join("calls.log");
        let build_row = |fields: &[&str], values: &[(&str, &str)]| -> String {
            fields
                .iter()
                .map(|field| {
                    let value = values
                        .iter()
                        .find(|(name, _)| name == field)
                        .map(|(_, value)| *value)
                        .unwrap_or("");
                    format!("\"{value}\"")
                })
                .collect::<Vec<_>>()
                .join("\t")
        };
        let http_fields = super::superset_fields("http");
        let req_row = build_row(
            http_fields,
            &[
                ("frame.number", "4"),
                ("tcp.stream", "1"),
                ("http.request.method", "GET"),
                ("http.request.uri", "/x"),
            ],
        );
        let resp_row = build_row(
            http_fields,
            &[
                ("frame.number", "7"),
                ("tcp.stream", "1"),
                ("http.response", "True"),
                ("http.response.code", "200"),
                ("http.file_data", "6869"),
                ("http.content_type", "text/html"),
            ],
        );
        let response_fields = super::superset_fields("http.response");
        let direct_row = build_row(
            response_fields,
            &[
                ("frame.number", "7"),
                ("tcp.stream", "1"),
                ("http.response.code", "200"),
                ("http.file_data", "6869"),
                ("frame.time_delta_displayed", "0.001000000"),
                ("http.content_type", "text/html"),
            ],
        );
        write_test_script(
            &tool,
            &format!(
                "echo \"$*\" >> '{calls}'\ncase \" $* \" in\n  *\" -Y http.response \"*) printf '%s\\n' '{direct}' ;;\n  *\" -Y http \"*) printf '%s\\n%s\\n' '{req}' '{resp}' ;;\n  *) : ;;\nesac\n",
                calls = calls.display(),
                direct = direct_row,
                req = req_row,
                resp = resp_row,
            ),
        );
        let ctx = cache_test_ctx(dir.path(), &tool, &pcap);
        let field_vec = |names: &[&str]| -> Vec<String> {
            names.iter().map(|name| name.to_string()).collect()
        };

        let resp_requested = field_vec(&[
            "frame.number",
            "tcp.stream",
            "http.response.code",
            "http.file_data",
        ]);
        let rows = super::rows(&ctx, &resp_requested, "http.response", 100, None);
        assert_eq!(
            rows,
            vec![vec![
                "7".to_string(),
                "1".to_string(),
                "200".to_string(),
                "6869".to_string()
            ]]
        );
        let call_text = std::fs::read_to_string(&calls).unwrap();
        assert_eq!(call_text.lines().count(), 1, "{call_text}");
        assert!(call_text.contains("-Y http "), "{call_text}");
        assert!(!call_text.contains("-Y http.response"), "{call_text}");

        let request_fields = field_vec(&["frame.number", "http.request.method"]);
        let rows = super::http_request_rows(&ctx, &request_fields, 100);
        assert_eq!(rows, vec![vec!["4".to_string(), "GET".to_string()]]);
        assert_eq!(std::fs::read_to_string(&calls).unwrap().lines().count(), 1);

        let sql_fields = field_vec(&[
            "frame.number",
            "tcp.stream",
            "http.response.code",
            "http.file_data",
            "frame.time_delta_displayed",
        ]);
        let rows = super::rows(&ctx, &sql_fields, "http.response", 100, None);
        assert_eq!(
            rows,
            vec![vec![
                "7".to_string(),
                "1".to_string(),
                "200".to_string(),
                "6869".to_string(),
                "0.001000000".to_string()
            ]]
        );
        let call_text = std::fs::read_to_string(&calls).unwrap();
        assert_eq!(call_text.lines().count(), 2, "{call_text}");
        assert!(call_text.contains("-Y http.response"), "{call_text}");
    }
}
