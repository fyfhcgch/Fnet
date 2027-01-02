//! Shared helpers for the feature handlers (port of ``fnet/features/common.py``).

use std::sync::OnceLock;

use fnet_core::context::FeatureContext;
use fnet_core::pcap::{hex_to_bytes, payload_text_bytes, printable_ratio};
use fnet_core::tshark::protocol_label;
use regex::Regex;

pub const MAX_LOG_LINES: usize = 1200;

pub fn tshark_rows(
    ctx: &FeatureContext,
    fields: &[String],
    display_filter: &str,
    limit: usize,
    extra: Option<&[String]>,
) -> Vec<Vec<String>> {
    tshark_rows_checked(ctx, fields, display_filter, display_filter, limit, extra).rows
}

pub(crate) struct CheckedRows {
    pub rows: Vec<Vec<String>>,
    pub missing: Vec<String>,
    pub source_missing: bool,
}

/// Run a tshark field query with protocol prefiltering and return the rows
/// plus any missing protocols.  ``protocol_filter`` drives the skip decision
/// and message; it differs from ``display_filter`` for derived queries.
pub(crate) fn tshark_rows_checked(
    ctx: &FeatureContext,
    fields: &[String],
    display_filter: &str,
    protocol_filter: &str,
    limit: usize,
    extra: Option<&[String]>,
) -> CheckedRows {
    if ctx.tshark.is_none() {
        ctx.report("该功能需要 tshark，请先安装 Wireshark/tshark", "error");
        return CheckedRows {
            rows: Vec::new(),
            missing: Vec::new(),
            source_missing: false,
        };
    }
    if ctx.check_cancel().is_err() {
        return CheckedRows {
            rows: Vec::new(),
            missing: Vec::new(),
            source_missing: false,
        };
    }
    let scoped_filter = ctx.scoped_display_filter(display_filter);
    let scoped_protocol = if protocol_filter == display_filter {
        scoped_filter.clone()
    } else {
        ctx.scoped_display_filter(protocol_filter)
    };
    let tshark = ctx.tshark.as_ref().unwrap();
    let checked = tshark.fields_with_protocol_check(
        &ctx.pcap,
        fields,
        &scoped_filter,
        &scoped_protocol,
        extra,
        Some(&ctx.cancel),
        false,
    );
    if !checked.missing.is_empty() {
        ctx.report(
            &format!(
                "抓包中未出现 {} 协议，跳过",
                protocol_label(&checked.missing)
            ),
            "info",
        );
        let _ = ctx.check_cancel();
        return CheckedRows {
            rows: Vec::new(),
            missing: checked.missing,
            source_missing: checked.source_missing,
        };
    }
    let _ = ctx.check_cancel();
    let mut rows = checked.rows;
    if rows.len() > limit {
        rows.truncate(limit);
    }
    CheckedRows {
        rows,
        missing: Vec::new(),
        source_missing: false,
    }
}

fn whitespace_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+").unwrap())
}

pub fn clean_cell(value: &str, limit: usize) -> String {
    let mut buffer = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\0' => {}
            '\r' | '\n' => buffer.push(' '),
            _ => buffer.push(ch),
        }
    }
    let collapsed = whitespace_re().replace_all(&buffer, " ");
    let text = collapsed.trim();
    if text.chars().count() > limit {
        let mut out: String = text.chars().take(limit).collect();
        out.push('…');
        out
    } else {
        text.to_string()
    }
}

pub fn table(
    ctx: &FeatureContext,
    title: &str,
    fields: &[String],
    rows: &[Vec<String>],
    limit: usize,
    cell_limit: usize,
) {
    if rows.is_empty() {
        ctx.report(&format!("{title}: 没有匹配的流量"), "warn");
        return;
    }
    ctx.report(
        &format!("===== {title} ({} 条) =====", rows.len()),
        "good",
    );
    ctx.report(&fields.join(" | "), "debug");
    for (index, row) in rows.iter().take(limit).enumerate() {
        let cells: Vec<String> = (0..fields.len())
            .map(|column| {
                let value = row.get(column).map(String::as_str).unwrap_or("");
                clean_cell(value, cell_limit)
            })
            .collect();
        ctx.report(&cells.join(" | "), "info");
        if index > 0 && index % 100 == 0 && ctx.check_cancel().is_err() {
            return;
        }
    }
    if rows.len() > limit {
        ctx.report(
            &format!("仅显示前 {limit} 条（共 {} 条）", rows.len()),
            "warn",
        );
    }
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
    let rows = tshark_rows(ctx, &fields, display_filter, 5000, None);
    if rows.is_empty() {
        ctx.report(&format!("{title}: 没有匹配的流量"), "warn");
        return;
    }
    ctx.report(
        &format!("===== {title} ({} 条) =====", rows.len()),
        "good",
    );
    let mut count = 0usize;
    for row in rows {
        let frame = row.first().cloned().unwrap_or_default();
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

pub fn decode_blob(raw: &str) -> String {
    let data = hex_to_bytes(raw);
    if data.is_empty() {
        return String::new();
    }
    payload_text_bytes(&data)
}

pub fn csv_rows(
    ctx: &FeatureContext,
    fields: &[String],
    display_filter: &str,
) -> Vec<std::collections::BTreeMap<String, String>> {
    let rows = tshark_rows(ctx, fields, display_filter, 5000, None);
    rows.into_iter()
        .map(|row| {
            let mut map = std::collections::BTreeMap::new();
            for (index, field) in fields.iter().enumerate() {
                map.insert(
                    field.clone(),
                    row.get(index).cloned().unwrap_or_default(),
                );
            }
            map
        })
        .collect()
}

pub fn normalize_hex(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_ascii_hexdigit())
        .collect::<String>()
        .to_lowercase()
}
