//! Shared helpers for the feature handlers (port of ``fnet/features/common.py``).

use std::sync::OnceLock;

use fnet_core::context::FeatureContext;
use fnet_core::pcap::{hex_to_bytes, payload_text_bytes, printable_ratio};
use fnet_core::tshark::protocol_label;
use regex::Regex;

pub const MAX_LOG_LINES: usize = 1200;

fn missing_protocols(
    ctx: &FeatureContext,
    display_filter: &str,
    extra: Option<&[String]>,
) -> Option<Vec<String>> {
    if extra.map(|items| !items.is_empty()).unwrap_or(false) || display_filter.is_empty() {
        return None;
    }
    let tshark = ctx.tshark.as_ref()?;
    tshark.filter_missing_protocols(&ctx.pcap, display_filter, Some(&ctx.cancel))
}

pub fn tshark_rows(
    ctx: &FeatureContext,
    fields: &[String],
    display_filter: &str,
    limit: usize,
    extra: Option<&[String]>,
) -> Vec<Vec<String>> {
    if ctx.tshark.is_none() {
        ctx.report("该功能需要 tshark，请先安装 Wireshark/tshark", "error");
        return Vec::new();
    }
    if ctx.check_cancel().is_err() {
        return Vec::new();
    }
    let scoped_filter = ctx.scoped_display_filter(display_filter);
    if let Some(missing) = missing_protocols(ctx, &scoped_filter, extra) {
        if !missing.is_empty() {
            ctx.report(
                &format!("抓包中未出现 {} 协议，跳过", protocol_label(&missing)),
                "info",
            );
            let _ = ctx.check_cancel();
            return Vec::new();
        }
    }
    let tshark = ctx.tshark.as_ref().unwrap();
    let mut rows = tshark.fields(
        &ctx.pcap,
        fields,
        &scoped_filter,
        extra,
        Some(&ctx.cancel),
        false,
    );
    let _ = ctx.check_cancel();
    if rows.len() > limit {
        rows.truncate(limit);
    }
    rows
}

fn whitespace_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+").unwrap())
}

pub fn clean_cell(value: &str, limit: usize) -> String {
    let text = value
        .replace('\0', "")
        .replace('\r', " ")
        .replace('\n', " ");
    let text = whitespace_re().replace_all(&text, " ").trim().to_string();
    if text.chars().count() > limit {
        let mut out: String = text.chars().take(limit).collect();
        out.push('…');
        out
    } else {
        text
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
        let mut padded = row.clone();
        if padded.len() < fields.len() {
            padded.resize(fields.len(), String::new());
        }
        let cells: Vec<String> = padded
            .iter()
            .take(fields.len())
            .map(|value| clean_cell(value, cell_limit))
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
        let mut padded = row.clone();
        if padded.len() < payload_fields.len() + 1 {
            padded.resize(payload_fields.len() + 1, String::new());
        }
        let frame = padded[0].clone();
        for raw in &padded[1..] {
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
