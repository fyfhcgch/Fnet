//! Shared rendering for task comparison results.
//!
//! The WebUI ``/api/compare`` endpoint and the headless CLI both render the
//! same ``JobManager::compare`` payload: JSON, CSV, HTML and Markdown exports
//! live here so every entry point produces identical output.

use chrono::Local;
use fnet_core::report;
use serde_json::{Map, Value};

pub const COMPARE_HTML_CSP: &str =
    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'";

pub const COMPARE_CSV_COLUMNS: &[&str] = &[
    "change", "kind", "level", "frame", "summary", "detail", "time", "capture",
    "feature", "checkbox", "seq", "id", "annotation", "extra",
];

const COMPARE_HTML_STYLE: &str = r#":root{color-scheme:light dark;--bg:#f7f8fa;--fg:#1f2328;
--muted:#6a737d;--line:#d8dee4;--card:#fff;--accent:#2563eb;--code:#f0f2f5}
@media (prefers-color-scheme:dark){:root{--bg:#161b22;--fg:#e6edf3;--muted:#9aa4b2;
--line:#30363d;--card:#1c2128;--accent:#6ea8fe;--code:#21262d}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans CJK SC",
"Microsoft YaHei",sans-serif}
main{max-width:1120px;margin:0 auto;padding:28px 18px 56px}
header.report{border-bottom:2px solid var(--line);margin-bottom:18px;padding-bottom:10px}
h1{margin:0 0 4px;font-size:24px}h2{margin:26px 0 10px;font-size:18px;
border-left:4px solid var(--accent);padding-left:10px}
.meta{color:var(--muted);font-size:12.5px}
table{width:100%;border-collapse:collapse;background:var(--card);
border:1px solid var(--line);border-radius:8px;overflow:hidden}
th,td{padding:6px 9px;border-bottom:1px solid var(--line);text-align:left;
vertical-align:top;overflow-wrap:anywhere}
tr:last-child td{border-bottom:0}th{background:var(--code);font-weight:600;
white-space:nowrap}
td.mono,code{font-family:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",
monospace;font-size:12.5px}
td.detail{white-space:pre-wrap;word-break:break-word}
.empty{color:var(--muted)}
footer{margin-top:34px;border-top:1px solid var(--line);padding-top:10px;
color:var(--muted);font-size:12px}
@media print{:root{--bg:#fff;--fg:#000;--card:#fff;--code:#f5f5f5}
@page{margin:12mm}body{font-size:11px}main{max-width:none;padding:0}
h2{break-after:avoid}tr{break-inside:avoid}.empty{display:none}}"#;

pub fn compare_scalar_text(item: &Value, key: &str) -> String {
    match item.get(key) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(other) => other.to_string(),
    }
}

pub fn compare_csv_cell(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for ch in value.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
        out
    } else {
        value.to_string()
    }
}

pub fn compare_section_items<'a>(result: &'a Value, key: &str) -> &'a [Value] {
    result
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

pub fn compare_csv(result: &Value) -> String {
    let mut out = String::new();
    out.push_str(&COMPARE_CSV_COLUMNS.join(","));
    out.push_str("\r\n");
    for change in ["added", "removed", "common"] {
        for item in compare_section_items(result, change) {
            let mut cells = Vec::with_capacity(COMPARE_CSV_COLUMNS.len());
            cells.push(change.to_string());
            for key in &COMPARE_CSV_COLUMNS[1..] {
                cells.push(compare_csv_cell(&compare_scalar_text(item, key)));
            }
            out.push_str(&cells.join(","));
            out.push_str("\r\n");
        }
    }
    out
}

pub fn compare_count(result: &Value, key: &str) -> u64 {
    result
        .get("counts")
        .and_then(|counts| counts.get(key))
        .and_then(|value| {
            value.as_u64().or_else(|| {
                value
                    .as_str()
                    .and_then(|text| text.trim().parse::<u64>().ok())
            })
        })
        .unwrap_or(0)
}

fn compare_job_cell(name: &str, id: &str) -> String {
    let mut parts = Vec::new();
    if !name.is_empty() {
        parts.push(format!("<strong>{}</strong>", report::esc(name)));
    }
    if !id.is_empty() {
        parts.push(format!("<code>{}</code>", report::esc(id)));
    }
    if parts.is_empty() {
        "-".to_string()
    } else {
        parts.join(" ")
    }
}

fn compare_html_table(change: &str, items: &[Value]) -> String {
    if items.is_empty() {
        return "<p class=\"empty\">（无）</p>".to_string();
    }
    let mut out = String::from(
        "<table><thead><tr><th>变化</th><th>类别</th><th>级别</th><th>帧</th><th>功能</th><th>摘要</th><th>详情</th></tr></thead><tbody>",
    );
    for item in items {
        let field = |key: &str| report::esc(&compare_scalar_text(item, key));
        out.push_str("<tr>");
        out.push_str(&format!(
            "<td class=\"mono\">{}</td>",
            report::esc(change)
        ));
        out.push_str(&format!("<td class=\"mono\">{}</td>", field("kind")));
        out.push_str(&format!("<td>{}</td>", field("level")));
        out.push_str(&format!("<td class=\"mono\">{}</td>", field("frame")));
        out.push_str(&format!("<td>{}</td>", field("feature")));
        out.push_str(&format!("<td>{}</td>", field("summary")));
        out.push_str(&format!("<td class=\"detail\">{}</td>", field("detail")));
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table>");
    out
}

pub fn compare_html(result: &Value) -> String {
    let base = compare_scalar_text(result, "base");
    let target = compare_scalar_text(result, "target");
    let base_name = compare_scalar_text(result, "base_name");
    let target_name = compare_scalar_text(result, "target_name");
    let base_label = if base_name.is_empty() {
        base.clone()
    } else {
        base_name.clone()
    };
    let target_label = if target_name.is_empty() {
        target.clone()
    } else {
        target_name.clone()
    };
    let truncated = result
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let generated = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let added = compare_section_items(result, "added");
    let removed = compare_section_items(result, "removed");
    let common = compare_section_items(result, "common");
    let base_count = compare_count(result, "base");
    let target_count = compare_count(result, "target");
    let added_count = compare_count(result, "added");
    let removed_count = compare_count(result, "removed");
    let common_count = compare_count(result, "common");
    let title = format!(
        "Fnet 任务对比报告 · {} vs {}",
        report::esc(&base_label),
        report::esc(&target_label)
    );
    let summary_rows = [
        ("基准任务", compare_job_cell(&base_name, &base)),
        ("对比任务", compare_job_cell(&target_name, &target)),
        ("基准结果数", base_count.to_string()),
        ("对比结果数", target_count.to_string()),
        ("新增", added_count.to_string()),
        ("消失", removed_count.to_string()),
        ("共有", common_count.to_string()),
        ("是否截断", if truncated { "是" } else { "否" }.to_string()),
    ]
    .iter()
    .map(|(label, value)| format!("<tr><th>{}</th><td>{}</td></tr>", report::esc(label), value))
    .collect::<String>();
    let added_table = compare_html_table("added", added);
    let removed_table = compare_html_table("removed", removed);
    let common_table = compare_html_table("common", common);
    format!(
        "<!doctype html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<meta name=\"color-scheme\" content=\"light dark\">\n\
<title>{title}</title>\n\
<style>{COMPARE_HTML_STYLE}</style></head><body><main>\n\
<header class=\"report\">\n\
<h1>Fnet 任务对比报告</h1>\n\
<div class=\"meta\">基准任务：{} · 对比任务：{} · 生成时间：{}</div>\n\
</header>\n\
<section id=\"compare-summary\" data-truncated=\"{truncated}\">\n\
<h2>统计摘要</h2>\n\
<table><tbody>{summary_rows}</tbody></table>\n\
</section>\n\
<section id=\"compare-added\" data-change=\"added\">\n\
<h2>新增（Added） · {added_count} 条</h2>\n\
{added_table}\n\
</section>\n\
<section id=\"compare-removed\" data-change=\"removed\">\n\
<h2>消失（Removed） · {removed_count} 条</h2>\n\
{removed_table}\n\
</section>\n\
<section id=\"compare-common\" data-change=\"common\">\n\
<h2>共有（Common） · {common_count} 条</h2>\n\
{common_table}\n\
</section>\n\
<footer>由 Fnet 生成 · 基准 {} · 对比 {}</footer>\n\
</main></body></html>",
        report::esc(&base_label),
        report::esc(&target_label),
        report::esc(&generated),
        report::esc(&base),
        report::esc(&target),
    )
}

pub fn compare_json(result: &Value) -> Value {
    let mut payload = Map::new();
    payload.insert("ok".into(), Value::Bool(true));
    if let Value::Object(map) = result {
        for (key, value) in map {
            payload.insert(key.clone(), value.clone());
        }
    }
    Value::Object(payload)
}

fn compare_markdown_escape(value: &str) -> String {
    let normalized = value.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(normalized.len());
    for ch in normalized.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '|' => out.push_str("\\|"),
            '\n' => out.push_str("<br>"),
            _ => out.push(ch),
        }
    }
    out
}

fn compare_markdown_job_cell(name: &str, id: &str) -> String {
    let mut parts = Vec::new();
    if !name.is_empty() {
        parts.push(compare_markdown_escape(name));
    }
    if !id.is_empty() {
        parts.push(format!(
            "`{}`",
            id.replace('`', "\\`").replace(['\r', '\n'], " ")
        ));
    }
    if parts.is_empty() {
        "-".to_string()
    } else {
        parts.join(" ")
    }
}

fn compare_markdown_table(change: &str, items: &[Value]) -> String {
    if items.is_empty() {
        return "（无）\n".to_string();
    }
    let mut out = String::from(
        "| 变化 | 类别 | 级别 | 帧 | 功能 | 摘要 | 详情 |\n\
| --- | --- | --- | --- | --- | --- | --- |\n",
    );
    for item in items {
        let field = |key: &str| compare_markdown_escape(&compare_scalar_text(item, key));
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} |\n",
            compare_markdown_escape(change),
            field("kind"),
            field("level"),
            field("frame"),
            field("feature"),
            field("summary"),
            field("detail"),
        ));
    }
    out
}

pub fn compare_markdown(result: &Value) -> String {
    let base = compare_scalar_text(result, "base");
    let target = compare_scalar_text(result, "target");
    let base_name = compare_scalar_text(result, "base_name");
    let target_name = compare_scalar_text(result, "target_name");
    let truncated = result
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let generated = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let added = compare_section_items(result, "added");
    let removed = compare_section_items(result, "removed");
    let common = compare_section_items(result, "common");
    let base_count = compare_count(result, "base");
    let target_count = compare_count(result, "target");
    let added_count = compare_count(result, "added");
    let removed_count = compare_count(result, "removed");
    let common_count = compare_count(result, "common");
    let mut out = String::new();
    out.push_str("# Fnet 任务对比报告\n\n");
    out.push_str(&format!(
        "- 基准任务：{}\n",
        compare_markdown_job_cell(&base_name, &base)
    ));
    out.push_str(&format!(
        "- 对比任务：{}\n",
        compare_markdown_job_cell(&target_name, &target)
    ));
    out.push_str(&format!("- 生成时间：{generated}\n"));
    out.push_str(&format!(
        "- 是否截断：{}\n",
        if truncated { "是" } else { "否" }
    ));
    out.push_str("\n## 统计摘要\n\n");
    out.push_str("| 项目 | 数值 |\n| --- | ---: |\n");
    for (label, value) in [
        ("基准结果数", base_count),
        ("对比结果数", target_count),
        ("新增", added_count),
        ("消失", removed_count),
        ("共有", common_count),
    ] {
        out.push_str(&format!("| {label} | {value} |\n"));
    }
    for (title, change, items, count) in [
        ("新增（Added）", "added", added, added_count),
        ("消失（Removed）", "removed", removed, removed_count),
        ("共有（Common）", "common", common, common_count),
    ] {
        out.push_str(&format!("\n## {title} · {count} 条\n\n"));
        out.push_str(&compare_markdown_table(change, items));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn markdown_renders_summary_tables_and_escapes_cells() {
        let result = json!({
            "base": "base1234",
            "target": "target5678",
            "base_name": "base <b>.log",
            "target_name": "target \"q\"|x.log",
            "added": [{
                "kind": "flag",
                "level": "good",
                "frame": "7",
                "summary": "flag{added|pipe}",
                "detail": "line1\nline2 <script>alert(1)</script> a\\b",
                "feature": "日志IOC与敏感信息"
            }],
            "removed": [],
            "common": [{
                "kind": "log",
                "level": "info",
                "frame": "",
                "summary": "共有 & 条目",
                "detail": "keep"
            }],
            "counts": {"base": 2, "target": 2, "added": 1, "removed": 0, "common": 1},
            "truncated": false
        });
        let markdown = compare_markdown(&result);
        assert!(markdown.starts_with("# Fnet 任务对比报告\n\n"), "{markdown}");
        assert!(
            markdown.contains("- 基准任务：base &lt;b&gt;.log `base1234`\n"),
            "{markdown}"
        );
        assert!(
            markdown.contains("- 对比任务：target \"q\"\\|x.log `target5678`\n"),
            "{markdown}"
        );
        assert!(markdown.contains("| 基准结果数 | 2 |\n"), "{markdown}");
        assert!(markdown.contains("| 对比结果数 | 2 |\n"), "{markdown}");
        assert!(markdown.contains("| 新增 | 1 |\n"), "{markdown}");
        assert!(markdown.contains("| 消失 | 0 |\n"), "{markdown}");
        assert!(markdown.contains("| 共有 | 1 |\n"), "{markdown}");
        assert!(markdown.contains("## 新增（Added） · 1 条\n"), "{markdown}");
        assert!(markdown.contains("## 消失（Removed） · 0 条\n"), "{markdown}");
        assert!(markdown.contains("## 共有（Common） · 1 条\n"), "{markdown}");
        assert!(
            markdown.contains(
                "| added | flag | good | 7 | 日志IOC与敏感信息 | flag{added\\|pipe} | line1<br>line2 &lt;script&gt;alert(1)&lt;/script&gt; a\\\\b |\n"
            ),
            "{markdown}"
        );
        assert!(
            markdown.contains("| common | log | info |  |  | 共有 &amp; 条目 | keep |\n"),
            "{markdown}"
        );
        assert!(markdown.contains("（无）\n"), "{markdown}");
        assert!(!markdown.contains("<script"), "{markdown}");
        assert!(!markdown.contains("flag{added|pipe}"), "{markdown}");
    }

    #[test]
    fn markdown_handles_empty_sections_and_missing_counts() {
        let result = json!({
            "base": "base",
            "target": "target",
            "added": [],
            "removed": [],
            "common": [],
            "counts": {},
            "truncated": true
        });
        let markdown = compare_markdown(&result);
        assert!(markdown.contains("- 是否截断：是\n"), "{markdown}");
        assert!(markdown.contains("| 新增 | 0 |\n"), "{markdown}");
        assert_eq!(markdown.matches("（无）").count(), 3, "{markdown}");
        assert_eq!(
            markdown.matches("| 变化 | 类别 | 级别 | 帧 | 功能 | 摘要 | 详情 |").count(),
            0,
            "{markdown}"
        );
    }

    #[test]
    fn compare_json_adds_ok_and_preserves_result_fields() {
        let result = json!({"base": "a", "target": "b", "counts": {"added": 1}});
        let payload = compare_json(&result);
        assert_eq!(payload["ok"], true);
        assert_eq!(payload["base"], "a");
        assert_eq!(payload["target"], "b");
        assert_eq!(payload["counts"]["added"], 1);
        assert_eq!(compare_json(&json!({}))["ok"], true);
    }
}
