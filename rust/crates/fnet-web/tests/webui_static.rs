//! Static WebUI contract checks for the log viewer and its i18n keys.

use std::collections::BTreeSet;

const INDEX_HTML: &str = include_str!("../../../webui/static/index.html");
const APP_JS: &str = include_str!("../../../webui/static/app.js");
const STYLE_CSS: &str = include_str!("../../../webui/static/style.css");

fn i18n_section<'a>(js: &'a str, lang: &str) -> &'a str {
    let marker = format!("    {lang}: {{");
    let start = js
        .find(&marker)
        .unwrap_or_else(|| panic!("missing {lang} dictionary"))
        + marker.len();
    let end = js[start..]
        .find("\n    },")
        .unwrap_or_else(|| panic!("unterminated {lang} dictionary"))
        + start;
    &js[start..end]
}

fn dictionary_keys(section: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let mut in_string = false;
    let mut quote = '\0';
    let mut escaped = false;
    let mut ident = String::new();
    for ch in section.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                in_string = false;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            in_string = true;
            quote = ch;
            ident.clear();
            continue;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            ident.push(ch);
            continue;
        }
        if ch == ':' && !ident.is_empty() {
            keys.insert(std::mem::take(&mut ident));
        } else {
            ident.clear();
        }
    }
    keys
}

fn html_i18n_keys(html: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for attr in [
        "data-i18n=\"",
        "data-i18n-html=\"",
        "data-i18n-placeholder=\"",
        "data-i18n-title=\"",
        "data-i18n-aria-label=\"",
    ] {
        let mut rest = html;
        while let Some(pos) = rest.find(attr) {
            let value = &rest[pos + attr.len()..];
            if let Some(end) = value.find('"') {
                keys.insert(value[..end].to_string());
                rest = &value[end + 1..];
            } else {
                break;
            }
        }
    }
    keys
}

#[test]
fn log_viewer_controls_and_dom_contract_are_present() {
    for id in [
        "log-meta",
        "log-count",
        "log-load-earlier",
        "log-new-logs",
        "log-latest",
        "log-search",
        "log-filter",
        "log-level",
        "auto-scroll",
        "clear-log",
        "copy-log",
        "download-log",
        "log",
    ] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "index.html is missing #{id}"
        );
    }
    for marker in [
        "LOG_MAX_RECORDS",
        "LOG_PAGE_SIZE",
        "LOG_RENDER_CHUNK",
        "renderLogWindow",
        "ingestLogRecords",
        "appendLogTail",
        "flushPendingLogs",
        "updateLogMeta",
        "captureLogAnchor",
        "restoreLogAnchor",
        "logExportText",
        "showLogEmpty",
        "line.className = `log-line ${record.level || \"info\"}`",
        "class=\"log-time\"",
        "class=\"log-tag\"",
        "class=\"log-text\"",
        "class=\"frame-link\"",
        "data-frame=",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing log viewer contract marker {marker}"
        );
    }
    assert!(
        !APP_JS.contains("appendLogRecords"),
        "legacy unbounded appendLogRecords should be removed"
    );
    assert!(STYLE_CSS.contains(".log-meta"));
    assert!(STYLE_CSS.contains(".log-meta-actions"));
    assert!(STYLE_CSS.contains(".log-line"));
    assert!(STYLE_CSS.contains(".frame-link"));
}

#[test]
fn i18n_dictionaries_cover_static_keys_and_match_each_other() {
    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    assert!(zh.len() > 100, "zh dictionary unexpectedly small: {}", zh.len());
    assert_eq!(
        zh, en,
        "zh and en dictionaries must expose the same keys"
    );
    for key in html_i18n_keys(INDEX_HTML) {
        assert!(
            zh.contains(&key),
            "data-i18n key {key} missing from I18N dictionaries"
        );
    }
    for key in [
        "log_load_earlier",
        "log_jump_latest",
        "log_jump_latest_count",
        "log_new_lines",
        "log_count_window",
        "log_count_window_paged",
        "log_count_nomatch",
        "log_window_hint",
        "copy_log",
        "log_copied",
        "log_copy_failed",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
}

#[test]
fn follow_stream_controls_and_i18n_are_present() {
    assert!(INDEX_HTML.contains("id=\"packet-stream\""));
    assert!(INDEX_HTML.contains("data-i18n=\"packet_stream\""));
    for marker in [
        "followPacketStream",
        "renderPacketStream",
        "copyPacketStream",
        "downloadPacketStream",
        "packet-stream-panel",
        "data-stream-action=\"copy\"",
        "data-stream-action=\"download\"",
        "data-stream-action=\"retry\"",
        "class=\"stream-pre\"",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing follow stream marker {marker}"
        );
    }
    for marker in [".stream-panel", ".stream-head", ".stream-actions", ".stream-pre", ".stream-warn", ".stream-error"] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing follow stream marker {marker}"
        );
    }
    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "packet_stream",
        "packet_stream_title",
        "packet_stream_loading",
        "packet_stream_failed",
        "packet_stream_retry",
        "packet_stream_ascii",
        "packet_stream_raw",
        "packet_stream_number",
        "packet_stream_bytes",
        "packet_stream_truncated",
        "packet_stream_empty",
        "packet_stream_copy",
        "packet_stream_download",
        "packet_stream_copied",
        "packet_stream_copy_failed",
        "packet_stream_downloaded",
        "packet_stream_content_label",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
}
