//! Static WebUI contract checks for the log viewer and its i18n keys.

use std::collections::{BTreeMap, BTreeSet};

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
        "packetStreamFormat",
        "streamFormatToggle",
        "packet-stream-panel",
        "data-stream-action=\"copy\"",
        "data-stream-action=\"download\"",
        "data-stream-action=\"retry\"",
        "data-stream-format=\"${value}\"",
        "aria-pressed=\"${current === value ? \"true\" : \"false\"}\"",
        "stream-formats",
        "stream-format-btn",
        "role=\"group\" aria-label=\"${esc(t(\"packet_stream_format_label\"))}\"",
        "format=${chosen}",
        "packet_stream_format_label",
        "\"-raw\"",
        "ArrowLeft",
        "class=\"stream-pre\"",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing follow stream marker {marker}"
        );
    }
    for marker in [
        ".stream-panel",
        ".stream-head",
        ".stream-actions",
        ".stream-formats",
        ".stream-format-btn",
        "button.ghost.stream-format-btn[aria-pressed=\"true\"]",
        ".stream-pre",
        ".stream-warn",
        ".stream-error",
    ] {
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
        "packet_stream_format_label",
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

fn html_tags(html: &str) -> Vec<&str> {
    let mut tags = Vec::new();
    let bytes = html.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        let mut quote = 0u8;
        while i < bytes.len() {
            let b = bytes[i];
            if quote != 0 {
                if b == quote {
                    quote = 0;
                }
            } else if b == b'"' || b == b'\'' {
                quote = b;
            } else if b == b'>' {
                i += 1;
                break;
            }
            i += 1;
        }
        let tag = &html[start..i];
        if !tag.starts_with("<!") && !tag.starts_with("</") {
            tags.push(tag);
        }
    }
    tags
}

fn attr_value<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=\"");
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')? + start;
    Some(&tag[start..end])
}

fn tag_with_id<'a>(html: &'a str, id: &str) -> &'a str {
    html_tags(html)
        .into_iter()
        .find(|tag| attr_value(tag, "id") == Some(id))
        .unwrap_or_else(|| panic!("index.html has no element with id={id}"))
}

fn tag_with_class<'a>(html: &'a str, class: &str) -> &'a str {
    html_tags(html)
        .into_iter()
        .find(|tag| attr_value(tag, "class") == Some(class))
        .unwrap_or_else(|| panic!("index.html has no element with class={class}"))
}

fn has_cjk(value: &str) -> bool {
    value
        .chars()
        .any(|ch| ('\u{4e00}'..='\u{9fff}').contains(&ch))
}

fn slice_between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source
        .find(start)
        .unwrap_or_else(|| panic!("missing marker {start}"));
    let rest = &source[from..];
    let to = rest
        .find(end)
        .unwrap_or_else(|| panic!("missing end marker {end} after {start}"));
    &rest[..to]
}

#[test]
fn translatable_static_attributes_have_i18n_hooks() {
    let mut missing = Vec::new();
    for tag in html_tags(INDEX_HTML) {
        for attr in ["aria-label", "title", "placeholder"] {
            let Some(value) = attr_value(tag, attr) else {
                continue;
            };
            if !has_cjk(value) {
                continue;
            }
            let hook = format!("data-i18n-{attr}=\"");
            if !tag.contains(&hook) {
                let preview: String = tag.chars().take(120).collect();
                missing.push(format!("{attr}=\"{value}\" in {preview}"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "Chinese static attributes must carry a data-i18n-* hook: {missing:#?}"
    );
}

#[test]
fn new_i18n_keys_and_accessible_labels_are_paired() {
    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "path_label",
        "pager_label",
        "findings_search_label",
        "findings_kind_label",
        "findings_level_label",
        "frame_jump_label",
        "log_search_label",
        "decode_input_label",
        "modal_title",
        "ws_password_ph",
        "ws_filter_ph",
        "winrm_ntlm_ph",
        "sql_success_ph",
        "live_filter_ph",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    for key in html_i18n_keys(INDEX_HTML) {
        assert!(zh.contains(&key), "data-i18n key {key} missing from zh dictionary");
        assert!(en.contains(&key), "data-i18n key {key} missing from en dictionary");
    }
    for (id, key) in [
        ("pcap-path", "path_label"),
        ("log-search", "log_search_label"),
        ("findings-search", "findings_search_label"),
        ("findings-kind", "findings_kind_label"),
        ("findings-level", "findings_level_label"),
        ("findings-frame-jump", "frame_jump_label"),
        ("decode-input", "decode_input_label"),
        ("findings-pager", "pager_label"),
        ("findings-columns", "columns"),
    ] {
        assert_eq!(
            attr_value(tag_with_id(INDEX_HTML, id), "data-i18n-aria-label"),
            Some(key),
            "#{id} should translate its aria-label with key {key}"
        );
    }
    for (id, key) in [
        ("webshell_password", "ws_password_ph"),
        ("webshell_filter", "ws_filter_ph"),
        ("winrm_ntlm", "winrm_ntlm_ph"),
        ("sql_success", "sql_success_ph"),
        ("live-filter", "live_filter_ph"),
    ] {
        assert_eq!(
            attr_value(tag_with_id(INDEX_HTML, id), "data-i18n-placeholder"),
            Some(key),
            "#{id} placeholder should be translated with key {key}"
        );
    }
    assert_eq!(
        attr_value(tag_with_id(INDEX_HTML, "log-load-earlier"), "data-i18n"),
        Some("log_load_earlier")
    );
    assert_eq!(
        attr_value(tag_with_id(INDEX_HTML, "log-latest"), "data-i18n"),
        Some("log_jump_latest")
    );
    assert_eq!(
        attr_value(tag_with_id(INDEX_HTML, "log-load-earlier"), "type"),
        Some("button")
    );
    for (id, key) in [
        ("viz-timeline", "viz_timeline_empty"),
        ("viz-topology", "viz_topology_empty"),
        ("viz-protocols", "viz_no_data"),
        ("viz-talkers", "viz_no_data"),
        ("decode-output", "decode_output_empty"),
    ] {
        let marker = format!("id=\"{id}\"");
        let start = INDEX_HTML.find(&marker).unwrap_or_else(|| panic!("missing {marker}"));
        let rest = &INDEX_HTML[start..];
        let end = rest.find("</div>").unwrap_or(rest.len());
        assert!(
            rest[..end].contains(&format!("data-i18n=\"{key}\"")),
            "#{id} initial empty text should use data-i18n={key}"
        );
    }
    assert!(
        APP_JS.contains("t(\"modal_title\")"),
        "hidden modal title should be reset through modal_title on language switch"
    );
    assert!(
        APP_JS.contains("refreshLogLanguage"),
        "log frame links must be re-rendered when the language changes"
    );
    assert!(
        !APP_JS.contains("t(\"decode_failed\"))}："),
        "decode error punctuation must follow the active language"
    );
    assert!(
        !APP_JS.contains("t(\"packet_stream_failed\"))}："),
        "follow-stream error punctuation must follow the active language"
    );
}

#[test]
fn accessibility_contract_for_landmarks_live_regions_and_dialogs() {
    assert!(INDEX_HTML.contains("<html lang=\"zh-CN\""));
    assert!(INDEX_HTML.contains("class=\"skip-link\" href=\"#main-content\""));
    assert!(INDEX_HTML.contains("id=\"main-content\""));
    assert!(INDEX_HTML.contains("<h1 class=\"sr-only\" data-i18n=\"app_title\">"));

    let job_state = tag_with_id(INDEX_HTML, "job-state");
    assert_eq!(attr_value(job_state, "role"), Some("status"));
    assert_eq!(attr_value(job_state, "aria-live"), Some("polite"));
    assert_eq!(attr_value(job_state, "aria-atomic"), Some("true"));

    let toast = tag_with_id(INDEX_HTML, "toast");
    assert_eq!(attr_value(toast, "role"), Some("status"));
    assert_eq!(attr_value(toast, "aria-live"), Some("polite"));
    assert_eq!(attr_value(toast, "aria-atomic"), Some("true"));
    assert_eq!(
        attr_value(tag_with_id(INDEX_HTML, "findings-visible"), "aria-live"),
        Some("polite")
    );

    let pager = tag_with_id(INDEX_HTML, "findings-pager");
    assert_eq!(attr_value(pager, "role"), Some("navigation"));
    assert_eq!(
        attr_value(tag_with_id(INDEX_HTML, "findings-columns"), "role"),
        Some("group")
    );

    for id in ["log", "findings", "artifacts", "batch", "history"] {
        assert_eq!(
            attr_value(tag_with_id(INDEX_HTML, id), "role"),
            Some("region"),
            "#{id} should be a labelled region"
        );
    }
    for class in ["about", "viz-grid"] {
        assert_eq!(
            attr_value(tag_with_class(INDEX_HTML, class), "role"),
            Some("region"),
            ".{class} should be a labelled region"
        );
    }
    for id in ["modal", "packet-modal", "live-modal"] {
        let tag = tag_with_id(INDEX_HTML, id);
        assert_eq!(attr_value(tag, "role"), Some("dialog"), "#{id} role");
        assert_eq!(attr_value(tag, "aria-modal"), Some("true"), "#{id} aria-modal");
        assert!(attr_value(tag, "aria-labelledby").is_some(), "#{id} aria-labelledby");
    }
    for id in ["findings-csv", "download-zip"] {
        let tag = tag_with_id(INDEX_HTML, id);
        assert_eq!(attr_value(tag, "aria-disabled"), Some("true"), "#{id} aria-disabled");
        assert!(attr_value(tag, "href").is_none(), "#{id} must not be focusable while disabled");
    }
    assert_eq!(
        attr_value(tag_with_id(INDEX_HTML, "search-kbd"), "aria-hidden"),
        Some("true")
    );
    assert!(INDEX_HTML.contains("<kbd class=\"btn-kbd\" aria-hidden=\"true\">"));

    for marker in [
        "trapFocus(",
        "syncBackgroundInert",
        "modalReturnFocus",
        "restorePagerFocus",
        "captureFindingsFocus",
        "restoreFindingsFocus",
        "setLinkDisabled",
        "data-pager-action=",
        "scope=\"col\"",
        "node.setAttribute(\"aria-live\", kind === \"error\" ? \"assertive\" : \"polite\")",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing accessibility contract marker {marker}"
        );
    }
    assert!(APP_JS.contains("role=\"group\" aria-label="));
    assert!(STYLE_CSS.contains(".findings-pager:empty"));
}

#[test]
fn css_keeps_focus_styles_reduced_motion_and_five_themes() {
    assert!(STYLE_CSS.contains(":focus-visible"));
    assert!(STYLE_CSS.contains("@media (prefers-reduced-motion: reduce)"));
    assert!(STYLE_CSS.contains(".skip-link"));
    assert!(STYLE_CSS.contains(".sr-only"));
    assert!(STYLE_CSS.contains("html[data-mode=\"light\"]"));
    for key in ["dark", "light", "pink0", "pink1", "pink2blue"] {
        let marker = format!("{key}: {{\n      bg:");
        assert!(
            APP_JS.contains(&marker),
            "THEME_PALETTES is missing theme {key}"
        );
    }
}

#[test]
fn compare_export_controls_i18n_and_modal_a11y_contract() {
    assert!(INDEX_HTML.contains("id=\"history-compare\""));
    assert!(INDEX_HTML.contains("data-i18n=\"compare\""));
    for marker in [
        "openCompareDialog",
        "buildCompareSummary",
        "compareDownloadFilename",
        "downloadCompareExport",
        "copyCompareSummary",
        "downloadBlob",
        "compare-copy",
        "compare-csv",
        "compare-html",
        "compare-markdown",
        "compare-export-btn",
        "compare_copy",
        "compare_csv",
        "compare_html",
        "compare_markdown",
        "compare_copied",
        "compare_copy_failed",
        "compare_csv_downloaded",
        "compare_html_downloaded",
        "compare_markdown_downloaded",
        "compare_download_failed",
        "titleI18n: \"compare_markdown\"",
        "downloadCompareExport(base, target, \"markdown\", button)",
        "format === \"markdown\" || format === \"md\"",
        "button.focus({ preventScroll: true })",
        "compare_base",
        "compare_target",
        "compare_added",
        "compare_removed",
        "compare_common",
        "compare_summary_counts",
        "compare_truncated_note",
        "compare_none",
        "format=${encodeURIComponent(format)}",
        "headers: { \"X-Fnet-Token\": TOKEN }",
        "content-disposition",
        "filename\\*=UTF-8''",
        "link.download = filename",
        "button.disabled = true",
        "button.setAttribute(\"aria-busy\", \"true\")",
        "button.removeAttribute(\"aria-busy\")",
        "button.dataset.i18n = spec.i18n",
        "button.dataset.i18nAriaLabel = spec.ariaLabelI18n",
        "ariaLabelI18n",
        "data.added",
        "data.removed",
        "data.common",
        "hideCancel: true",
        "$$(\"[data-i18n]\")",
        "$$(\"[data-i18n-aria-label]\")",
        "modalReturnFocus",
        "trapFocus(",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing compare export marker {marker}"
        );
    }
    assert!(
        !APP_JS.contains("items.slice(0, 80)"),
        "compare summary should no longer truncate the list to 80 items"
    );
    for marker in [
        ".modal-foot .compare-export-btn",
        ".compare-export-btn[aria-busy=\"true\"]",
        "flex: 1 1 calc(50% - 4px)",
        "min-width: 0",
        "@media (max-width: 560px)",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing compare export marker {marker}"
        );
    }
    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "compare_base",
        "compare_target",
        "compare_added",
        "compare_removed",
        "compare_common",
        "compare_summary_counts",
        "compare_truncated_note",
        "compare_none",
        "compare_copy",
        "compare_csv",
        "compare_html",
        "compare_markdown",
        "compare_copied",
        "compare_copy_failed",
        "compare_csv_downloaded",
        "compare_html_downloaded",
        "compare_markdown_downloaded",
        "compare_download_failed",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    assert!(
        APP_JS.matches("className: \"compare-export-btn\"").count() >= 4,
        "compare modal should expose copy, CSV, HTML and Markdown export buttons"
    );
    assert!(
        APP_JS.contains("const suffix = format === \"markdown\" || format === \"md\" ? \"md\" : format;"),
        "compare markdown downloads should fall back to the .md filename suffix"
    );
}

#[test]
fn compare_swap_filters_i18n_and_responsive_contract() {
    for marker in [
        "let activeCompare = null;",
        "const COMPARE_FILTERS = [",
        "const COMPARE_GROUPS = [",
        "buildCompareSummaryHeader",
        "compareGroupsHtml",
        "syncCompareSwapState",
        "applyCompareFilter",
        "setCompareBusy",
        "renderCompareResult",
        "refreshCompareLanguage",
        "closeCompareDialogState",
        "runCompare",
        "handleCompareSwap",
        "handleCompareSelectChange",
        "id=\"compare-swap\"",
        "compare-swap-btn",
        "compare-swap-row",
        "compare-swap-hint",
        "compare-results",
        "compare-summary-text",
        "compare-filter-bar",
        "compare-filter-btn",
        "compare-groups",
        "compare-group",
        "compare-match-count",
        "compare-empty",
        "data-compare-filter=\"${entry.key}\"",
        "aria-controls=\"compare-groups\"",
        "aria-controls=\"compare-results\"",
        "aria-pressed=\"${entry.key === \"all\" ? \"true\" : \"false\"}\"",
        "button.setAttribute(\"aria-pressed\",",
        "data-i18n=\"compare_swap\"",
        "data-i18n-aria-label=\"compare_swap\"",
        "data-i18n-title=\"compare_swap\"",
        "data-i18n=\"compare_swap_hint\"",
        "data-i18n=\"${entry.i18n}\"",
        "data-i18n=\"${group.labelKey}\"",
        "role=\"status\"",
        "aria-live=\"polite\"",
        "swap.disabled = busy || !valid;",
        "swap.setAttribute(\"aria-busy\", \"true\")",
        "swap.removeAttribute(\"aria-busy\")",
        "swap.focus({ preventScroll: true })",
        "activeCompare.focusField",
        "field.disabled = Boolean(busy);",
        "field.focus({ preventScroll: true })",
        "ctx.filter = \"all\";",
        "activeCompare.filter = \"all\";",
        "applyCompareFilter(\"all\")",
        "refreshCompareLanguage();",
        "closeCompareDialogState();",
        "handleCompareSwap",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing compare UX marker {marker}"
        );
    }
    let swap_fn = slice_between(
        APP_JS,
        "function handleCompareSwap() {",
        "function handleCompareSelectChange() {",
    );
    assert!(swap_fn.contains("baseSel.value = target;"));
    assert!(swap_fn.contains("targetSel.value = base;"));
    assert!(swap_fn.contains("runCompare(target, base,"));
    assert!(swap_fn.contains("if (!base || !target || base === target)"));
    assert!(swap_fn.contains("toast("));
    assert!(swap_fn.contains("syncCompareSwapState();"));
    assert!(
        swap_fn.contains("swap.disabled || ctx.busy"),
        "swap should ignore clicks while a compare request is in flight"
    );
    let run_fn = slice_between(
        APP_JS,
        "async function runCompare(base, target, options = {}) {",
        "function handleCompareSwap() {",
    );
    assert!(run_fn.contains("setCompareBusy(true);"));
    assert!(run_fn.contains("setCompareBusy(false);"));
    assert!(run_fn.contains("ctx.closed || seq !== ctx.requestSeq"));
    assert!(run_fn.contains("ctx.filter = \"all\";"));
    assert!(run_fn.contains("options.restoreFocus"));
    assert!(run_fn.contains("swap.focus({ preventScroll: true })"));
    let filter_fn = slice_between(
        APP_JS,
        "function applyCompareFilter(filter) {",
        "function setCompareBusy(",
    );
    assert!(filter_fn.contains("button.setAttribute(\"aria-pressed\","));
    assert!(filter_fn.contains("section.hidden = next !== \"all\""));
    assert!(filter_fn.contains("compare_match_count"));
    assert!(filter_fn.contains("empty.hidden = shown > 0;"));
    assert!(
        !filter_fn.contains("api(") && !filter_fn.contains("fetch("),
        "client-side compare filtering must not issue a backend request"
    );
    let open_fn = slice_between(
        APP_JS,
        "async function openCompareDialog() {",
        "async function openRulesDialog() {",
    );
    assert!(open_fn.contains("let jobs = state.history || [];"));
    assert!(open_fn.contains("compare-swap"));
    assert!(open_fn.contains("compare-filter-btn"));
    assert!(open_fn.contains("compare-export-btn"));
    let close_fn = slice_between(
        APP_JS,
        "function closeCompareDialogState() {",
        "async function runCompare(",
    );
    assert!(close_fn.contains("activeCompare.closed = true;"));
    assert!(close_fn.contains("activeCompare.requestSeq += 1;"));
    assert!(close_fn.contains("activeCompare.filter = \"all\";"));
    assert!(close_fn.contains("ok.disabled = false;"));
    assert!(close_fn.contains("swap.removeAttribute(\"aria-busy\")"));
    assert!(close_fn.contains("results.removeAttribute(\"aria-busy\")"));
    assert!(
        APP_JS.matches("closeCompareDialogState();").count() >= 2,
        "modal open/close should both reset the compare dialog state"
    );
    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "compare_title",
        "compare_result_title",
        "compare_swap",
        "compare_swap_hint",
        "compare_filter_label",
        "compare_filter_all",
        "compare_filter_added",
        "compare_filter_removed",
        "compare_filter_common",
        "compare_match_count",
        "compare_empty_all",
        "compare_empty_added",
        "compare_empty_removed",
        "compare_empty_common",
        "compare_summary_label",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    assert!(zh_section.contains("compare_swap: \"互换基准/目标\""));
    assert!(en_section.contains("compare_swap: \"Swap baseline/target\""));
    assert!(zh_section.contains("compare_filter_all: \"全部\""));
    assert!(zh_section.contains("compare_filter_added: \"仅新增\""));
    assert!(zh_section.contains("compare_filter_removed: \"仅消失\""));
    assert!(zh_section.contains("compare_filter_common: \"共有\""));
    assert!(en_section.contains("compare_filter_all: \"All\""));
    assert!(en_section.contains("compare_filter_added: \"Added only\""));
    assert!(en_section.contains("compare_filter_removed: \"Removed only\""));
    assert!(en_section.contains("compare_filter_common: \"Common\""));
    for marker in [
        ".compare-swap-row",
        ".compare-swap-btn",
        ".compare-swap-btn[aria-busy=\"true\"]",
        ".compare-swap-hint",
        ".compare-results",
        ".compare-filter-bar",
        "button.ghost.compare-filter-btn",
        "button.ghost.compare-filter-btn[aria-pressed=\"true\"]",
        "button.ghost.compare-filter-btn:focus-visible",
        "button.ghost.compare-swap-btn:focus-visible",
        ".compare-group",
        ".compare-group[data-compare-group=\"added\"]",
        ".compare-group[data-compare-group=\"removed\"]",
        ".compare-item",
        ".compare-kind",
        ".compare-empty",
        ".compare-results[hidden]",
        ".compare-export-btn[hidden]",
        "var(--accent2)",
        "var(--danger)",
        "var(--line-soft)",
        "flex: 1 1 calc(50% - 4px)",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing compare UX marker {marker}"
        );
    }
    assert!(STYLE_CSS.contains(
        "  .compare-swap-row { flex-direction: column; align-items: stretch; }"
    ));
    assert!(STYLE_CSS.contains(
        "  .compare-swap-btn { width: 100%; min-height: 34px; height: auto; }"
    ));
    assert!(STYLE_CSS.contains(
        "  button.ghost.compare-filter-btn {\n    flex: 1 1 calc(50% - 4px);"
    ));
    assert!(STYLE_CSS.contains("  .compare-item { flex-wrap: wrap; }"));
}

#[test]
fn timeline_keyboard_drilldown_aria_and_i18n_contract() {
    let live = tag_with_id(INDEX_HTML, "viz-timeline-live");
    assert_eq!(attr_value(live, "role"), Some("status"));
    assert_eq!(attr_value(live, "aria-live"), Some("polite"));
    assert_eq!(attr_value(live, "aria-atomic"), Some("true"));
    assert_eq!(attr_value(live, "class"), Some("sr-only"));

    let hint = tag_with_class(INDEX_HTML, "muted small viz-hint");
    assert_eq!(attr_value(hint, "data-i18n"), Some("viz_hint"));
    assert!(
        INDEX_HTML.contains("data-i18n=\"viz_hint\">时间线支持滚轮缩放与拖拽框选；键盘可用左右方向键选择时间桶"),
        "viz-hint static text should describe the keyboard controls"
    );
    assert!(INDEX_HTML.contains("Enter/空格打开该桶数据包"));
    assert!(INDEX_HTML.contains("Shift+方向键选择"));

    for marker in [
        "function timelineBucketLabel(",
        "function syncTimelineActive(",
        "function setTimelineActive(",
        "state.viz.active",
        "role=\"listbox\" aria-orientation=\"horizontal\" tabindex=\"0\"",
        "aria-activedescendant",
        "aria-activedescendant=\"tl-bucket-${active}\"",
        "svg.setAttribute(\"aria-activedescendant\", `tl-bucket-${active}`)",
        "role=\"option\" aria-selected=",
        "id=\"tl-bucket-${bucketIndex}\"",
        "aria-label=\"${esc(label)}\"",
        "aria-hidden=\"true\"></line>",
        "aria-hidden=\"true\">${stampLabel(stamp)}</text>",
        "svg.addEventListener(\"focus\"",
        "event.key === \"ArrowLeft\" || event.key === \"ArrowRight\"",
        "event.shiftKey",
        "event.key === \"Enter\" || event.key === \" \" || event.key === \"Spacebar\"",
        "openTimelineBucket(Number(point.time), Number(point.time) + duration)",
        "svg.focus({ preventScroll: true })",
        "setTimelineActive(index)",
        "viz-timeline-live",
        "viz-timeline-active",
        "tl-foot",
        "tl-active-info",
        "state.viz.active = null;",
        "state.viz.active = Math.max(start, Math.min(end, state.viz.active));",
        "t(\"viz_timeline_bucket_hint\")",
        "t(\"viz_timeline_live\")",
        "t(\"viz_timeline_zoom\")",
        "t(\"viz_timeline_keyboard\")",
        "方向键选择时间桶，Enter/空格下钻",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing timeline keyboard marker {marker}"
        );
    }
    assert!(
        !APP_JS.contains("role=\"img\" tabindex=\"0\""),
        "timeline SVG should no longer use role=img"
    );
    for marker in [
        ".tl-bar.active",
        "stroke: var(--text)",
        ".tl-foot",
        ".tl-foot > span",
        ".tl-active-info",
        "overflow-wrap: anywhere",
        ".viz-hint { padding: 0 2px 8px; overflow-wrap: anywhere; }",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing timeline keyboard marker {marker}"
        );
    }

    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "viz_hint",
        "viz_timeline_zoom",
        "viz_timeline_keyboard",
        "viz_timeline_bucket",
        "viz_timeline_bucket_hint",
        "viz_timeline_live",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    assert!(
        zh_section.contains("第 {index}/{total} 个时间桶：{time}s，{frames} {unit}，{bytes}"),
        "zh bucket aria template must include time, frames and bytes"
    );
    assert!(
        en_section.contains("Bucket {index}/{total}: {time}s, {frames} {unit}, {bytes}"),
        "en bucket aria template must include time, frames and bytes"
    );
    assert!(
        zh_section.contains("Enter/空格打开该桶数据包")
            && en_section.contains("Enter/Space to open its packets"),
        "both viz_hint translations must mention Enter/Space drill-down"
    );
    assert!(
        zh_section.contains("时间线：滚轮缩放，拖拽框选，双击重置；方向键选择时间桶")
            && en_section.contains("Timeline: scroll to zoom, drag to select, double-click to reset; arrows select a bucket"),
        "both shortcuts_body translations must mention timeline keyboard navigation"
    );
}

#[test]
fn history_search_filter_sort_i18n_and_a11y_contract() {
    for id in [
        "history-toolbar",
        "history-search",
        "history-search-clear",
        "history-feature",
        "history-status",
        "history-sort",
        "history-clear",
        "history-visible",
    ] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "index.html is missing #{id}"
        );
    }

    let toolbar = tag_with_id(INDEX_HTML, "history-toolbar");
    assert_eq!(attr_value(toolbar, "role"), Some("search"));
    assert_eq!(attr_value(toolbar, "aria-label"), Some("搜索与筛选历史任务"));
    assert_eq!(
        attr_value(toolbar, "data-i18n-aria-label"),
        Some("history_toolbar_label")
    );

    let search = tag_with_id(INDEX_HTML, "history-search");
    assert_eq!(attr_value(search, "type"), Some("text"));
    assert_eq!(
        attr_value(search, "placeholder"),
        Some("搜索任务名 / ID / 功能 / 参数")
    );
    assert_eq!(
        attr_value(search, "data-i18n-placeholder"),
        Some("history_search_ph")
    );
    assert_eq!(
        attr_value(search, "data-i18n-aria-label"),
        Some("history_search_label")
    );

    let search_clear = tag_with_id(INDEX_HTML, "history-search-clear");
    assert_eq!(attr_value(search_clear, "type"), Some("button"));
    assert_eq!(
        attr_value(search_clear, "data-i18n-aria-label"),
        Some("history_search_clear")
    );
    assert_eq!(
        attr_value(search_clear, "data-i18n-title"),
        Some("history_search_clear")
    );

    for (id, key) in [
        ("history-feature", "history_filter_feature_label"),
        ("history-status", "history_filter_status_label"),
        ("history-sort", "history_sort_label"),
    ] {
        let tag = tag_with_id(INDEX_HTML, id);
        assert!(
            tag.starts_with("<select"),
            "#{id} should be a native select element"
        );
        assert_eq!(
            attr_value(tag, "data-i18n-aria-label"),
            Some(key),
            "#{id} should translate its aria-label with key {key}"
        );
    }

    let sort_start = INDEX_HTML
        .find("id=\"history-sort\"")
        .expect("missing #history-sort");
    let sort_end = INDEX_HTML[sort_start..]
        .find("</select>")
        .expect("unterminated #history-sort")
        + sort_start;
    let sort_html = &INDEX_HTML[sort_start..sort_end];
    for (value, key) in [
        ("newest", "history_sort_newest"),
        ("oldest", "history_sort_oldest"),
        ("name", "history_sort_name"),
        ("findings", "history_sort_findings"),
    ] {
        assert!(
            sort_html.contains(&format!("value=\"{value}\"")),
            "#history-sort is missing option value={value}"
        );
        assert!(
            sort_html.contains(&format!("data-i18n=\"{key}\"")),
            "#history-sort option {value} should use i18n key {key}"
        );
    }
    assert!(
        sort_html.contains("value=\"newest\" selected"),
        "#history-sort should default to newest first"
    );

    let visible = tag_with_id(INDEX_HTML, "history-visible");
    assert_eq!(attr_value(visible, "aria-live"), Some("polite"));
    assert_eq!(attr_value(visible, "aria-atomic"), Some("true"));
    assert_eq!(
        attr_value(visible, "data-i18n"),
        Some("history_count")
    );

    let clear_filters = tag_with_id(INDEX_HTML, "history-clear");
    assert_eq!(attr_value(clear_filters, "type"), Some("button"));
    assert_eq!(
        attr_value(clear_filters, "data-i18n"),
        Some("history_clear_filters")
    );

    for marker in [
        "function historySearchText(",
        "function historyFeatureKeys(",
        "function historyFeatureChoices(",
        "function historyStatusChoices(",
        "function historyFiltersActive(",
        "function filteredHistoryJobs(",
        "function syncHistorySelect(",
        "function clearHistorySearch(",
        "function clearHistoryFilters(",
        "state.historyQuery",
        "state.historyFeature",
        "state.historyStatus",
        "state.historySort",
        "historyOptionCache",
        "feature.handler",
        "job.params",
        "findings_count",
        "a.index - b.index",
        "mode === \"oldest\"",
        "mode === \"name\"",
        "mode === \"findings\"",
        "history_count",
        "history_no_match_title",
        "history_no_match_hint",
        "history_clear_filters",
        "data-history-clear",
        "history-empty-clear",
        "\"#history-search\"",
        "\"#history-search-clear\"",
        "\"#history-feature\"",
        "\"#history-status\"",
        "\"#history-sort\"",
        "\"#history-clear\"",
        "event.key !== \"Escape\"",
        "clearHistorySearch(true)",
        "clearHistoryFilters(true)",
        "searchClear.classList.toggle(\"hidden\"",
        "setText(\"#history-visible\"",
        "historyFeatureTitles(job)",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing history search/filter marker {marker}"
        );
    }
    assert!(
        APP_JS.contains("openCompareDialog") && APP_JS.contains("let jobs = state.history || [];"),
        "compare dialog should still read the unfiltered history list"
    );

    for marker in [
        ".history-toolbar",
        ".history-toolbar .search-field",
        ".history-toolbar select",
        ".history-toolbar button.small",
        ".history-toolbar .toolbar-hint",
        ".history-search-clear",
        ".history-search-clear:focus-visible",
        ".history-empty-clear",
        ".history-toolbar .search-field { flex-basis: 100%; }",
        ".history-toolbar select { flex: 1 1 40%; }",
        ".history-toolbar button.small { flex: 1 1 auto; }",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing history toolbar marker {marker}"
        );
    }

    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "history_search_ph",
        "history_search_label",
        "history_search_clear",
        "history_toolbar_label",
        "history_filter_feature_label",
        "history_filter_feature_all",
        "history_filter_status_label",
        "history_filter_status_all",
        "history_sort_label",
        "history_sort_newest",
        "history_sort_oldest",
        "history_sort_name",
        "history_sort_findings",
        "history_count",
        "history_no_match_title",
        "history_no_match_hint",
        "history_clear_filters",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    assert!(
        zh_section.contains("显示 {shown} / {total} 条"),
        "zh history_count template must show matched / total"
    );
    assert!(
        en_section.contains("Showing {shown} / {total}"),
        "en history_count template must show matched / total"
    );
    assert!(
        zh_section.contains("搜索任务名 / ID / 功能 / 参数")
            && en_section.contains("Search job name / ID / feature / params"),
        "search placeholder should mention job name, ID, feature and params in both languages"
    );
}

#[test]
fn findings_json_export_and_timeline_csv_contract() {
    for (id, key) in [
        ("findings-json", "export_json"),
        ("viz-export-csv", "viz_export_csv"),
    ] {
        let tag = tag_with_id(INDEX_HTML, id);
        assert_eq!(attr_value(tag, "type"), Some("button"), "#{id} type");
        assert_eq!(attr_value(tag, "data-i18n"), Some(key), "#{id} data-i18n");
        assert!(
            tag.contains(" disabled"),
            "#{id} should start disabled until data is loaded"
        );
        assert!(attr_value(tag, "aria-label").is_some(), "#{id} aria-label");
        assert!(attr_value(tag, "title").is_some(), "#{id} title");
        assert!(
            attr_value(tag, "data-i18n-aria-label").is_some(),
            "#{id} should translate aria-label"
        );
        assert!(
            attr_value(tag, "data-i18n-title").is_some(),
            "#{id} should translate title"
        );
    }
    let findings_json = tag_with_id(INDEX_HTML, "findings-json");
    assert_eq!(
        attr_value(findings_json, "data-i18n-aria-label"),
        Some("export_json")
    );
    assert_eq!(attr_value(findings_json, "data-i18n-title"), Some("export_json"));
    let timeline_csv = tag_with_id(INDEX_HTML, "viz-export-csv");
    assert_eq!(
        attr_value(timeline_csv, "data-i18n-aria-label"),
        Some("viz_export_csv_title")
    );
    assert_eq!(
        attr_value(timeline_csv, "data-i18n-title"),
        Some("viz_export_csv_title")
    );
    assert!(
        INDEX_HTML.find("id=\"findings-json\"").unwrap()
            > INDEX_HTML.find("id=\"findings-csv\"").unwrap(),
        "findings JSON button should sit next to the CSV export"
    );
    assert!(
        INDEX_HTML.find("id=\"viz-export-csv\"").unwrap()
            > INDEX_HTML.find("id=\"viz-export-png\"").unwrap(),
        "timeline CSV button should sit next to the SVG/PNG exports"
    );

    for marker in [
        "async function downloadFindingsJson(button)",
        "/api/findings?job=${encodeURIComponent(job)}&format=json",
        "\"X-Fnet-Token\": TOKEN",
        "fnet-findings-${exportFileTag(job)}.json",
        "findings_json_downloaded",
        "findings_json_failed",
        "button.disabled = true",
        "button.setAttribute(\"aria-busy\", \"true\")",
        "button.removeAttribute(\"aria-busy\")",
        "button.disabled = !state.findingsJob",
        "const restoreFocus = !!button && document.activeElement === button",
        "button.focus({ preventScroll: true })",
        "if (jobId && !state.viz.log)",
        "downloadBlob(`fnet-findings-",
        "findingsJson.addEventListener(\"click\"",
        "function csvCell(value)",
        "function csvSeconds(value)",
        "function buildTimelineCsv(data)",
        "function downloadTimelineCsv()",
        "[\"index\", \"time\", \"elapsed_seconds\", \"frames\", \"bytes\", \"kind\"]",
        "data && data.kind === \"log\" ? \"log\" : \"pcap\"",
        "text.replace(/\"/g, '\"\"')",
        "join(\"\\r\\n\") + \"\\r\\n\"",
        "fnet-timeline-${exportFileTag(packetJob())}.csv",
        "text/csv;charset=utf-8",
        "viz_export_csv_downloaded",
        "viz_export_csv_empty",
        "csvButton.disabled = all.length === 0",
        "$(\"#viz-export-csv\").addEventListener(\"click\", downloadTimelineCsv)",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing findings/timeline export marker {marker}"
        );
    }
    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "export_json",
        "findings_json_downloaded",
        "findings_json_failed",
        "viz_export_csv",
        "viz_export_csv_title",
        "viz_export_csv_downloaded",
        "viz_export_csv_failed",
        "viz_export_csv_empty",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    assert!(
        zh_section.contains("export_json: \"下载 JSON\"")
            && en_section.contains("export_json: \"Download JSON\""),
        "findings JSON button label must be translated in both languages"
    );
    assert!(
        zh_section.contains("viz_export_csv: \"导出 CSV\"")
            && en_section.contains("viz_export_csv: \"Export CSV\""),
        "timeline CSV button label must be translated in both languages"
    );
}

#[test]
fn history_report_modal_copy_and_download_contract() {
    for marker in [
        "async function viewHistory(",
        "const modalText = ",
        "extraButtons: [",
        "id: \"report-copy\"",
        "id: \"report-html\"",
        "id: \"report-markdown\"",
        "i18n: \"report_copy\"",
        "i18n: \"report_download_html\"",
        "i18n: \"report_download_markdown\"",
        "ariaLabelI18n: \"report_copy\"",
        "titleI18n: \"report_copy\"",
        "className: \"modal-export-btn\"",
        "onClick: () => copyReportText(modalText)",
        "onClick: (button) => downloadReport(jobId, \"html\", button)",
        "onClick: (button) => downloadReport(jobId, \"markdown\", button)",
        "async function downloadReport(jobId, format, button)",
        "reportUrl(jobId, format)",
        "reportDownloadFilename(",
        "dispositionFilename(",
        "content-disposition",
        "downloadBlob(filename, blob)",
        "report_download_failed",
        "report_html_downloaded",
        "report_markdown_downloaded",
        "async function copyReportText(text)",
        "navigator.clipboard.writeText(text)",
        "report_copied",
        "report_copy_failed",
        "hideCancel: true",
        "modalReturnFocus",
        "trapFocus(",
        "button.dataset.i18nTitle",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing report modal export marker {marker}"
        );
    }
    assert!(APP_JS.contains("function compareDownloadFilename("));
    assert!(
        APP_JS.contains("return dispositionFilename(header, `fnet-compare-"),
        "compare export should reuse the shared Content-Disposition parser"
    );
    for marker in [
        ".modal-foot .modal-export-btn",
        ".modal-export-btn[aria-busy=\"true\"]",
        "flex: 1 1 calc(50% - 4px)",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing report modal export marker {marker}"
        );
    }
    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "report_copy",
        "report_copied",
        "report_copy_failed",
        "report_copy_empty",
        "report_download_html",
        "report_download_markdown",
        "report_html_downloaded",
        "report_markdown_downloaded",
        "report_download_failed",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
}

#[test]
fn text_tools_dom_and_existing_decode_controls_contract() {
    for id in [
        "tab-text",
        "decode-btn",
        "copy-decode",
        "decode-input",
        "decode-output",
        "text-utility",
        "text-tool-tabs",
        "text-tool-ops",
        "text-tool-run",
        "text-tool-input",
        "text-tool-output",
        "text-tool-copy",
        "text-tool-swap",
        "text-tool-clear",
        "text-tool-hint",
        "text-tool-status",
    ] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "index.html is missing #{id}"
        );
    }

    let tabs = tag_with_id(INDEX_HTML, "text-tool-tabs");
    assert_eq!(attr_value(tabs, "role"), Some("group"));
    assert_eq!(
        attr_value(tabs, "data-i18n-aria-label"),
        Some("text_tool_tabs_label")
    );
    for tool in ["base64", "url", "hex", "rot13", "json", "sha1", "sha256", "jwt"] {
        let id = format!("text-tool-tab-{tool}");
        let tag = tag_with_id(INDEX_HTML, &id);
        assert_eq!(attr_value(tag, "type"), Some("button"), "#{id} type");
        assert_eq!(
            attr_value(tag, "data-text-tool"),
            Some(tool),
            "#{id} data-text-tool"
        );
        assert!(
            attr_value(tag, "aria-pressed").is_some(),
            "#{id} should expose aria-pressed"
        );
        let key = format!("text_tool_{tool}");
        assert_eq!(
            attr_value(tag, "data-i18n"),
            Some(key.as_str()),
            "#{id} should translate its label with {key}"
        );
    }
    assert_eq!(
        attr_value(tag_with_id(INDEX_HTML, "text-tool-tab-base64"), "aria-pressed"),
        Some("true"),
        "Base64 should be the default text tool"
    );

    let ops = tag_with_id(INDEX_HTML, "text-tool-ops");
    assert_eq!(attr_value(ops, "role"), Some("group"));
    assert_eq!(
        attr_value(ops, "data-i18n-aria-label"),
        Some("text_tool_ops_label")
    );
    for op in ["encode", "decode", "format", "minify"] {
        let tag = html_tags(INDEX_HTML)
            .into_iter()
            .find(|tag| attr_value(tag, "data-text-op") == Some(op))
            .unwrap_or_else(|| panic!("missing text-tool op button {op}"));
        assert_eq!(attr_value(tag, "type"), Some("button"), "op {op} type");
        assert!(
            attr_value(tag, "aria-pressed").is_some(),
            "op {op} should expose aria-pressed"
        );
        assert!(
            attr_value(tag, "data-i18n").is_some(),
            "op {op} should translate its label"
        );
    }

    let utility = tag_with_id(INDEX_HTML, "text-utility");
    assert_eq!(attr_value(utility, "role"), Some("region"));
    assert_eq!(
        attr_value(utility, "data-i18n-aria-label"),
        Some("text_utility_label")
    );

    for (id, key) in [
        ("text-tool-input", "text_tool_input_label"),
        ("text-tool-output", "text_tool_output_label"),
    ] {
        let tag = tag_with_id(INDEX_HTML, id);
        assert!(tag.starts_with("<textarea"), "#{id} should be a textarea");
        assert_eq!(
            attr_value(tag, "data-i18n-aria-label"),
            Some(key),
            "#{id} aria-label should be translated with {key}"
        );
        assert!(
            attr_value(tag, "data-i18n-placeholder").is_some(),
            "#{id} placeholder should have an i18n hook"
        );
    }
    let output = tag_with_id(INDEX_HTML, "text-tool-output");
    assert!(
        output.contains(" readonly"),
        "#text-tool-output must be readonly"
    );
    assert_eq!(
        attr_value(output, "aria-describedby"),
        Some("text-tool-hint")
    );

    let copy = tag_with_id(INDEX_HTML, "text-tool-copy");
    let swap = tag_with_id(INDEX_HTML, "text-tool-swap");
    assert!(
        copy.contains(" disabled"),
        "#text-tool-copy should start disabled until a result exists"
    );
    assert!(
        swap.contains(" disabled"),
        "#text-tool-swap should start disabled until a result exists"
    );
    assert_eq!(attr_value(copy, "type"), Some("button"));
    assert_eq!(attr_value(swap, "type"), Some("button"));
    assert_eq!(
        attr_value(tag_with_id(INDEX_HTML, "text-tool-clear"), "type"),
        Some("button")
    );
    let run = tag_with_id(INDEX_HTML, "text-tool-run");
    assert_eq!(attr_value(run, "type"), Some("button"));
    assert_eq!(
        attr_value(run, "data-i18n"),
        Some("text_tool_action_encode")
    );
    let status = tag_with_id(INDEX_HTML, "text-tool-status");
    assert_eq!(attr_value(status, "role"), Some("status"));
    assert_eq!(attr_value(status, "aria-live"), Some("polite"));
    assert_eq!(attr_value(status, "aria-atomic"), Some("true"));

    // The original one-click decode tool stays in place above the utility card.
    assert_eq!(
        attr_value(tag_with_id(INDEX_HTML, "decode-btn"), "data-i18n"),
        Some("decode_run")
    );
    assert_eq!(
        attr_value(tag_with_id(INDEX_HTML, "copy-decode"), "data-i18n"),
        Some("decode_copy")
    );
    assert_eq!(
        attr_value(tag_with_id(INDEX_HTML, "decode-input"), "data-i18n-aria-label"),
        Some("decode_input_label")
    );
    let decode_start = INDEX_HTML
        .find("id=\"decode-output\"")
        .expect("missing #decode-output");
    assert!(
        INDEX_HTML[decode_start..].contains("data-i18n=\"decode_output_empty\""),
        "#decode-output initial empty text should stay localized"
    );
}

#[test]
fn text_tools_js_encoding_hash_and_ui_contract() {
    for marker in [
        "const TEXT_TOOLS = [\"base64\", \"url\", \"hex\", \"rot13\", \"json\", \"sha1\", \"sha256\", \"jwt\"];",
        "const TEXT_TOOL_OPS = {",
        "class TextToolError extends Error {",
        "function formatMessage(key, params = {}) {",
        "function textToolErrorMessage(error) {",
        "function utf8Encode(text) {",
        "function utf8Decode(bytes, errorKey) {",
        "new TextEncoder()",
        "new TextDecoder(\"utf-8\", { fatal: true })",
        "function base64Encode(text) {",
        "function base64Decode(text) {",
        "raw + \"=\".repeat(4 - (raw.length % 4))",
        "function urlEncode(text) {",
        "function urlDecode(text) {",
        "encodeURIComponent(String(text))",
        "decodeURIComponent(value)",
        "text_tool_err_url_percent",
        "function hexEncode(text) {",
        "function hexDecode(text) {",
        "token.replace(/^0[xX]/, \"\")",
        "text_tool_err_hex_odd",
        "function rot13(text) {",
        "base + ((code - base + 13) % 26)",
        "function scanJsonError(text) {",
        "function jsonParseError(text, error) {",
        "function jsonTransform(text, op) {",
        "JSON.stringify(value, null, 2)",
        "JSON.stringify(value)",
        "text_tool_err_json",
        "async function hashText(text, algorithm) {",
        "subtle.digest(algorithm, utf8Encode(text))",
        "text_tool_err_hash_unavailable",
        "text_tool_err_hash_failed",
        "function renderTextToolOutput() {",
        "function syncTextToolUI() {",
        "function setTextToolBusy(busy) {",
        "function selectTextTool(tool) {",
        "function selectTextToolOp(op) {",
        "async function runTextTool() {",
        "function swapTextTool() {",
        "async function copyTextTool() {",
        "function clearTextTool() {",
        "function bindTextTools() {",
        "bindTextTools();",
        "syncTextToolUI();",
        "navigator.clipboard.writeText(state.textToolResult)",
        "run.disabled = !!state.textToolBusy",
        "run.setAttribute(\"aria-busy\", \"true\")",
        "run.removeAttribute(\"aria-busy\")",
        "out.dataset.state = \"error\"",
        "out.dataset.state = \"ok\"",
        "event.stopPropagation();",
        "text_tool_copy_empty",
        "text_tool_copied",
        "text_tool_copy_failed",
        // Existing decode tool and the finding modal decode panel stay intact.
        "async function runDecode() {",
        "/api/decode",
        "function decodePanelHtml(hits) {",
        "async function runFindingDecode(index) {",
        "async function copyFindingDecode(index) {",
        "handleDecodeAction(button)",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing text tool marker {marker}"
        );
    }
}

#[test]
fn text_tools_i18n_keys_are_paired_and_cover_errors() {
    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "text_utility_title",
        "text_utility_label",
        "text_tool_tabs_label",
        "text_tool_ops_label",
        "text_tool_base64",
        "text_tool_url",
        "text_tool_hex",
        "text_tool_rot13",
        "text_tool_json",
        "text_tool_sha1",
        "text_tool_sha256",
        "text_tool_op_encode",
        "text_tool_op_decode",
        "text_tool_op_format",
        "text_tool_op_minify",
        "text_tool_action_encode",
        "text_tool_action_decode",
        "text_tool_action_format",
        "text_tool_action_minify",
        "text_tool_action_rot13",
        "text_tool_action_hash",
        "text_tool_running",
        "text_tool_input_label",
        "text_tool_input_ph",
        "text_tool_output_label",
        "text_tool_output_ph",
        "text_tool_copy",
        "text_tool_swap",
        "text_tool_clear",
        "text_tool_copied",
        "text_tool_copy_failed",
        "text_tool_copy_empty",
        "text_tool_done",
        "text_tool_hint_base64",
        "text_tool_hint_url",
        "text_tool_hint_hex",
        "text_tool_hint_rot13",
        "text_tool_hint_json",
        "text_tool_hint_sha1",
        "text_tool_hint_sha256",
        "text_tool_err_empty",
        "text_tool_err_generic",
        "text_tool_err_base64_chars",
        "text_tool_err_base64_padding",
        "text_tool_err_base64_length",
        "text_tool_err_base64_utf8",
        "text_tool_err_url_percent",
        "text_tool_err_url_utf8",
        "text_tool_err_url_encode",
        "text_tool_err_hex_empty",
        "text_tool_err_hex_chars",
        "text_tool_err_hex_odd",
        "text_tool_err_hex_utf8",
        "text_tool_err_json",
        "text_tool_json_err_end",
        "text_tool_json_err_unexpected",
        "text_tool_json_err_prop_name",
        "text_tool_json_err_colon",
        "text_tool_json_err_comma_obj",
        "text_tool_json_err_comma_arr",
        "text_tool_json_err_string",
        "text_tool_json_err_escape",
        "text_tool_json_err_control",
        "text_tool_json_err_number",
        "text_tool_json_err_trailing",
        "text_tool_json_err_generic",
        "text_tool_err_hash_unavailable",
        "text_tool_err_hash_failed",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    assert!(
        zh_section.contains("text_tool_hint_rot13: \"ROT13 为对称替换，仅处理 ASCII 字母 A–Z / a–z，其他字符原样保留。\"")
            && en_section.contains("text_tool_hint_rot13: \"ROT13 is symmetric and only shifts ASCII letters A–Z / a–z; other characters are left unchanged.\""),
        "ROT13 hint must explain the ASCII-only scope in both languages"
    );
    assert!(
        zh_section.contains("text_tool_hint_url: \"编码使用 encodeURIComponent（空格编码为 %20）；解码遇到非法百分号会报错，+ 不会转为空格。\"")
            && en_section.contains("text_tool_hint_url: \"Encoding uses encodeURIComponent (spaces become %20); decoding rejects invalid percent escapes and leaves + as-is.\""),
        "URL hint must explain percent errors and + handling in both languages"
    );
    assert!(
        zh_section.contains("text_tool_hint_hex: \"编码输出连续小写十六进制；解码忽略空白、逗号、冒号与 0x 前缀。\"")
            && en_section.contains("text_tool_hint_hex: \"Encoding emits contiguous lowercase hex; decoding ignores whitespace, commas, colons and 0x prefixes.\""),
        "Hex hint must document tolerance rules in both languages"
    );
    assert!(
        zh_section.contains("text_tool_err_json: \"JSON 解析失败：{reason}（第 {line} 行第 {column} 列，位置 {index}）\"")
            && en_section.contains("text_tool_err_json: \"JSON parse failed: {reason} (line {line}, column {column}, position {index})\""),
        "JSON error must include reason and position in both languages"
    );
    assert!(
        zh_section.contains("text_tool_err_hash_unavailable: \"当前环境不支持 Web Crypto，无法计算哈希（需在 HTTPS 或 localhost 下使用）\"")
            && en_section.contains("text_tool_err_hash_unavailable: \"Web Crypto is unavailable, so hashing cannot run (requires HTTPS or localhost)\""),
        "hash unavailable hint must exist in both languages"
    );
    assert!(
        zh_section.contains("text_tool_err_base64_chars: \"Base64 解码失败：")
            && en_section.contains("text_tool_err_base64_chars: \"Base64 decode failed: "),
        "base64 invalid input error must be localized"
    );
}

#[test]
fn text_tools_css_layout_focus_and_mobile_contract() {
    for marker in [
        "#tab-text { overflow-y: auto; gap: 10px; }",
        ".text-tools { display: flex; flex-direction: column; min-height: 0; flex: 1 0 auto; }",
        ".text-utility {",
        "flex: 0 0 auto;",
        ".text-tool-tabs, .text-tool-ops {",
        "flex-wrap: wrap;",
        "min-width: 0;",
        ".text-tool-ops[hidden], .text-tool-op[hidden] { display: none !important; }",
        "button.ghost.text-tool-tab, button.ghost.text-tool-op {",
        "button.ghost.text-tool-tab[aria-pressed=\"true\"],",
        "button.ghost.text-tool-op[aria-pressed=\"true\"] {",
        ".text-tool-controls {",
        ".text-tool-input, .text-tool-output {",
        "width: 100%;",
        ".text-tool-output[data-state=\"error\"] {",
        ".text-tool-output-head {",
        ".text-tool-hint { margin: 0; line-height: 1.6; overflow-wrap: anywhere; }",
        "button.ghost:disabled:hover {",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing text tool marker {marker}"
        );
    }
    let mobile_start = STYLE_CSS
        .find("@media (max-width: 560px)")
        .expect("missing mobile breakpoint");
    let mobile_end = STYLE_CSS[mobile_start..]
        .find("@media (prefers-reduced-motion: reduce)")
        .expect("missing reduced motion breakpoint")
        + mobile_start;
    let mobile = &STYLE_CSS[mobile_start..mobile_end];
    for marker in [
        ".text-utility { padding: 10px; }",
        ".text-tool-tabs { flex-wrap: wrap; }",
        "button.ghost.text-tool-tab { flex: 1 1 calc(25% - 4px); min-width: 0; padding-inline: 6px; }",
        "button.ghost.text-tool-op { flex: 1 1 auto; }",
        ".text-tool-controls > .primary { flex: 1 1 100%; }",
        ".text-tool-input, .text-tool-output { min-height: 84px; }",
    ] {
        assert!(
            mobile.contains(marker),
            "style.css mobile breakpoint is missing text tool marker {marker}"
        );
    }
    assert!(STYLE_CSS.contains("button:focus-visible"));
    assert!(STYLE_CSS.contains("textarea:focus-visible"));
}

#[test]
fn jwt_text_tool_dom_tab_and_controls_contract() {
    let tab = tag_with_id(INDEX_HTML, "text-tool-tab-jwt");
    assert!(
        tab.starts_with("<button"),
        "#text-tool-tab-jwt should be a button"
    );
    assert_eq!(attr_value(tab, "type"), Some("button"));
    assert_eq!(
        attr_value(tab, "class"),
        Some("ghost small text-tool-tab"),
        "JWT tab should reuse the text-tool-tab styling"
    );
    assert_eq!(attr_value(tab, "data-text-tool"), Some("jwt"));
    assert_eq!(attr_value(tab, "aria-pressed"), Some("false"));
    assert_eq!(attr_value(tab, "data-i18n"), Some("text_tool_jwt"));
    assert_eq!(
        attr_value(tab, "aria-label"),
        Some("JWT 解码工具"),
        "JWT tab should expose a descriptive Chinese aria-label"
    );
    assert_eq!(
        attr_value(tab, "data-i18n-aria-label"),
        Some("text_tool_jwt_aria")
    );
    assert_eq!(
        attr_value(tab, "title"),
        Some("JWT 解码工具"),
        "JWT tab should expose a descriptive Chinese title"
    );
    assert_eq!(
        attr_value(tab, "data-i18n-title"),
        Some("text_tool_jwt_aria")
    );
    assert_eq!(
        attr_value(tab, "aria-describedby"),
        Some("text-tool-hint"),
        "JWT tab should point assistive tech at the tool hint"
    );

    let tabs = slice_between(
        INDEX_HTML,
        "id=\"text-tool-tabs\"",
        "class=\"text-tool-controls\"",
    );
    assert_eq!(
        tabs.matches("data-text-tool=\"").count(),
        8,
        "text tool tab bar should expose 8 tools (7 existing + JWT)"
    );
    for tool in [
        "base64", "url", "hex", "rot13", "json", "sha1", "sha256", "jwt",
    ] {
        assert!(
            tabs.contains(&format!("data-text-tool=\"{tool}\"")),
            "text tool tab bar is missing {tool}"
        );
    }

    let swap = tag_with_id(INDEX_HTML, "text-tool-swap");
    assert_eq!(attr_value(swap, "title"), Some("交换输入/输出"));
    assert_eq!(attr_value(swap, "data-i18n-title"), Some("text_tool_swap"));
    let status = tag_with_id(INDEX_HTML, "text-tool-status");
    assert_eq!(attr_value(status, "role"), Some("status"));
    assert_eq!(attr_value(status, "aria-live"), Some("polite"));
    assert_eq!(attr_value(status, "aria-atomic"), Some("true"));

    for marker in [
        "jwt: [],",
        "jwt: \"jwt\",",
        "jwt: \"text_tool_hint_jwt\",",
        "jwt: \"text_tool_action_jwt\",",
        "else if (tool === \"jwt\") result = decodeJwt(input);",
        "if (output) output.dataset.tool = tool;",
        "if (tool === \"jwt\") {",
        "swap.disabled = true;",
        "swap.title = t(\"text_tool_swap_jwt_disabled\");",
        "swap.title = t(\"text_tool_swap\");",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing JWT UI marker {marker}"
        );
    }

    let swap_fn = slice_between(
        APP_JS,
        "function swapTextTool() {",
        "async function copyTextTool() {",
    );
    let jwt_guard = swap_fn
        .find("if (state.textTool === \"jwt\") return;")
        .expect("swapTextTool should guard JWT output");
    let result_guard = swap_fn
        .find("if (typeof state.textToolResult !== \"string\" || state.textToolError) return;")
        .expect("swapTextTool should guard missing results");
    assert!(
        jwt_guard < result_guard,
        "JWT swap guard should run before result checks"
    );

    let sync_fn = slice_between(
        APP_JS,
        "function syncTextToolUI() {",
        "function setTextToolBusy(busy) {",
    );
    let generic_swap = sync_fn
        .find("if (swap) swap.disabled = !hasResult;")
        .expect("syncTextToolUI should still gate swap on results");
    let jwt_disable = sync_fn
        .find("if (tool === \"jwt\") {")
        .expect("syncTextToolUI should special-case JWT swap");
    let hard_disable = sync_fn
        .find("swap.disabled = true;")
        .expect("syncTextToolUI should keep swap disabled for JWT output");
    assert!(
        generic_swap < jwt_disable && jwt_disable < hard_disable,
        "JWT swap disable should override the generic hasResult state"
    );
    assert!(
        sync_fn.contains("swap.title = t(\"text_tool_swap_jwt_disabled\");"),
        "JWT swap should explain why swapping is disabled"
    );
    assert!(
        sync_fn.contains("if (output) output.dataset.tool = tool;"),
        "output should expose the active tool for JWT-specific wrapping CSS"
    );

    for marker in [
        "copy.addEventListener(\"click\", copyTextTool);",
        "swap.addEventListener(\"click\", swapTextTool);",
        "clear.addEventListener(\"click\", clearTextTool);",
        "download.addEventListener(\"click\", downloadTextTool);",
    ] {
        assert!(
            APP_JS.contains(marker),
            "text tool control binding is missing {marker}"
        );
    }
    let filename_fn = slice_between(
        APP_JS,
        "function textToolDownloadFilename(tool, now = new Date()) {",
        "function textToolFileSize(bytes) {",
    );
    assert!(
        filename_fn.contains("const safeTool = TEXT_TOOLS.includes(tool) ? tool : \"base64\";")
            && filename_fn.contains("fnet-text-${safeTool}-${stamp}.txt"),
        "JWT results should download as fnet-text-jwt-<timestamp>.txt through the shared filename helper"
    );
}

#[test]
fn jwt_text_tool_decode_logic_and_error_contract() {
    let jwt_core = slice_between(
        APP_JS,
        "const JWT_TIME_CLAIMS = [\"exp\", \"iat\", \"nbf\"];",
        "function renderTextToolOutput() {",
    );
    for marker in [
        "function base64UrlToBytes(segment, name) {",
        "function base64UrlDecodeText(segment, name) {",
        "function parseJwtJson(text, segment) {",
        "function formatJwtDate(date, utc) {",
        "function jwtTimezoneOffset(date) {",
        "function jwtTimeZoneName() {",
        "function formatJwtTime(ms) {",
        "function jwtTimeStatusKey(key, ms, now) {",
        "function renderJwtTimeClaims(payload, now) {",
        "function decodeJwt(input, now = Date.now()) {",
        // Segment contract: exactly header.payload.signature, empty signature allowed.
        "const compact = String(input).replace(/\\s+/g, \"\");",
        "if (!compact) throw new TextToolError(\"text_tool_err_empty\");",
        "const segments = compact.split(\".\");",
        "if (segments.length !== 3) {",
        "new TextToolError(\"text_tool_err_jwt_segments\", { count: segments.length })",
        "const headerSeg = segments[0];",
        "const payloadSeg = segments[1];",
        "const signatureSeg = segments[2];",
        "if (!headerSeg) {",
        "if (!payloadSeg) {",
        "text_tool_err_jwt_empty_segment",
        "if (signatureSeg) {",
        "text_tool_jwt_sig_empty",
        // base64url: unpadded or padded, url alphabet, strict length/padding/char errors.
        "if (!/[A-Za-z0-9_=-]/.test(segment[i])) {",
        "text_tool_err_jwt_base64_chars",
        "const firstPad = segment.indexOf(\"=\");",
        "if (!/^={1,2}$/.test(segment.slice(firstPad)) || segment.length % 4 !== 0) {",
        "text_tool_err_jwt_base64_padding",
        "if (segment.length % 4 === 1) {",
        "text_tool_err_jwt_base64_length",
        "segment.replace(/-/g, \"+\").replace(/_/g, \"/\")",
        "atob(padded)",
        "text_tool_err_jwt_base64_invalid",
        // UTF-8 Unicode and JSON object validation with position details.
        "new TextDecoder(\"utf-8\", { fatal: true }).decode(bytes)",
        "text_tool_err_jwt_utf8",
        "JSON.parse(text)",
        "text_tool_err_jwt_json",
        "jsonErrorDetails(text, error)",
        "typeof value !== \"object\" || value === null || Array.isArray(value)",
        "text_tool_err_jwt_header_object",
        "text_tool_err_jwt_payload_object",
        "JSON.stringify(header, null, 2)",
        "JSON.stringify(payload, null, 2)",
        // Sectioned output.
        "\"=== Header ===\"",
        "\"=== Payload ===\"",
        "\"=== Signature ===\"",
        "t(\"text_tool_jwt_section_time\")",
        "t(\"text_tool_jwt_sig_raw\")",
        "t(\"text_tool_jwt_sig_bytes\")",
        "t(\"text_tool_jwt_sig_hex\")",
        "bytes[i].toString(16).padStart(2, \"0\")",
        // Time claims exp/iat/nbf: numeric guard, local + UTC formatting, status.
        "const present = JWT_TIME_CLAIMS.filter((key) =>",
        "Object.prototype.hasOwnProperty.call(payload, key)",
        "formatMessage(\"text_tool_jwt_time_note\", { zone })",
        "typeof raw !== \"number\" || !Number.isFinite(raw)",
        "text_tool_jwt_time_not_number",
        "formatJwtTime(raw * 1000)",
        "text_tool_jwt_time_out_of_range",
        "t(\"text_tool_jwt_label_local\")",
        "t(\"text_tool_jwt_label_utc\")",
        "t(\"text_tool_jwt_label_status\")",
        "jwtTimeStatusKey(key, raw * 1000, now)",
        "now >= ms ? \"text_tool_jwt_status_exp_expired\" : \"text_tool_jwt_status_exp_valid\"",
        "now < ms ? \"text_tool_jwt_status_nbf_pending\" : \"text_tool_jwt_status_nbf_active\"",
        "now < ms ? \"text_tool_jwt_status_iat_future\" : \"text_tool_jwt_status_iat_issued\"",
        "const offset = -date.getTimezoneOffset();",
        "return `UTC${sign}${pad2(Math.floor(abs / 60))}:${pad2(abs % 60)}`;",
        "Intl.DateTimeFormat().resolvedOptions().timeZone",
        "if (!Number.isFinite(ms)) return null;",
        "Number.isNaN(date.getTime())",
        "local: `${formatJwtDate(date, false)} (${jwtTimezoneOffset(date)})`",
        "utc: `${formatJwtDate(date, true)} UTC`",
        "date.getUTCFullYear()",
        "date.getFullYear()",
        "date.getUTCMonth()",
        "date.getMonth()",
        "date.getUTCDate()",
        "date.getDate()",
        "date.getUTCHours()",
        "date.getHours()",
        "date.getUTCMinutes()",
        "date.getMinutes()",
        "date.getUTCSeconds()",
        "date.getSeconds()",
    ] {
        assert!(
            jwt_core.contains(marker),
            "JWT decode implementation is missing {marker}"
        );
    }

    let base64_fn = slice_between(
        &jwt_core,
        "function base64UrlToBytes(segment, name) {",
        "function base64UrlDecodeText(segment, name) {",
    );
    let empty_check = base64_fn
        .find("if (!segment) {")
        .expect("base64UrlToBytes should reject empty segments");
    let chars_check = base64_fn
        .find("if (!/[A-Za-z0-9_=-]/.test(segment[i])) {")
        .expect("base64UrlToBytes should validate base64url characters");
    let pad_check = base64_fn
        .find("const firstPad = segment.indexOf(\"=\");")
        .expect("base64UrlToBytes should check padding");
    let length_check = base64_fn
        .find("if (segment.length % 4 === 1) {")
        .expect("base64UrlToBytes should reject impossible lengths");
    let alphabet = base64_fn
        .find("segment.replace(/-/g, \"+\").replace(/_/g, \"/\")")
        .expect("base64UrlToBytes should translate the base64url alphabet");
    let decode_call = base64_fn
        .find("atob(padded)")
        .expect("base64UrlToBytes should decode padded base64");
    assert!(
        empty_check < chars_check
            && chars_check < pad_check
            && pad_check < length_check
            && length_check < alphabet
            && alphabet < decode_call,
        "base64url validation order must be empty -> chars -> padding -> length -> alphabet -> atob"
    );

    let decode_fn = slice_between(
        APP_JS,
        "function decodeJwt(input, now = Date.now()) {",
        "function renderTextToolOutput() {",
    );
    let segments_check = decode_fn
        .find("if (segments.length !== 3) {")
        .expect("decodeJwt should require exactly 3 segments");
    let header_decode = decode_fn
        .find("base64UrlDecodeText(headerSeg, \"Header\")")
        .expect("decodeJwt should decode Header");
    let payload_decode = decode_fn
        .find("base64UrlDecodeText(payloadSeg, \"Payload\")")
        .expect("decodeJwt should decode Payload");
    let signature_branch = decode_fn
        .find("if (signatureSeg) {")
        .expect("decodeJwt should handle an optional signature");
    let header_section = decode_fn
        .find("\"=== Header ===\"")
        .expect("decodeJwt should print the Header section");
    let payload_section = decode_fn
        .find("\"=== Payload ===\"")
        .expect("decodeJwt should print the Payload section");
    let time_section = decode_fn
        .find("renderJwtTimeClaims(payload, now)")
        .expect("decodeJwt should render time claims");
    let signature_section = decode_fn
        .find("\"=== Signature ===\"")
        .expect("decodeJwt should print the Signature section");
    assert!(
        segments_check < header_decode
            && header_decode < payload_decode
            && payload_decode < signature_branch
            && signature_branch < header_section
            && header_section < payload_section
            && payload_section < time_section
            && time_section < signature_section,
        "decodeJwt should validate segments, decode header/payload, then render sectioned output with time claims"
    );

    let json_core = slice_between(
        APP_JS,
        "function jsonErrorDetails(text, error) {",
        "function jsonTransform(text, op) {",
    );
    for marker in [
        "let info = scanJsonError(text);",
        "message.match(/position (\\d+)/)",
        "reasonKey: \"text_tool_json_err_generic\"",
        "return new TextToolError(\"text_tool_err_json\", jsonErrorDetails(text, error));",
    ] {
        assert!(
            json_core.contains(marker),
            "shared JSON error helper is missing {marker}"
        );
    }
}

#[test]
fn jwt_text_tool_i18n_and_responsive_css_contract() {
    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "text_tool_jwt",
        "text_tool_jwt_aria",
        "text_tool_action_jwt",
        "text_tool_hint_jwt",
        "text_tool_err_jwt_segments",
        "text_tool_err_jwt_empty_segment",
        "text_tool_err_jwt_base64_chars",
        "text_tool_err_jwt_base64_padding",
        "text_tool_err_jwt_base64_length",
        "text_tool_err_jwt_base64_invalid",
        "text_tool_err_jwt_utf8",
        "text_tool_err_jwt_json",
        "text_tool_err_jwt_header_object",
        "text_tool_err_jwt_payload_object",
        "text_tool_swap_jwt_disabled",
        "text_tool_jwt_section_time",
        "text_tool_jwt_label_local",
        "text_tool_jwt_label_utc",
        "text_tool_jwt_label_status",
        "text_tool_jwt_time_note",
        "text_tool_jwt_status_exp_expired",
        "text_tool_jwt_status_exp_valid",
        "text_tool_jwt_status_nbf_pending",
        "text_tool_jwt_status_nbf_active",
        "text_tool_jwt_status_iat_issued",
        "text_tool_jwt_status_iat_future",
        "text_tool_jwt_time_not_number",
        "text_tool_jwt_time_out_of_range",
        "text_tool_jwt_sig_raw",
        "text_tool_jwt_sig_bytes",
        "text_tool_jwt_sig_hex",
        "text_tool_jwt_sig_empty",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    for (zh_line, en_line) in [
        (
            "text_tool_jwt_aria: \"JWT 解码工具\"",
            "text_tool_jwt_aria: \"JWT decoder\"",
        ),
        (
            "text_tool_action_jwt: \"解码 JWT\"",
            "text_tool_action_jwt: \"Decode JWT\"",
        ),
        (
            "text_tool_err_jwt_segments: \"JWT 格式错误：需要 3 段（header.payload.signature），实际为 {count} 段\"",
            "text_tool_err_jwt_segments: \"JWT format error: expected 3 segments (header.payload.signature), got {count}\"",
        ),
        (
            "text_tool_err_jwt_empty_segment: \"JWT 解码失败：{segment} 段为空\"",
            "text_tool_err_jwt_empty_segment: \"JWT decode failed: {segment} segment is empty\"",
        ),
        (
            "text_tool_err_jwt_base64_chars: \"JWT 解码失败：{segment} 段包含非法 base64url 字符“{char}”（位置 {index}）\"",
            "text_tool_err_jwt_base64_chars: \"JWT decode failed: {segment} segment contains invalid base64url character “{char}” (position {index})\"",
        ),
        (
            "text_tool_err_jwt_json: \"JWT 解码失败：{segment} 段不是有效的 JSON：{reason}（第 {line} 行第 {column} 列，位置 {index}）\"",
            "text_tool_err_jwt_json: \"JWT decode failed: {segment} segment is not valid JSON: {reason} (line {line}, column {column}, position {index})\"",
        ),
        (
            "text_tool_err_jwt_header_object: \"JWT 解码失败：Header 段必须是 JSON 对象\"",
            "text_tool_err_jwt_header_object: \"JWT decode failed: Header segment must be a JSON object\"",
        ),
        (
            "text_tool_err_jwt_payload_object: \"JWT 解码失败：Payload 段必须是 JSON 对象\"",
            "text_tool_err_jwt_payload_object: \"JWT decode failed: Payload segment must be a JSON object\"",
        ),
        (
            "text_tool_swap_jwt_disabled: \"JWT 解码结果为分节报告，不支持交换回输入\"",
            "text_tool_swap_jwt_disabled: \"JWT output is a sectioned report and cannot be swapped back as input\"",
        ),
        (
            "text_tool_jwt_time_note: \"说明：本地时间使用浏览器时区 {zone}（每条标注 UTC 偏移），并同时给出 UTC 时间。\"",
            "text_tool_jwt_time_note: \"Note: local times use the browser time zone {zone} (UTC offset shown per value); UTC times are also provided.\"",
        ),
        (
            "text_tool_jwt_status_exp_expired: \"已过期（当前时间已达到或超过 exp）\"",
            "text_tool_jwt_status_exp_expired: \"Expired (current time is at or after exp)\"",
        ),
        (
            "text_tool_jwt_status_nbf_pending: \"尚未生效（当前时间早于 nbf）\"",
            "text_tool_jwt_status_nbf_pending: \"Not yet valid (current time is before nbf)\"",
        ),
        (
            "text_tool_jwt_status_iat_issued: \"已签发（当前时间不早于 iat）\"",
            "text_tool_jwt_status_iat_issued: \"Issued (current time is at or after iat)\"",
        ),
        (
            "text_tool_jwt_sig_empty: \"（空签名：未签名令牌，常见于 alg=none）\"",
            "text_tool_jwt_sig_empty: \"(empty signature: unsigned token, usually alg=none)\"",
        ),
    ] {
        assert!(
            zh_section.contains(zh_line),
            "zh dictionary is missing JWT text {zh_line}"
        );
        assert!(
            en_section.contains(en_line),
            "en dictionary is missing JWT text {en_line}"
        );
    }
    assert!(
        zh_section.contains("text_tool_hint_jwt: \"输入标准三段 JWT（header.payload.signature），忽略空白；允许空签名（如 alg=none，需保留末尾点号），拒绝两段或五段 JWE；按 base64url（有无 = 填充均可）解码并校验 UTF-8 JSON 对象；exp/iat/nbf 按浏览器本地时区与 UTC 显示并判断状态。\"")
            && en_section.contains("text_tool_hint_jwt: \"Enter a standard three-segment JWT (header.payload.signature); whitespace is ignored. An empty signature (e.g. alg=none, keep the trailing dot) is allowed; two-segment tokens and five-segment JWE are rejected. Segments are decoded as base64url (padded or unpadded) and must be UTF-8 JSON objects; exp/iat/nbf are shown in the browser's local time zone and UTC with status.\""),
        "JWT hint must document the segment/signature/base64url/timezone rules in both languages"
    );

    for marker in [
        ".text-tool-output { background: var(--log); }",
        ".text-tool-output[data-tool=\"jwt\"] {",
        "white-space: pre-wrap;",
        "overflow-wrap: anywhere;",
        "word-break: break-word;",
        ".text-tool-output[data-state=\"error\"] {",
        "background: var(--danger-soft);",
        "color: var(--danger);",
        "outline: 2px solid var(--accent);",
        "button:focus-visible, a:focus-visible, summary:focus-visible, select:focus-visible,",
        "input:focus-visible, textarea:focus-visible {",
        ".text-tool-hint { margin: 0; line-height: 1.6; overflow-wrap: anywhere; }",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing JWT theme/focus marker {marker}"
        );
    }
    let jwt_css = slice_between(
        STYLE_CSS,
        ".text-tool-output[data-tool=\"jwt\"] {",
        "}",
    );
    assert!(
        !jwt_css.contains("color:")
            && !jwt_css.contains("background:")
            && !jwt_css.contains("#")
            && !jwt_css.contains("rgb("),
        "JWT output CSS should rely on theme tokens instead of hard-coded colors"
    );
    let output_css = slice_between(STYLE_CSS, ".text-tool-input, .text-tool-output {", "}");
    assert!(
        output_css.contains("width: 100%;")
            && output_css.contains("min-width: 0;")
            && output_css.contains("resize: vertical;"),
        "text tool textareas should shrink and stay inside the 390px viewport"
    );

    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    for marker in [
        ".text-utility { padding: 10px; }",
        ".text-utility .findings-actions button.small { flex: 1 1 calc(50% - 4px); min-width: 0; white-space: normal; }",
        ".text-tool-tabs { flex-wrap: wrap; }",
        "button.ghost.text-tool-tab { flex: 1 1 calc(25% - 4px); min-width: 0; padding-inline: 6px; }",
        "button.ghost.text-tool-op { flex: 1 1 auto; }",
        ".text-tool-controls > .primary { flex: 1 1 100%; }",
        ".text-tool-input, .text-tool-output { min-height: 84px; }",
    ] {
        assert!(
            mobile.contains(marker),
            "style.css mobile breakpoint is missing JWT responsive marker {marker}"
        );
    }
    assert!(
        mobile.contains("button.ghost.text-tool-tab { flex: 1 1 calc(25% - 4px); min-width: 0; padding-inline: 6px; }"),
        "8 text tool tabs should wrap 4 per row on narrow screens without horizontal overflow"
    );
}

#[test]
fn drilldown_modal_copy_csv_json_and_i18n_contract() {
    for marker in [
        "function drilldownPackets(data)",
        "function drilldownLines(packets)",
        "function drilldownFileTag(value, fallback = \"capture\")",
        "function timelineBucketBaseName(start)",
        "function protocolDetailBaseName(protocol)",
        "const DRILLDOWN_CSV_COLUMNS = [\"frame\", \"time\", \"protocol\", \"src\", \"dst\", \"info\"]",
        "function buildDrilldownCsv(packets)",
        "rows.map((row) => row.map(csvCell).join(\",\")).join(\"\\r\\n\") + \"\\r\\n\"",
        "async function runDrilldownAction(button, action)",
        "const restoreFocus = !!button && document.activeElement === button",
        "button.disabled = true",
        "button.setAttribute(\"aria-busy\", \"true\")",
        "button.disabled = false",
        "button.removeAttribute(\"aria-busy\")",
        "button.focus({ preventScroll: true })",
        "t(\"drill_export_failed\").replace(\"{error}\", () => detail)",
        "async function copyDrilldownText(text, button)",
        "navigator.clipboard.writeText(text)",
        "t(\"drill_copy_failed\")",
        "async function downloadDrilldownCsv(baseName, packets, button)",
        "text/csv;charset=utf-8",
        "async function downloadDrilldownJson(baseName, data, button)",
        "JSON.stringify(data, null, 2) + \"\\n\"",
        "application/json;charset=utf-8",
        "async function openDrilldownModal({ idPrefix, title, text, data, packets, baseName })",
        "extraButtons: buttons",
        "disabled: !hasData",
        "modal-export-btn drill-export-btn",
        "id: `${idPrefix}-copy`",
        "id: `${idPrefix}-csv`",
        "id: `${idPrefix}-json`",
        "i18n: \"drill_copy\"",
        "i18n: \"drill_csv\"",
        "i18n: \"drill_json\"",
        "ariaLabelI18n: \"drill_copy_aria\"",
        "titleI18n: \"drill_copy_aria\"",
        "ariaLabelI18n: \"drill_csv_aria\"",
        "titleI18n: \"drill_csv_aria\"",
        "ariaLabelI18n: \"drill_json_aria\"",
        "titleI18n: \"drill_json_aria\"",
        "onClick: (button) => copyDrilldownText(hasData ? text : \"\", button)",
        "onClick: (button) => downloadDrilldownCsv(baseName, packets, button)",
        "onClick: (button) => downloadDrilldownJson(baseName, data, button)",
        "hideCancel: true, okText: t(\"close\"), extraButtons: buttons",
        "fnet-timeline-bucket-${startTag}-${exportFileTag(packetJob())}",
        "fnet-protocol-${drilldownFileTag(protocol, \"protocol\")}-${exportFileTag(packetJob())}",
        "idPrefix: \"timeline-bucket\"",
        "idPrefix: \"protocol-detail\"",
        "baseName: timelineBucketBaseName(start)",
        "baseName: protocolDetailBaseName(protocol)",
        "data, packets, baseName:",
        "const packets = drilldownPackets(data);",
        "const lines = drilldownLines(packets);",
        "row.focus({ preventScroll: true })",
        "modalReturnFocus",
        "restore.id === \"viz-timeline-svg\"",
        "restore.dataset.protocol",
        "trapFocus(",
        "$$(\"[data-i18n]\")",
        "$$(\"[data-i18n-title]\")",
        "$$(\"[data-i18n-aria-label]\")",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing drilldown modal export marker {marker}"
        );
    }
    assert_eq!(
        APP_JS.matches("await openDrilldownModal({").count(),
        2,
        "timeline bucket and protocol detail should share the enhanced drilldown modal"
    );
    for marker in [
        "async function openTimelineBucket(start, end)",
        "async function openProtocolDetail(protocol)",
        "row.focus({ preventScroll: true });\n      openProtocolDetail(row.dataset.protocol);",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing drilldown entry marker {marker}"
        );
    }
    for marker in [
        ".modal-foot .compare-export-btn,\n.modal-foot .modal-export-btn,\n.modal-foot .drill-export-btn { min-width: 0; }",
        ".modal-foot .drill-export-btn[aria-busy=\"true\"] { cursor: progress; }",
        ".modal-foot .compare-export-btn,\n  .modal-foot .modal-export-btn,\n  .modal-foot .drill-export-btn {\n    flex: 1 1 calc(50% - 4px);\n    white-space: normal;\n    height: auto;\n    min-height: 34px;\n  }",
        "button:focus-visible",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing drilldown modal export marker {marker}"
        );
    }

    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "drill_copy",
        "drill_copy_aria",
        "drill_copied",
        "drill_copy_failed",
        "drill_copy_empty",
        "drill_csv",
        "drill_csv_aria",
        "drill_csv_downloaded",
        "drill_json",
        "drill_json_aria",
        "drill_json_downloaded",
        "drill_export_failed",
        "drill_export_empty",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    assert!(
        zh_section.contains("drill_copy: \"复制\"")
            && en_section.contains("drill_copy: \"Copy\""),
        "drilldown copy button label must be translated in both languages"
    );
    assert!(
        zh_section.contains("drill_csv: \"下载 CSV\"")
            && en_section.contains("drill_csv: \"Download CSV\""),
        "drilldown CSV button label must be translated in both languages"
    );
    assert!(
        zh_section.contains("drill_json: \"下载 JSON\"")
            && en_section.contains("drill_json: \"Download JSON\""),
        "drilldown JSON button label must be translated in both languages"
    );
    assert!(
        zh_section.contains("drill_copy_failed: \"复制失败，请手动选择文本\"")
            && en_section.contains("drill_copy_failed: \"Copy failed; select the text manually\""),
        "clipboard failure toast must be translated in both languages"
    );
}

#[test]
fn shortcuts_help_menu_modal_i18n_and_css_contract() {
    let help_start = INDEX_HTML
        .find("id=\"menu-help\"")
        .expect("index.html is missing #menu-help");
    let help_end = INDEX_HTML[help_start..]
        .find("</div>")
        .expect("unterminated #menu-help")
        + help_start;
    let help_menu = &INDEX_HTML[help_start..help_end];
    let shortcut_button = html_tags(help_menu)
        .into_iter()
        .find(|tag| attr_value(tag, "data-action") == Some("shortcuts"))
        .expect("#menu-help is missing the shortcuts menu entry");
    assert_eq!(attr_value(shortcut_button, "type"), Some("button"));
    assert_eq!(
        attr_value(shortcut_button, "data-i18n"),
        Some("menu_help_shortcuts")
    );
    assert_eq!(
        attr_value(shortcut_button, "aria-label"),
        Some("快捷键"),
        "shortcuts menu entry should expose an aria-label"
    );
    assert_eq!(
        attr_value(shortcut_button, "data-i18n-aria-label"),
        Some("menu_help_shortcuts")
    );
    assert_eq!(
        attr_value(shortcut_button, "title"),
        Some("快捷键（?）"),
        "shortcuts menu entry should expose the ? shortcut in its title"
    );
    assert_eq!(
        attr_value(shortcut_button, "data-i18n-title"),
        Some("menu_help_shortcuts_title")
    );
    assert_eq!(
        attr_value(tag_with_id(INDEX_HTML, "modal-close"), "data-i18n-aria-label"),
        Some("close"),
        "shortcuts modal close button should translate its aria-label"
    );

    for marker in [
        "function isEditableTarget(",
        "target.closest(\"input, textarea, select\")",
        "target.closest(\"[contenteditable]\")",
        "target.isContentEditable",
        "event.key === \"?\"",
        "!event.isComposing && !isEditableTarget(event.target)",
        "if (action === \"shortcuts\") { openShortcutsHelp(); return; }",
        "function shortcutsHelpHtml()",
        "const SHORTCUT_GROUPS = [",
        "function shortcutKeyHtml(keys)",
        "<dl class=\"shortcuts-list\">",
        "<section class=\"shortcuts-group\" aria-labelledby=\"${group.id}\">",
        "id: \"shortcuts-group-global\"",
        "id: \"shortcuts-group-findings\"",
        "id: \"shortcuts-group-timeline\"",
        "id: \"shortcuts-group-text\"",
        "id: \"shortcuts-group-nav\"",
        "role=\"group\"",
        "aria-label=\"${esc(t(\"shortcuts_title\"))}\"",
        "<kbd>${esc(part)}</kbd>",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing shortcuts help marker {marker}"
        );
    }
    assert!(
        APP_JS.matches("!isEditableTarget(event.target)").count() >= 2,
        "both / and ? shortcuts must ignore editable targets"
    );

    let open_start = APP_JS
        .find("function openShortcutsHelp()")
        .expect("missing openShortcutsHelp");
    let open_end = APP_JS[open_start..]
        .find("\n  function ")
        .map(|offset| open_start + offset)
        .unwrap_or(APP_JS.len());
    let open_body = &APP_JS[open_start..open_end];
    for marker in [
        "openModal({",
        "title: t(\"shortcuts_title\")",
        "html: shortcutsHelpHtml()",
        "hideCancel: true",
        "okText: t(\"close\")",
    ] {
        assert!(
            open_body.contains(marker),
            "openShortcutsHelp should reuse openModal with {marker}"
        );
    }
    assert!(
        !open_body.contains("document.createElement(\"dialog\")"),
        "shortcuts help must reuse the shared modal"
    );

    let keydown_start = APP_JS
        .find("event.key === \"?\"")
        .expect("missing ? keydown handler");
    let keydown_end = APP_JS[keydown_start..]
        .find("\n    });")
        .map(|offset| keydown_start + offset)
        .unwrap_or(APP_JS.len());
    let keydown_block = &APP_JS[..keydown_end];
    let active_modal_guard = keydown_block
        .rfind("if (activeModal) return;")
        .expect("? handler should not stack on an open modal");
    let question_branch = keydown_block
        .rfind("if (event.key === \"?\"")
        .expect("missing ? branch");
    assert!(
        active_modal_guard < question_branch,
        "the ? shortcut must be ignored while a modal is already open"
    );
    assert!(
        keydown_block[question_branch..].contains("openShortcutsHelp();"),
        "the ? shortcut must open the shared shortcuts help modal"
    );

    for marker in [
        "keys: \"Ctrl / Cmd + K\"",
        "descKey: \"shortcuts_global_search\"",
        "keys: \"Ctrl / Cmd + Enter\"",
        "descKey: \"shortcuts_global_run\"",
        "keys: \"?\"",
        "descKey: \"shortcuts_global_help\"",
        "keys: \"Esc\"",
        "descKey: \"shortcuts_global_escape\"",
        "keys: \"Enter / Space\"",
        "descKey: \"shortcuts_findings_sort\"",
        "descKey: \"shortcuts_findings_open\"",
        "descKey: \"shortcuts_findings_frame\"",
        "keys: \"← / →\"",
        "descKey: \"shortcuts_timeline_select\"",
        "keys: \"Shift + ← / →\"",
        "descKey: \"shortcuts_timeline_shift\"",
        "descKey: \"shortcuts_timeline_drill\"",
        "keys: \"+ / -\"",
        "descKey: \"shortcuts_timeline_zoom\"",
        "keys: \"0 / Home\"",
        "descKey: \"shortcuts_timeline_reset\"",
        "descKey: \"shortcuts_timeline_cancel\"",
        "keysKey: \"shortcuts_key_mouse\"",
        "descKey: \"shortcuts_timeline_mouse\"",
        "descKey: \"shortcuts_text_run\"",
        "keysKey: \"shortcuts_key_text_buttons\"",
        "descKey: \"shortcuts_text_buttons\"",
        "descKey: \"shortcuts_nav_menu\"",
        "descKey: \"shortcuts_nav_tabs\"",
        "descKey: \"shortcuts_nav_batch\"",
        "descKey: \"shortcuts_nav_clear_search\"",
        "descKey: \"shortcuts_nav_drop\"",
        "descKey: \"shortcuts_nav_path\"",
    ] {
        assert!(
            APP_JS.contains(marker),
            "shortcut help entries are missing {marker}"
        );
    }

    for marker in [
        "state.viz.cancelDrag = () => finishDrag(false);",
        "state.viz.cancelDrag = null;",
        "if (state.viz.cancelDrag) { state.viz.cancelDrag(); return; }",
        "if (drag) {",
        "finishDrag(false);",
        "event.key === \"+\" || event.key === \"=\"",
        "event.key === \"-\" || event.key === \"_\"",
        "event.key === \"0\" || event.key === \"Home\"",
        "event.key === \"ArrowLeft\" || event.key === \"ArrowRight\"",
        "event.key === \"Enter\" || event.key === \" \" || event.key === \"Spacebar\"",
        "header.click();",
        "showFinding(row.dataset.seq);",
        "(event.ctrlKey || event.metaKey) && event.key === \"Enter\"",
        "runTextTool();",
        "copyTextTool",
        "swapTextTool",
        "clearTextTool",
    ] {
        assert!(
            APP_JS.contains(marker),
            "shortcuts help describes behavior that is missing from app.js: {marker}"
        );
    }

    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "menu_help_shortcuts",
        "menu_help_shortcuts_title",
        "shortcuts_title",
        "shortcuts_group_global",
        "shortcuts_group_findings",
        "shortcuts_group_timeline",
        "shortcuts_group_text",
        "shortcuts_group_nav",
        "shortcuts_global_search",
        "shortcuts_global_search_slash",
        "shortcuts_global_run",
        "shortcuts_global_help",
        "shortcuts_global_escape",
        "shortcuts_findings_sort",
        "shortcuts_findings_open",
        "shortcuts_findings_frame",
        "shortcuts_timeline_select",
        "shortcuts_timeline_shift",
        "shortcuts_timeline_drill",
        "shortcuts_timeline_zoom",
        "shortcuts_timeline_reset",
        "shortcuts_timeline_cancel",
        "shortcuts_timeline_mouse",
        "shortcuts_key_mouse",
        "shortcuts_text_run",
        "shortcuts_text_buttons",
        "shortcuts_key_text_buttons",
        "shortcuts_nav_menu",
        "shortcuts_nav_tabs",
        "shortcuts_nav_batch",
        "shortcuts_nav_clear_search",
        "shortcuts_nav_drop",
        "shortcuts_nav_path",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    for (zh_text, en_text) in [
        ("shortcuts_group_global: \"全局\"", "shortcuts_group_global: \"Global\""),
        ("shortcuts_group_findings: \"分析结果\"", "shortcuts_group_findings: \"Findings\""),
        ("shortcuts_group_timeline: \"时间线\"", "shortcuts_group_timeline: \"Timeline\""),
        ("shortcuts_group_text: \"文本工具\"", "shortcuts_group_text: \"Text tools\""),
        ("shortcuts_group_nav: \"菜单与列表\"", "shortcuts_group_nav: \"Menus & lists\""),
        ("menu_help_shortcuts: \"快捷键\"", "menu_help_shortcuts: \"Keyboard shortcuts\""),
        ("menu_help_shortcuts_title: \"快捷键（?）\"", "menu_help_shortcuts_title: \"Keyboard shortcuts (?)\""),
        ("shortcuts_global_search: \"聚焦功能搜索\"", "shortcuts_global_search: \"Focus feature search\""),
        ("shortcuts_global_run: \"开始分析\"", "shortcuts_global_run: \"Start analysis\""),
        ("shortcuts_global_help: \"打开快捷键帮助\"", "shortcuts_global_help: \"Open keyboard shortcuts help\""),
        ("shortcuts_findings_sort: \"在可排序表头上切换升序 / 降序 / 默认排序\"", "shortcuts_findings_sort: \"Toggle ascending / descending / default sort on a sortable header\""),
        ("shortcuts_timeline_cancel: \"取消缩放或正在进行的框选拖拽\"", "shortcuts_timeline_cancel: \"Clear zoom or cancel an in-progress drag selection\""),
        ("shortcuts_text_run: \"在文本工具输入框中执行当前工具（不触发全局开始分析）\"", "shortcuts_text_run: \"Run the current text tool from its input (does not trigger global Start)\""),
        ("shortcuts_text_buttons: \"复制结果、交换输入/输出、清空输入与输出\"", "shortcuts_text_buttons: \"Copy the result, swap input/output, clear input and output\""),
    ] {
        assert!(
            zh_section.contains(zh_text),
            "zh dictionary is missing expected shortcut text: {zh_text}"
        );
        assert!(
            en_section.contains(en_text),
            "en dictionary is missing expected shortcut text: {en_text}"
        );
    }

    for marker in [
        ".shortcuts-help {",
        ".shortcuts-group {",
        ".shortcuts-group > h4 {",
        ".shortcuts-list {",
        ".shortcuts-row {",
        "grid-template-columns: minmax(0, 156px) minmax(0, 1fr);",
        ".shortcuts-keys {",
        ".shortcuts-keys kbd {",
        "border: 1px solid var(--control-border);",
        "background: var(--panel);",
        "color: var(--text);",
        ".shortcuts-desc {",
        "overflow-wrap: anywhere;",
        "min-width: 0;",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing shortcuts help marker {marker}"
        );
    }
    let css_start = STYLE_CSS
        .find(".shortcuts-help {")
        .expect("missing shortcuts CSS");
    let css_end = STYLE_CSS[css_start..]
        .find(".smb-detail {")
        .map(|offset| css_start + offset)
        .unwrap_or(STYLE_CSS.len());
    let shortcuts_css = &STYLE_CSS[css_start..css_end];
    for token in [
        "var(--accent)",
        "var(--text)",
        "var(--muted)",
        "var(--panel)",
        "var(--surface-2)",
        "var(--line-soft)",
        "var(--control-border)",
    ] {
        assert!(
            shortcuts_css.contains(token),
            "shortcuts help CSS should use theme token {token} for light/dark readability"
        );
    }
    assert!(
        !shortcuts_css.contains('#'),
        "shortcuts help CSS should not hard-code hex colors"
    );

    let mobile_start = STYLE_CSS
        .find("@media (max-width: 560px)")
        .expect("missing mobile breakpoint");
    let mobile_end = STYLE_CSS[mobile_start..]
        .find("@media (prefers-reduced-motion: reduce)")
        .expect("missing reduced motion breakpoint")
        + mobile_start;
    let mobile = &STYLE_CSS[mobile_start..mobile_end];
    for marker in [
        ".shortcuts-row {",
        "grid-template-columns: minmax(0, 1fr);",
        ".shortcuts-keys { font-size: 10.5px; line-height: 1.7; }",
        ".shortcuts-desc { font-size: 11.5px; }",
    ] {
        assert!(
            mobile.contains(marker),
            "style.css mobile breakpoint is missing shortcuts marker {marker}"
        );
    }
    assert!(STYLE_CSS.contains("button:focus-visible"));
}

#[test]
fn findings_annotation_filter_dom_and_i18n_contract() {
    let select = tag_with_id(INDEX_HTML, "findings-annotation");
    assert!(
        select.starts_with("<select"),
        "#findings-annotation should be a select control"
    );
    assert_eq!(attr_value(select, "aria-label"), Some("标注状态"));
    assert_eq!(
        attr_value(select, "data-i18n-aria-label"),
        Some("findings_annotation_label")
    );
    assert_eq!(attr_value(select, "title"), Some("按标注状态筛选"));
    assert_eq!(
        attr_value(select, "data-i18n-title"),
        Some("findings_annotation_title")
    );

    let toolbar_pos = INDEX_HTML.find("<div class=\"findings-toolbar\">").unwrap();
    let kind_pos = INDEX_HTML.find("id=\"findings-kind\"").unwrap();
    let level_pos = INDEX_HTML.find("id=\"findings-level\"").unwrap();
    let annotation_pos = INDEX_HTML.find("id=\"findings-annotation\"").unwrap();
    let page_size_pos = INDEX_HTML.find("id=\"findings-page-size\"").unwrap();
    let flag_bar_pos = INDEX_HTML.find("<div id=\"flag-bar\"").unwrap();
    assert!(
        toolbar_pos < kind_pos
            && kind_pos < level_pos
            && level_pos < annotation_pos
            && annotation_pos < page_size_pos
            && page_size_pos < flag_bar_pos,
        "annotation filter should sit in the findings toolbar next to kind/level"
    );

    let options = slice_between(INDEX_HTML, "id=\"findings-annotation\"", "</select>");
    let mut last = 0;
    for (value, key, label) in [
        ("all", "ann_all", "全部"),
        ("none", "ann_none", "无标注"),
        ("confirmed", "ann_confirmed", "已确认"),
        ("false_positive", "ann_false_positive", "误报"),
        ("starred", "ann_starred", "星标"),
    ] {
        let needle = format!("<option value=\"{value}\" data-i18n=\"{key}\">{label}</option>");
        let pos = options
            .find(&needle)
            .unwrap_or_else(|| panic!("missing annotation filter option {needle}"));
        assert!(
            pos >= last,
            "annotation filter options should keep the expected order at {value}"
        );
        last = pos + needle.len();
    }

    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "ann_all",
        "ann_none",
        "ann_confirmed",
        "ann_false_positive",
        "ann_starred",
        "ann_note",
        "ann_status",
        "findings_annotation_label",
        "findings_annotation_title",
        "findings_no_match_title",
        "findings_no_match_hint",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    for (zh_text, en_text) in [
        ("ann_all: \"全部\"", "ann_all: \"All\""),
        ("ann_none: \"无标注\"", "ann_none: \"None\""),
        ("ann_confirmed: \"已确认\"", "ann_confirmed: \"Confirmed\""),
        (
            "ann_false_positive: \"误报\"",
            "ann_false_positive: \"False positive\"",
        ),
        ("ann_starred: \"星标\"", "ann_starred: \"Starred\""),
        (
            "findings_annotation_label: \"标注状态\"",
            "findings_annotation_label: \"Annotation status\"",
        ),
        (
            "findings_annotation_title: \"按标注状态筛选\"",
            "findings_annotation_title: \"Filter by annotation status\"",
        ),
        (
            "findings_no_match_title: \"没有匹配的结果\"",
            "findings_no_match_title: \"No matching findings\"",
        ),
        (
            "findings_no_match_hint: \"试试调整关键字或筛选条件。\"",
            "findings_no_match_hint: \"Try adjusting the keyword or filters.\"",
        ),
    ] {
        assert!(
            zh_section.contains(zh_text),
            "zh dictionary is missing annotation filter text: {zh_text}"
        );
        assert!(
            en_section.contains(en_text),
            "en dictionary is missing annotation filter text: {en_text}"
        );
    }

    for marker in [
        "const ANNOTATION_STATUSES = [\"confirmed\", \"false_positive\", \"starred\"];",
        "const ANNOTATION_FILTERS = [",
        "[\"all\", \"ann_all\"], [\"none\", \"ann_none\"], [\"confirmed\", \"ann_confirmed\"],",
        "[\"false_positive\", \"ann_false_positive\"], [\"starred\", \"ann_starred\"],",
        "function renderFindingsAnnotationOptions()",
        "select.innerHTML = ANNOTATION_FILTERS.map(([value, key]) =>",
        r#"`<option value="${value}">${esc(t(key))} (${counts[value] ?? 0})</option>`"#,
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing annotation filter marker {marker}"
        );
    }
}

#[test]
fn findings_annotation_filter_logic_state_and_export_scope_contract() {
    for marker in [
        "function findingAnnotationRecord(item)",
        "function findingAnnotationStatus(item)",
        "function findingAnnotationKind(item)",
        "function findingAnnotationBucket(item)",
        "function findingAnnotationCounts()",
        "function findingAnnotationBadge(item)",
        "source: null, kind: null, level: null, annotation: null, query: null, lang: null, items: null,",
        "const counts = { all: state.findings.length, none: 0, confirmed: 0, false_positive: 0, starred: 0 };",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing annotation filter logic marker {marker}"
        );
    }

    let counts = slice_between(
        APP_JS,
        "function findingAnnotationCounts()",
        "function renderFindingsAnnotationOptions()",
    );
    for marker in [
        "all: state.findings.length",
        "state.findings.forEach((item) => {",
        "const bucket = findingAnnotationBucket(item);",
        "if (Object.prototype.hasOwnProperty.call(counts, bucket)) counts[bucket] += 1;",
    ] {
        assert!(
            counts.contains(marker),
            "findingAnnotationCounts is missing {marker}"
        );
    }

    let matches = slice_between(
        APP_JS,
        "function findingMatches(item, criteria)",
        "function sortedFindings()",
    );
    let kind_check = matches
        .find("criteria.kind !== \"all\" && item.kind !== criteria.kind")
        .expect("findingMatches should filter by kind");
    let level_check = matches
        .find("criteria.level !== \"all\" && item.level !== criteria.level")
        .expect("findingMatches should filter by level");
    let annotation_check = matches
        .find("criteria.annotation && criteria.annotation !== \"all\"")
        .expect("findingMatches should filter by annotation");
    let query_check = matches
        .find("if (!criteria.query)")
        .expect("findingMatches should filter by query");
    assert!(
        kind_check < level_check && level_check < annotation_check && annotation_check < query_check,
        "findingMatches should combine kind, level, annotation and query with AND semantics"
    );
    assert!(
        matches.contains("findingAnnotationBucket(item) !== criteria.annotation"),
        "annotation filter should compare the normalized annotation bucket"
    );

    let filtered = slice_between(
        APP_JS,
        "function filteredFindings(sorted)",
        "function clip(",
    );
    for marker in [
        "const annotation = val(\"findings-annotation\") || \"all\";",
        "cache.annotation === annotation",
        "const criteria = { kind, level, annotation, query };",
        "const items = sorted.filter((item) => findingMatches(item, criteria));",
        "source: sorted, kind, level, annotation, query, lang: state.language, items,",
    ] {
        assert!(
            filtered.contains(marker),
            "filteredFindings is missing annotation filter marker {marker}"
        );
    }

    let render = slice_between(
        APP_JS,
        "function renderFindings()",
        "function highlightFlags(",
    );
    let options_pos = render
        .find("renderFindingsAnnotationOptions();")
        .expect("renderFindings should refresh annotation option counts");
    let filter_pos = render
        .find("filteredFindings(sorted)")
        .expect("renderFindings should apply filters");
    assert!(
        options_pos < filter_pos,
        "annotation option counts should render before filtered rows"
    );
    for marker in [
        "state.findingsVisible = filteredFindings(sorted);",
        "const page = pageSlice(state.findingsVisible);",
        "state.findingsVisible.length} / ${total} matched",
        "state.findingsVisible.length} / ${total} 条",
        "if (!state.findingsVisible.length)",
        "emptyState(t(\"findings_no_match_title\"), t(\"findings_no_match_hint\"), \"search\")",
    ] {
        assert!(
            render.contains(marker),
            "renderFindings is missing filtered count/empty-state marker {marker}"
        );
    }

    let reset = slice_between(
        APP_JS,
        "function resetFindings()",
        "function restoreFindingsColumns()",
    );
    assert!(reset.contains("renderFindingsAnnotationOptions();"));
    assert!(reset.contains("setText(\"#findings-visible\", \"\");"));

    let listener = slice_between(
        APP_JS,
        "$(\"#findings-annotation\").addEventListener(\"change\", () => {",
        "$(\"#findings-page-size\").addEventListener",
    );
    for marker in [
        "state.findingsPage = 1;",
        "resetFindingsScroll();",
        "renderFindings();",
    ] {
        assert!(
            listener.contains(marker),
            "annotation filter change handler is missing {marker}"
        );
    }

    let show = slice_between(
        APP_JS,
        "async function showFinding(seq)",
        "/* --------------------------------------------------------------- SMB3 */",
    );
    let post_pos = show
        .find("await api(\"/api/annotations\", {")
        .expect("showFinding should save annotations through the API");
    let reload_pos = show
        .find("await loadFindings(job, { quiet: true });")
        .expect("showFinding should reload findings after saving annotations");
    assert!(
        post_pos < reload_pos,
        "saving or clearing an annotation should refresh findings so filter results and counts update"
    );
    for marker in [
        "status: values.status || \"\"",
        "note: values.note || \"\"",
    ] {
        assert!(show.contains(marker), "annotation save payload missing {marker}");
    }

    let cell = slice_between(
        APP_JS,
        "function findingCell(item, key)",
        "function findingRowHtml(item, columns)",
    );
    for marker in [
        "const badge = findingAnnotationBadge(item);",
        "`<div class=\"finding-summary-cell\">${badge}${summary}</div>`",
    ] {
        assert!(
            cell.contains(marker),
            "finding summary cell should render the annotation badge: missing {marker}"
        );
    }
    let row = slice_between(
        APP_JS,
        "function findingRowHtml(item, columns)",
        "function pageSlice(items)",
    );
    assert!(row.contains("const annotationKind = findingAnnotationKind(item);"));
    assert!(row.contains("data-ann=\"${esc(annotationKind)}\""));
    let badge = slice_between(
        APP_JS,
        "function findingAnnotationBadge(item)",
        "function findingValue(item, key)",
    );
    for marker in [
        "const kind = findingAnnotationKind(item);",
        "if (!kind) return \"\";",
        "t(`ann_${status}`)",
        "record.status ? clip(record.status, 24) : t(\"ann_note\")",
        r#"`<span class="finding-ann ${esc(kind)}" title="${esc(titleParts.join(" · "))}">`"#,
        "${icon(iconName)}<span>${esc(label)}</span></span>",
        "const iconName = status === \"confirmed\" ? \"check\"",
    ] {
        assert!(
            badge.contains(marker),
            "findingAnnotationBadge is missing marker {marker}"
        );
    }

    // Export scope stays whole-job (independent of filters); page copy stays
    // filtered-page scoped and selected copy stays selection scoped.
    let load = slice_between(
        APP_JS,
        "async function loadFindings(jobId, options = {})",
        "function resetFindings()",
    );
    assert!(load.contains(
        "csv.href = `/api/findings?job=${encodeURIComponent(id)}&format=csv&token=${"
    ));
    for forbidden in [
        "findings-annotation",
        "format=csv&kind=",
        "format=csv&level=",
        "format=csv&q=",
        "format=csv&annotation=",
    ] {
        assert!(
            !load.contains(forbidden),
            "CSV export must stay whole-job and ignore table filters: found {forbidden}"
        );
    }
    let json_export = slice_between(
        APP_JS,
        "async function downloadFindingsJson(button)",
        "/* ------------------------------------------------------- compare / rules */",
    );
    assert!(json_export.contains("`/api/findings?job=${encodeURIComponent(job)}&format=json`"));
    assert!(json_export.contains(
        "Same scope as the CSV export: the whole job, independent of the"
    ));
    assert!(json_export.contains("current table filter/sort/page."));
    assert!(!json_export.contains("findings-annotation"));
    assert!(!json_export.contains("format=json&"));

    let selected = slice_between(
        APP_JS,
        "function selectedFindingItems()",
        "async function copyFindings(mode = \"page\")",
    );
    assert!(selected.contains("state.findings.filter((item) =>"));
    assert!(!selected.contains("state.findingsVisible"));
    let copy = slice_between(
        APP_JS,
        "async function copyFindings(mode = \"page\")",
        "async function downloadFindingsJson(button)",
    );
    for marker in [
        "const items = mode === \"selected\"",
        "? selectedFindingItems()",
        ": pageSlice(state.findingsVisible).items;",
        "const columns = visibleFindingColumns();",
    ] {
        assert!(
            copy.contains(marker),
            "copyFindings scope marker missing {marker}"
        );
    }
    assert!(!copy.contains("findings-annotation"));
    assert!(APP_JS.contains("rows.push(findingRowHtml(v.items[index], v.columns));"));
}

#[test]
fn findings_annotation_badge_and_responsive_css_contract() {
    let badge_css = slice_between(STYLE_CSS, ".finding-summary-cell {", ".finding-level {");
    for marker in [
        ".finding-summary-cell {",
        "display: flex;",
        "align-items: center;",
        "min-width: 0;",
        "max-width: 100%;",
        ".finding-summary-cell .finding-summary {",
        "flex: 1 1 auto;",
        ".finding-ann {",
        "display: inline-flex;",
        "flex: 0 0 auto;",
        "height: 20px;",
        "white-space: nowrap;",
        "vertical-align: middle;",
        ".finding-ann svg { width: 10px; height: 10px; flex: 0 0 auto; }",
        ".finding-ann.confirmed {",
        ".finding-ann.false_positive {",
        ".finding-ann.starred {",
        ".finding-ann.note {",
    ] {
        assert!(
            badge_css.contains(marker),
            "style.css annotation badge CSS is missing {marker}"
        );
    }
    for token in [
        "var(--accent2)",
        "var(--danger)",
        "var(--warn)",
        "var(--accent)",
        "var(--ok-soft)",
        "var(--danger-soft)",
        "var(--warn-soft)",
        "var(--accent-soft)",
        "var(--line-soft)",
        "var(--surface-2)",
        "var(--border)",
        "var(--radius-full)",
    ] {
        assert!(
            badge_css.contains(token),
            "annotation badge CSS should use theme token {token} for light/dark readability"
        );
    }
    assert!(
        !badge_css.contains('#'),
        "annotation badge CSS should not hard-code hex colors"
    );

    let toolbar_css = slice_between(STYLE_CSS, ".findings-toolbar {", ".flag-bar {");
    assert!(toolbar_css.contains("flex-wrap: wrap;"));
    assert!(toolbar_css.contains(
        ".findings-toolbar select { max-width: 150px; min-width: 0; height: 32px; font-size: 11.5px; }"
    ));
    assert!(toolbar_css.contains(
        ".findings-toolbar select:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }"
    ));

    let tablet = slice_between(
        STYLE_CSS,
        "@media (max-width: 720px)",
        "@media (max-width: 560px)",
    );
    assert!(tablet.contains(".findings-toolbar select, .log-toolbar select,"));
    assert!(tablet.contains("flex: 1 1 auto; max-width: none;"));
    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    assert!(mobile.contains(
        ".findings-toolbar select { flex: 1 1 calc(50% - 4px); min-width: 0; }"
    ));
    let wrap_css = slice_between(
        STYLE_CSS,
        ".findings-table-wrap {",
        ".findings-table-wrap > .empty-state",
    );
    assert!(wrap_css.contains("overflow: auto;"));
    assert!(APP_JS.contains("const FINDING_ROW_HEIGHT = 42;"));
    assert!(APP_JS.contains("const FINDINGS_VIRTUAL_THRESHOLD = 120;"));
    assert!(STYLE_CSS.contains(".findings-table td {\n  height: 42px;"));
}

#[test]
fn config_transfer_menu_dom_and_modal_a11y_contract() {
    let settings_start = INDEX_HTML
        .find("id=\"menu-settings\"")
        .expect("index.html is missing #menu-settings");
    let settings_end = INDEX_HTML[settings_start..]
        .find("id=\"menu-tools\"")
        .expect("index.html is missing #menu-tools")
        + settings_start;
    let settings_menu = &INDEX_HTML[settings_start..settings_end];
    let buttons = html_tags(settings_menu);
    for (action, i18n, title_i18n, title_zh) in [
        (
            "export_config",
            "menu_export_config",
            "menu_export_config_title",
            "导出配置（可能包含敏感信息）",
        ),
        (
            "import_config",
            "menu_import_config",
            "menu_import_config_title",
            "导入配置并覆盖当前配置",
        ),
    ] {
        let tag = buttons
            .iter()
            .find(|tag| attr_value(tag, "data-action") == Some(action))
            .unwrap_or_else(|| panic!("#menu-settings is missing {action} entry"));
        assert_eq!(attr_value(tag, "type"), Some("button"), "{action} type");
        assert_eq!(
            attr_value(tag, "data-i18n"),
            Some(i18n),
            "{action} data-i18n"
        );
        assert_eq!(
            attr_value(tag, "data-i18n-title"),
            Some(title_i18n),
            "{action} data-i18n-title"
        );
        assert_eq!(attr_value(tag, "title"), Some(title_zh), "{action} title");
    }

    let input = tag_with_id(INDEX_HTML, "config-import-input");
    assert_eq!(attr_value(input, "type"), Some("file"));
    assert!(
        attr_value(input, "accept").unwrap_or("").contains(".json"),
        "#config-import-input should accept JSON files"
    );
    assert!(
        input.contains("hidden"),
        "#config-import-input should stay hidden and be triggered from the menu"
    );
    assert_eq!(attr_value(input, "aria-label"), Some("选择要导入的配置文件"));
    assert_eq!(
        attr_value(input, "data-i18n-aria-label"),
        Some("config_import_choose_file")
    );

    for marker in [
        "if (action === \"export_config\") { await exportConfig(); return; }",
        "if (action === \"import_config\")",
        "configImportReturnFocus = trigger || document.activeElement;",
        "input.value = \"\";",
        "input.click();",
        "$(\"#config-import-input\").addEventListener(\"change\"",
        "const file = event.target.files && event.target.files[0];",
        "event.target.value = \"\";",
        "importConfigFile(file).catch",
        "handleAction(button.dataset.action, button.dataset, button);",
        "onConfirm = null, returnFocus = null",
        "modalConfirmHandler",
        "modalBusy",
        "if (!modal || modal.classList.contains(\"hidden\") || modalBusy) return;",
        "ok.disabled = true;",
        "ok.setAttribute(\"aria-busy\", \"true\");",
        "ok.removeAttribute(\"aria-busy\");",
        "modal.setAttribute(\"aria-busy\", \"true\");",
        "modal.removeAttribute(\"aria-busy\");",
        "if (!modalConfirmHandler) {",
        "closeAfter = await handler(values, ok) !== false;",
        "modalReturnFocus = returnFocus && returnFocus.focus",
        "returnFocus: configImportReturnFocus || $(\"#menu-settings .menu-btn\")",
        "restoreConfigTransferFocus",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing config transfer a11y marker {marker}"
        );
    }
}

#[test]
fn config_export_json_structure_and_download_contract() {
    let transfer = slice_between(
        APP_JS,
        "/* ------------------------------------------------------ config transfer */",
        "/* --------------------------------------------------------------- modal */",
    );
    for marker in [
        "const CONFIG_EXPORT_FORMAT = \"fnet-config\";",
        "const CONFIG_EXPORT_FORMAT_VERSION = 1;",
        "const CONFIG_SECTIONS = [\"config\", \"paths\", \"plugins\"];",
        "const CONFIG_EXPORT_META_KEYS = [\"format\", \"format_version\", \"exported_at\", \"version\"];",
        "function configExportTimestamp(date = new Date())",
        "function buildConfigExport(snapshot)",
        "format: CONFIG_EXPORT_FORMAT,",
        "format_version: CONFIG_EXPORT_FORMAT_VERSION,",
        "exported_at: new Date().toISOString(),",
        "version: String((state.meta && state.meta.version) || window.FNET_VERSION || \"\"),",
        "config: isPlainObject(data.config) ? data.config : {},",
        "paths: isPlainObject(data.paths) ? data.paths : {},",
        "plugins: isPlainObject(data.plugins) ? data.plugins : {},",
        "JSON.stringify(payload, null, 2) + \"\\n\"",
        "downloadText(`fnet-config-${configExportTimestamp()}.json`, json,",
        "application/json;charset=utf-8",
        "const snapshot = await api(\"/api/config\");",
        "config_export_warning",
        "config_export_done",
        "config_export_failed",
        "config_export_sections_aria",
    ] {
        assert!(
            transfer.contains(marker),
            "config transfer block is missing export marker {marker}"
        );
    }
    assert!(
        !transfer.contains("localStorage"),
        "config transfer must not persist sensitive values to localStorage"
    );
    assert!(
        !transfer.contains("console."),
        "config transfer must not log sensitive values to the console"
    );
}

#[test]
fn config_import_validation_sections_post_and_errors_contract() {
    let transfer = slice_between(
        APP_JS,
        "/* ------------------------------------------------------ config transfer */",
        "/* --------------------------------------------------------------- modal */",
    );
    for marker in [
        "const CONFIG_IMPORT_MAX_BYTES = 1024 * 1024;",
        "if (file.size > CONFIG_IMPORT_MAX_BYTES)",
        "new Blob([text]).size > CONFIG_IMPORT_MAX_BYTES",
        "text = await file.text();",
        "parsed = JSON.parse(text);",
        "config_import_invalid_json",
        "config_import_too_large",
        "config_import_read_failed",
        "function validateConfigImport(data)",
        "if (!isPlainObject(data)) return { ok: false, code: \"not_object\" };",
        "if (CONFIG_EXPORT_META_KEYS.includes(name)) continue;",
        "if (!CONFIG_SECTIONS.includes(name))",
        "return { ok: false, code: \"unknown_section\", detail: name };",
        "return { ok: false, code: \"section_not_object\", detail: name };",
        "return { ok: false, code: \"empty_key\", detail: name };",
        "return { ok: false, code: \"invalid_value\", detail: `${name}.${key}` };",
        "return { ok: false, code: \"no_sections\" };",
        "return { ok: false, code: \"no_keys\" };",
        "function configImportErrorText(result)",
        "function configImportPreviewHtml(validation, fileName)",
        "config_import_preview_aria",
        "config_import_sections_aria",
        "config_import_keys",
        "config_import_total",
        "config_import_warning",
        "config_import_file",
        "function saveConfigSections(sections)",
        "for (const section of sections)",
        "const data = await api(\"/api/config\", {",
        "method: \"POST\",",
        "body: { section: section.name, values: section.values },",
        "failures.push({",
        "config_import_failure_item",
        "config_import_failure_sep",
        "config_import_partial",
        ".replace(\"{ok}\", () => String(okCount))",
        ".replace(\"{total}\", () => String(sections.length))",
        ".replace(\"{detail}\", () => detail)",
        "async function refreshConfigAfterImport()",
        "const meta = await api(\"/api/meta\");",
        "applyMeta(state.meta);",
        "syncConfigSettingsInputs(meta.config);",
        "if (meta.language) applyLanguage(meta.language);",
        "if (meta.theme) applyTheme(meta.theme);",
        "toast(t(\"config_import_done\")",
        "toast(outcome.message, \"error\", 10000);",
        "onConfirm: async (values, okButton) => {",
        "okButton.textContent = t(\"config_import_busy\");",
        "okButton.textContent = idleLabel;",
    ] {
        assert!(
            transfer.contains(marker),
            "config transfer block is missing import marker {marker}"
        );
    }
    let save_start = transfer
        .find("async function saveConfigSections(sections)")
        .expect("missing saveConfigSections");
    let save_end = transfer[save_start..]
        .find("\n  function ")
        .map(|offset| save_start + offset)
        .unwrap_or(transfer.len());
    let save_body = &transfer[save_start..save_end];
    assert!(save_body.contains("for (const section of sections)"));
    assert!(save_body.contains("await api(\"/api/config\""));
    assert!(save_body.contains("okCount += 1;"));
    assert!(save_body.contains("failures.push({"));
    assert!(save_body.contains("config_import_partial"));
}

#[test]
fn config_transfer_i18n_keys_are_paired_and_cover_errors() {
    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "menu_export_config",
        "menu_export_config_title",
        "menu_import_config",
        "menu_import_config_title",
        "config_export_title",
        "config_export_confirm",
        "config_export_busy",
        "config_export_warning",
        "config_export_sections_aria",
        "config_export_done",
        "config_export_failed",
        "config_import_title",
        "config_import_confirm",
        "config_import_busy",
        "config_import_choose_file",
        "config_import_warning",
        "config_import_preview_aria",
        "config_import_sections_aria",
        "config_import_file",
        "config_import_keys",
        "config_import_total",
        "config_import_too_large",
        "config_import_read_failed",
        "config_import_invalid_json",
        "config_import_err_not_object",
        "config_import_err_unknown_section",
        "config_import_err_section_object",
        "config_import_err_empty_key",
        "config_import_err_value",
        "config_import_err_no_sections",
        "config_import_err_no_keys",
        "config_import_err_invalid",
        "config_import_failed",
        "config_import_done",
        "config_import_partial",
        "config_import_failure_item",
        "config_import_failure_sep",
        "config_refresh_failed",
    ] {
        assert!(zh.contains(key), "missing zh config transfer key {key}");
        assert!(en.contains(key), "missing en config transfer key {key}");
    }
    let html_keys = html_i18n_keys(INDEX_HTML);
    for key in [
        "menu_export_config",
        "menu_import_config",
        "menu_export_config_title",
        "menu_import_config_title",
        "config_import_choose_file",
    ] {
        assert!(
            html_keys.contains(key),
            "index.html is missing i18n hook for {key}"
        );
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    for needle in [
        "配置可能包含口令、密钥、路径等敏感信息",
        "导入将覆盖现有配置",
        "配置文件过大（最大 1 MiB）",
        "配置文件顶层必须是 JSON 对象",
        "不支持的配置节：{section}",
        "部分导入失败：已成功保存 {ok}/{total} 个配置节",
    ] {
        assert!(
            zh_section.contains(needle),
            "zh dictionary is missing config transfer text {needle}"
        );
    }
    for needle in [
        "Configuration may contain sensitive information such as passwords, keys and paths",
        "Importing will overwrite the current configuration",
        "Configuration file is too large (maximum 1 MiB)",
        "must contain a JSON object at the top level",
        "Unsupported configuration section: {section}",
        "Partial import failure: saved {ok}/{total} sections",
    ] {
        assert!(
            en_section.contains(needle),
            "en dictionary is missing config transfer text {needle}"
        );
    }
}

#[test]
fn config_transfer_css_responsive_and_theme_token_contract() {
    let css = slice_between(STYLE_CSS, ".config-transfer {", ".shortcuts-help {");
    for marker in [
        ".config-transfer-warning {",
        ".config-transfer-meta {",
        ".config-transfer-sections {",
        ".config-transfer-section {",
        ".config-transfer-section-name {",
        ".config-transfer-section-count {",
        ".config-transfer-total {",
        "var(--warn-soft)",
        "var(--warn)",
        "var(--line-soft)",
        "var(--surface-2)",
        "var(--accent)",
        "var(--muted)",
        "overflow-wrap: anywhere",
        "min-width: 0",
    ] {
        assert!(
            css.contains(marker),
            "config transfer CSS is missing {marker}"
        );
    }
    assert!(
        !css.contains("#"),
        "config transfer CSS should use theme tokens instead of hardcoded colours"
    );
    assert!(STYLE_CSS.contains(".modal-foot button[aria-busy=\"true\"] { cursor: progress; }"));
    assert!(STYLE_CSS.contains(".modal[aria-busy=\"true\"] .modal-box { cursor: progress; }"));
    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    assert!(mobile.contains(".config-transfer-section { flex-wrap: wrap; }"));
    assert!(mobile.contains(".config-transfer-section-count { white-space: normal; }"));
}


#[test]
fn text_tools_file_load_and_download_dom_contract() {
    let actions = slice_between(INDEX_HTML, "id=\"text-utility\"", "id=\"text-tool-tabs\"");
    for id in [
        "text-tool-file",
        "text-tool-load",
        "text-tool-download",
        "text-tool-copy",
        "text-tool-clear",
    ] {
        assert!(
            actions.contains(&format!("id=\"{id}\"")),
            "#{id} should live in the #text-utility action area"
        );
    }

    let file_input = tag_with_id(INDEX_HTML, "text-tool-file");
    assert!(file_input.starts_with("<input"), "#text-tool-file should be an input");
    assert_eq!(attr_value(file_input, "type"), Some("file"));
    assert!(
        file_input.contains(" hidden"),
        "#text-tool-file should stay hidden behind the load button"
    );
    let accept = attr_value(file_input, "accept").expect("#text-tool-file should declare accept");
    assert!(accept.contains(".txt"), "accept should allow .txt files: {accept}");
    assert!(accept.contains("text/*"), "accept should allow text MIME types: {accept}");

    let load = tag_with_id(INDEX_HTML, "text-tool-load");
    assert_eq!(attr_value(load, "type"), Some("button"));
    assert_eq!(attr_value(load, "class"), Some("ghost small"));
    assert_eq!(attr_value(load, "data-i18n"), Some("text_tool_load"));
    assert_eq!(
        attr_value(load, "data-i18n-aria-label"),
        Some("text_tool_load_aria")
    );
    assert_eq!(
        attr_value(load, "data-i18n-title"),
        Some("text_tool_load_aria")
    );
    assert!(
        attr_value(load, "aria-label")
            .map(|value| value.contains("载入文件") && value.contains("2 MiB"))
            .unwrap_or(false),
        "#text-tool-load should expose a localized aria-label with the size limit"
    );
    assert!(
        attr_value(load, "title")
            .map(|value| value.contains("载入文件"))
            .unwrap_or(false),
        "#text-tool-load should expose a localized title"
    );
    assert!(
        !load.contains(" disabled"),
        "#text-tool-load should stay enabled so a file can be chosen"
    );

    let download = tag_with_id(INDEX_HTML, "text-tool-download");
    assert_eq!(attr_value(download, "type"), Some("button"));
    assert_eq!(attr_value(download, "class"), Some("ghost small"));
    assert!(
        download.contains(" disabled"),
        "#text-tool-download should start disabled until a result exists"
    );
    assert_eq!(attr_value(download, "data-i18n"), Some("text_tool_download"));
    assert_eq!(
        attr_value(download, "data-i18n-aria-label"),
        Some("text_tool_download_aria")
    );
    assert_eq!(
        attr_value(download, "data-i18n-title"),
        Some("text_tool_download_aria")
    );
    assert!(
        attr_value(download, "aria-label")
            .map(|value| value.contains("下载结果") && value.contains("UTF-8"))
            .unwrap_or(false),
        "#text-tool-download should expose a localized aria-label"
    );
    assert!(
        attr_value(download, "title")
            .map(|value| value.contains("下载结果"))
            .unwrap_or(false),
        "#text-tool-download should expose a localized title"
    );

    let copy = tag_with_id(INDEX_HTML, "text-tool-copy");
    let swap = tag_with_id(INDEX_HTML, "text-tool-swap");
    assert!(copy.contains(" disabled"));
    assert!(swap.contains(" disabled"));
    assert_eq!(attr_value(copy, "type"), Some("button"));
    assert_eq!(attr_value(swap, "type"), Some("button"));
}

#[test]
fn text_tools_file_load_validation_and_download_js_contract() {
    for marker in [
        "const TEXT_TOOL_MAX_FILE_BYTES = 2 * 1024 * 1024;",
        "function textToolDownloadFilename(tool, now = new Date()) {",
        "const safeTool = TEXT_TOOLS.includes(tool) ? tool : \"base64\";",
        "const stamp = now.toISOString().replace(/[-:]/g, \"\").replace(/\\.\\d+Z$/, \"Z\");",
        "return `fnet-text-${safeTool}-${stamp}.txt`;",
        "function textToolFileSize(bytes) {",
        "if (bytes < 1024) return `${bytes} B`;",
        "if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;",
        "return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;",
        "function textToolStatus(message) {",
        "function setTextToolFileBusy(busy) {",
        "load.disabled = true;",
        "load.setAttribute(\"aria-busy\", \"true\");",
        "load.disabled = false;",
        "load.removeAttribute(\"aria-busy\");",
        "load.focus({ preventScroll: true });",
        "async function loadTextToolFile(file) {",
        "if (!file) return;",
        "file.size > TEXT_TOOL_MAX_FILE_BYTES",
        "formatMessage(\"text_tool_err_file_too_large\", {",
        "size: textToolFileSize(file.size),",
        "bytes: file.size,",
        "limit: textToolFileSize(TEXT_TOOL_MAX_FILE_BYTES),",
        "size: textToolFileSize(buffer.byteLength),",
        "bytes: buffer.byteLength,",
        "buffer = await file.arrayBuffer();",
        "if (seq !== textToolFileSeq) return;",
        "buffer.byteLength > TEXT_TOOL_MAX_FILE_BYTES",
        "new TextDecoder(\"utf-8\", { fatal: true }).decode(buffer)",
        "text_tool_err_file_utf8",
        "text_tool_err_file_read",
        "if (input) input.value = text;",
        "state.textToolSeq += 1;",
        "resetTextToolOutput();",
        "formatMessage(\"text_tool_file_loaded\", { name: file.name || \"\" })",
        "function downloadTextTool() {",
        "downloadText(textToolDownloadFilename(tool), state.textToolResult, \"text/plain;charset=utf-8\");",
        "text_tool_download_empty",
        "download.disabled = !hasResult;",
        "load.addEventListener(\"click\", () => fileInput.click());",
        "fileInput.addEventListener(\"change\", () => {",
        "const file = fileInput.files && fileInput.files[0];",
        "fileInput.value = \"\";",
        "loadTextToolFile(file);",
        "download.addEventListener(\"click\", downloadTextTool);",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing text tool file marker {marker}"
        );
    }

    let load_fn = slice_between(
        APP_JS,
        "async function loadTextToolFile(file) {",
        "function downloadTextTool() {",
    );
    let cancel_guard = load_fn
        .find("if (!file) return;")
        .expect("loadTextToolFile should ignore cancelled selections");
    let size_check = load_fn
        .find("file.size > TEXT_TOOL_MAX_FILE_BYTES")
        .expect("loadTextToolFile should enforce the size limit");
    let read_call = load_fn
        .find("await file.arrayBuffer()")
        .expect("loadTextToolFile should read the file bytes");
    let utf8_decode = load_fn
        .find("new TextDecoder(\"utf-8\", { fatal: true }).decode(buffer)")
        .expect("loadTextToolFile must decode UTF-8 strictly without replacement");
    let assign_input = load_fn
        .find("if (input) input.value = text;")
        .expect("loadTextToolFile should fill #text-tool-input");
    let clear_result = load_fn
        .find("resetTextToolOutput();")
        .expect("loadTextToolFile should clear the previous result on success");
    assert!(
        cancel_guard < size_check
            && size_check < read_call
            && read_call < utf8_decode
            && utf8_decode < assign_input
            && assign_input < clear_result,
        "file load validation order must be cancel guard -> size -> read -> strict UTF-8 -> input -> clear result"
    );
    assert!(
        !load_fn.contains("fatal: false") && !load_fn.contains("replacement"),
        "non-UTF-8 files must fail instead of decoding with replacement characters"
    );
    let read_error_pos = load_fn
        .find("text_tool_err_file_read")
        .expect("loadTextToolFile should report read failures");
    let utf8_error_pos = load_fn
        .find("text_tool_err_file_utf8")
        .expect("loadTextToolFile should report non-UTF-8 files");
    let success_pos = load_fn
        .find("text_tool_file_loaded")
        .expect("loadTextToolFile should report success in the live region");
    assert!(
        utf8_error_pos < assign_input && assign_input < success_pos,
        "UTF-8 errors must be reported before touching the input; success updates status after loading"
    );
    assert!(
        read_error_pos < utf8_error_pos || read_error_pos < assign_input,
        "read errors should be handled before success"
    );

    let sync_fn = slice_between(
        APP_JS,
        "function syncTextToolUI() {",
        "function setTextToolBusy(busy) {",
    );
    for marker in [
        "const hasResult = typeof state.textToolResult === \"string\" && !state.textToolError;",
        "if (copy) copy.disabled = !hasResult;",
        "if (swap) swap.disabled = !hasResult;",
        "if (download) download.disabled = !hasResult;",
    ] {
        assert!(
            sync_fn.contains(marker),
            "syncTextToolUI should keep copy/swap/download state in sync: missing {marker}"
        );
    }

    let download_fn = slice_between(
        APP_JS,
        "function downloadTextTool() {",
        "function bindTextTools() {",
    );
    assert!(
        download_fn.contains("typeof state.textToolResult !== \"string\" || state.textToolError"),
        "downloadTextTool should guard against missing results or errors"
    );
    assert!(
        download_fn.contains("textToolDownloadFilename(tool)"),
        "downloadTextTool should build a filename with tool name and timestamp"
    );
    assert!(
        download_fn.contains("state.textToolResult"),
        "downloadTextTool should export the computed result"
    );
    assert!(
        !download_fn.contains("#text-tool-input"),
        "downloadTextTool must not read the input field instead of the result"
    );

    let bind_fn = slice_between(APP_JS, "function bindTextTools() {", "async function runDecode() {");
    let reset_pos = bind_fn
        .find("fileInput.value = \"\";")
        .expect("change handler should reset input.value so the same file can be picked again");
    let load_pos = bind_fn
        .find("loadTextToolFile(file);")
        .expect("change handler should pass the selected file to loadTextToolFile");
    assert!(
        reset_pos < load_pos,
        "input.value should reset before reading so repeat selections fire change"
    );
    assert!(
        bind_fn.contains("(event.ctrlKey || event.metaKey) && event.key === \"Enter\""),
        "Ctrl/Cmd+Enter shortcut must remain bound"
    );
}

#[test]
fn text_tools_file_load_download_i18n_and_responsive_css_contract() {
    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "text_tool_load",
        "text_tool_load_aria",
        "text_tool_download",
        "text_tool_download_aria",
        "text_tool_downloaded",
        "text_tool_download_empty",
        "text_tool_file_loading",
        "text_tool_file_loaded",
        "text_tool_err_file_too_large",
        "text_tool_err_file_utf8",
        "text_tool_err_file_read",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    for (zh_line, en_line) in [
        (
            "text_tool_load: \"载入文件\"",
            "text_tool_load: \"Load file\"",
        ),
        (
            "text_tool_load_aria: \"载入文件（最大 2 MiB）\"",
            "text_tool_load_aria: \"Load file (max 2 MiB)\"",
        ),
        (
            "text_tool_download: \"下载结果\"",
            "text_tool_download: \"Download result\"",
        ),
        (
            "text_tool_download_aria: \"下载结果（UTF-8 文本文件）\"",
            "text_tool_download_aria: \"Download result (UTF-8 text file)\"",
        ),
        (
            "text_tool_downloaded: \"结果已下载\"",
            "text_tool_downloaded: \"Result downloaded\"",
        ),
        (
            "text_tool_download_empty: \"还没有可下载的结果\"",
            "text_tool_download_empty: \"Nothing to download yet\"",
        ),
        (
            "text_tool_file_loading: \"正在读取文件…\"",
            "text_tool_file_loading: \"Reading file…\"",
        ),
        (
            "text_tool_file_loaded: \"已载入文件：{name}\"",
            "text_tool_file_loaded: \"Loaded file: {name}\"",
        ),
        (
            "text_tool_err_file_too_large: \"文件过大：{size}（{bytes} 字节），最大支持 {limit}\"",
            "text_tool_err_file_too_large: \"File is too large: {size} ({bytes} bytes); maximum is {limit}\"",
        ),
        (
            "text_tool_err_file_utf8: \"文件不是有效的 UTF-8 文本\"",
            "text_tool_err_file_utf8: \"File is not valid UTF-8 text\"",
        ),
        (
            "text_tool_err_file_read: \"读取文件失败：{error}\"",
            "text_tool_err_file_read: \"Failed to read file: {error}\"",
        ),
    ] {
        assert!(
            zh_section.contains(zh_line),
            "zh dictionary missing expected text {zh_line}"
        );
        assert!(
            en_section.contains(en_line),
            "en dictionary missing expected text {en_line}"
        );
    }

    for marker in [
        "#text-tool-load[aria-busy=\"true\"],",
        "#text-tool-download[aria-busy=\"true\"] { cursor: progress; }",
        "button:disabled { opacity: .45; cursor: not-allowed; }",
        "button:focus-visible",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing text tool file marker {marker}"
        );
    }
    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    for marker in [
        ".text-utility .findings-actions { gap: 4px; }",
        ".text-utility .findings-actions button.small { flex: 1 1 calc(50% - 4px); min-width: 0; white-space: normal; }",
        ".text-tool-input, .text-tool-output { min-height: 84px; }",
    ] {
        assert!(
            mobile.contains(marker),
            "mobile breakpoint is missing text tool file marker {marker}"
        );
    }
    let file_css = slice_between(
        STYLE_CSS,
        "#text-tool-load[aria-busy=\"true\"],",
        "button.ghost:disabled:hover {",
    );
    assert!(
        !file_css.contains("color:") && !file_css.contains("background:"),
        "new text tool button CSS should rely on theme tokens, not hard-coded colors"
    );
}

#[test]
fn batch_annotation_controls_dom_and_i18n_contract() {
    let bar = tag_with_id(INDEX_HTML, "findings-batch-bar");
    assert_eq!(attr_value(bar, "role"), Some("group"));
    assert_eq!(attr_value(bar, "aria-label"), Some("批量标注选中结果"));
    assert_eq!(
        attr_value(bar, "data-i18n-aria-label"),
        Some("ann_batch_group_label")
    );
    let toolbar_pos = INDEX_HTML.find("<div class=\"findings-toolbar\">").unwrap();
    let bar_pos = INDEX_HTML.find("id=\"findings-batch-bar\"").unwrap();
    let flag_bar_pos = INDEX_HTML.find("<div id=\"flag-bar\"").unwrap();
    let findings_pos = INDEX_HTML.find("id=\"findings\"").unwrap();
    assert!(
        toolbar_pos < bar_pos && bar_pos < flag_bar_pos && flag_bar_pos < findings_pos,
        "batch annotation bar should sit between the toolbar and the findings table"
    );
    assert_eq!(
        attr_value(tag_with_id(INDEX_HTML, "findings-batch-count"), "aria-live"),
        Some("polite")
    );

    for (id, action, key, title_key, label, title) in [
        (
            "findings-batch-confirm",
            "confirmed",
            "ann_batch_confirm",
            "ann_batch_confirm_title",
            "标为已确认",
            "将选中的结果标为已确认",
        ),
        (
            "findings-batch-false-positive",
            "false_positive",
            "ann_batch_false_positive",
            "ann_batch_false_positive_title",
            "标为误报",
            "将选中的结果标为误报",
        ),
        (
            "findings-batch-starred",
            "starred",
            "ann_batch_starred",
            "ann_batch_starred_title",
            "标为星标",
            "将选中的结果标为星标",
        ),
        (
            "findings-batch-clear",
            "clear",
            "ann_batch_clear",
            "ann_batch_clear_title",
            "清除标注",
            "清除选中结果的标注",
        ),
    ] {
        let tag = tag_with_id(INDEX_HTML, id);
        assert_eq!(attr_value(tag, "type"), Some("button"), "{id} type");
        assert_eq!(
            attr_value(tag, "data-ann-batch"),
            Some(action),
            "{id} action"
        );
        assert_eq!(attr_value(tag, "data-i18n"), Some(key), "{id} i18n");
        assert_eq!(attr_value(tag, "aria-label"), Some(title), "{id} aria-label");
        assert_eq!(
            attr_value(tag, "data-i18n-aria-label"),
            Some(title_key),
            "{id} aria-label hook"
        );
        assert_eq!(attr_value(tag, "title"), Some(title), "{id} title");
        assert_eq!(
            attr_value(tag, "data-i18n-title"),
            Some(title_key),
            "{id} title hook"
        );
        assert!(tag.contains(" disabled"), "{id} should start disabled");
        let button_html = slice_between(
            INDEX_HTML,
            &format!("id=\"{id}\""),
            "</button>",
        );
        assert!(
            button_html.contains(&format!(">{label}")),
            "{id} should expose visible label {label}"
        );
    }

    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "ann_batch_label",
        "ann_batch_group_label",
        "ann_batch_selected",
        "ann_batch_none",
        "ann_batch_confirm",
        "ann_batch_false_positive",
        "ann_batch_starred",
        "ann_batch_clear",
        "ann_batch_confirm_title",
        "ann_batch_false_positive_title",
        "ann_batch_starred_title",
        "ann_batch_clear_title",
        "ann_batch_saved",
        "ann_batch_cleared",
        "ann_batch_failed",
        "ann_batch_no_selection",
        "ann_batch_no_job",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    for (zh_line, en_line) in [
        (
            "ann_batch_label: \"批量标注\"",
            "ann_batch_label: \"Batch annotate\"",
        ),
        (
            "ann_batch_group_label: \"批量标注选中结果\"",
            "ann_batch_group_label: \"Batch annotate selected findings\"",
        ),
        (
            "ann_batch_selected: \"已选 {count} 条\"",
            "ann_batch_selected: \"{count} selected\"",
        ),
        (
            "ann_batch_none: \"未选择\"",
            "ann_batch_none: \"None selected\"",
        ),
        (
            "ann_batch_confirm: \"标为已确认\"",
            "ann_batch_confirm: \"Mark confirmed\"",
        ),
        (
            "ann_batch_false_positive: \"标为误报\"",
            "ann_batch_false_positive: \"Mark false positive\"",
        ),
        (
            "ann_batch_starred: \"标为星标\"",
            "ann_batch_starred: \"Mark starred\"",
        ),
        (
            "ann_batch_clear: \"清除标注\"",
            "ann_batch_clear: \"Clear annotation\"",
        ),
        (
            "ann_batch_confirm_title: \"将选中的结果标为已确认\"",
            "ann_batch_confirm_title: \"Mark selected findings as confirmed\"",
        ),
        (
            "ann_batch_false_positive_title: \"将选中的结果标为误报\"",
            "ann_batch_false_positive_title: \"Mark selected findings as false positives\"",
        ),
        (
            "ann_batch_starred_title: \"将选中的结果标为星标\"",
            "ann_batch_starred_title: \"Mark selected findings as starred\"",
        ),
        (
            "ann_batch_clear_title: \"清除选中结果的标注\"",
            "ann_batch_clear_title: \"Clear annotations on selected findings\"",
        ),
        (
            "ann_batch_saved: \"已更新 {count} 条结果的标注\"",
            "ann_batch_saved: \"Updated annotations for {count} finding(s)\"",
        ),
        (
            "ann_batch_cleared: \"已清除 {count} 条结果的标注\"",
            "ann_batch_cleared: \"Cleared annotations for {count} finding(s)\"",
        ),
        (
            "ann_batch_failed: \"批量标注失败：{error}\"",
            "ann_batch_failed: \"Batch annotation failed: {error}\"",
        ),
        (
            "ann_batch_no_selection: \"请先勾选要标注的结果\"",
            "ann_batch_no_selection: \"Select findings to annotate first\"",
        ),
        (
            "ann_batch_no_job: \"还没有可标注的分析任务\"",
            "ann_batch_no_job: \"No analysis job available\"",
        ),
    ] {
        assert!(
            zh_section.contains(zh_line),
            "zh dictionary is missing batch annotation text: {zh_line}"
        );
        assert!(
            en_section.contains(en_line),
            "en dictionary is missing batch annotation text: {en_line}"
        );
    }
}

#[test]
fn batch_annotation_logic_css_and_responsive_contract() {
    let indicators = slice_between(
        APP_JS,
        "function updateSelectionIndicators()",
        "function applySelectionToRenderedRows()",
    );
    assert!(
        indicators.contains("updateBatchAnnotationControls();"),
        "selection updates should refresh batch annotation controls"
    );

    let controls = slice_between(
        APP_JS,
        "function updateBatchAnnotationControls()",
        "async function batchAnnotate(status, button)",
    );
    for marker in [
        "const count = state.findingsSelected.size;",
        "const busy = Boolean(state.findingsBatchBusy);",
        "const hasJob = Boolean(state.findingsJob || state.jobId);",
        "bar.setAttribute(\"aria-busy\", \"true\")",
        "bar.removeAttribute(\"aria-busy\")",
        "t(\"ann_batch_selected\").replace(\"{count}\", String(count))",
        "t(\"ann_batch_none\")",
        "$$(\"#findings-batch-bar [data-ann-batch]\").forEach((button) => {",
        "button.disabled = busy || count === 0 || !hasJob;",
    ] {
        assert!(
            controls.contains(marker),
            "updateBatchAnnotationControls is missing {marker}"
        );
    }

    let batch = slice_between(
        APP_JS,
        "async function batchAnnotate(status, button)",
        "function selectedFindingItems()",
    );
    for marker in [
        "if (state.findingsBatchBusy) return;",
        "const items = selectedFindingItems();",
        "const job = state.findingsJob || state.jobId || packetJob();",
        "const restoreFocus = Boolean(button) && document.activeElement === button;",
        "state.findingsBatchBusy = true;",
        "if (button) button.setAttribute(\"aria-busy\", \"true\");",
        "await api(\"/api/annotations/batch\", {",
        "method: \"POST\",",
        "body: { job, seqs, status },",
        "const updated = new Set((Array.isArray(result.updated) ? result.updated : seqs)",
        "if ((state.findingsJob || state.jobId || \"\") === job) {",
        "state.findings = state.findings.map((item) => {",
        "next.annotation = record;",
        "delete next.annotation;",
        "renderFindings();",
        "const message = (status ? t(\"ann_batch_saved\") : t(\"ann_batch_cleared\"))",
        "toast(message, \"good\", 2000);",
        "toast(t(\"ann_batch_failed\").replace(\"{error}\", () => detail), \"error\", 7000);",
        "state.findingsBatchBusy = false;",
        "if (button) button.removeAttribute(\"aria-busy\");",
        "updateBatchAnnotationControls();",
    ] {
        assert!(
            batch.contains(marker),
            "batchAnnotate is missing marker {marker}"
        );
    }
    assert!(
        !batch.contains("findingsSelected =") && !batch.contains("findingsSelected.delete")
            && !batch.contains("findingsSelected.clear"),
        "batch annotate must keep the current selection on success and failure"
    );
    assert!(
        batch.contains("if (!items.length) {")
            && batch.contains("toast(t(\"ann_batch_no_selection\"), \"warn\");"),
        "empty selection should show a warning toast"
    );

    let listener = slice_between(
        APP_JS,
        "const batchBar = $(\"#findings-batch-bar\");",
        "const findingsJson = $(\"#findings-json\");",
    );
    for marker in [
        "batchBar.addEventListener(\"click\", (event) => {",
        "const button = event.target.closest(\"[data-ann-batch]\");",
        "if (!button || button.disabled) return;",
        "const action = button.dataset.annBatch || \"\";",
        "batchAnnotate(action === \"clear\" ? \"\" : action, button);",
    ] {
        assert!(
            listener.contains(marker),
            "batch annotation click handler is missing {marker}"
        );
    }
    assert!(
        APP_JS.contains("await api(\"/api/annotations\", {")
            && APP_JS.contains("$(\"#findings-annotation\").addEventListener(\"change\", () => {")
            && APP_JS.contains("await loadFindings(job, { quiet: true });"),
        "single annotation dialog and annotation filter handlers must stay intact"
    );

    let batch_css = slice_between(STYLE_CSS, ".findings-batch-bar {", ".flag-bar {");
    for marker in [
        ".findings-batch-bar {",
        "display: flex;",
        "flex-wrap: wrap;",
        "min-width: 0;",
        "background: var(--surface);",
        "border: 1px solid var(--line);",
        ".findings-batch-bar[aria-busy=\"true\"] { cursor: progress; }",
        ".findings-batch-actions {",
        ".findings-batch-actions button.small { height: 28px; }",
        ".findings-batch-actions button[aria-busy=\"true\"] { cursor: progress; }",
        "var(--accent2)",
        "var(--danger)",
        "var(--warn)",
        "var(--accent)",
        "var(--ok-soft)",
        "var(--danger-soft)",
        "var(--warn-soft)",
        "var(--accent-soft)",
    ] {
        assert!(
            batch_css.contains(marker),
            "style.css batch annotation CSS is missing {marker}"
        );
    }
    assert!(
        !batch_css.contains('#'),
        "batch annotation CSS should use theme tokens, not hard-coded hex colors"
    );
    assert!(STYLE_CSS.contains("button:focus-visible"));

    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    for marker in [
        ".findings-batch-bar { padding: 7px 8px; }",
        ".findings-batch-actions { width: 100%; }",
        ".findings-batch-actions button.small {",
        "flex: 1 1 calc(50% - 4px);",
        "min-width: 0;",
        "white-space: normal;",
    ] {
        assert!(
            mobile.contains(marker),
            "mobile breakpoint is missing batch annotation marker {marker}"
        );
    }
}

#[test]
fn jwt_text_tool_signature_verify_dom_and_controls_contract() {
    for id in [
        "jwt-verify-panel",
        "jwt-verify-title",
        "jwt-verify-alg",
        "jwt-verify-secret",
        "jwt-verify-public-key",
        "jwt-verify-run",
        "jwt-verify-hint",
        "jwt-verify-status",
    ] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "index.html is missing #{id}"
        );
    }

    let panel = tag_with_id(INDEX_HTML, "jwt-verify-panel");
    assert!(panel.starts_with("<div"), "#jwt-verify-panel should be a div");
    assert!(
        panel.contains(" hidden"),
        "#jwt-verify-panel should start hidden until the JWT tool is selected"
    );
    assert_eq!(attr_value(panel, "role"), Some("group"));
    assert_eq!(attr_value(panel, "aria-labelledby"), Some("jwt-verify-title"));

    let title = tag_with_id(INDEX_HTML, "jwt-verify-title");
    assert_eq!(
        attr_value(title, "data-i18n"),
        Some("text_tool_jwt_verify_title")
    );
    let alg = tag_with_id(INDEX_HTML, "jwt-verify-alg");
    assert_eq!(
        attr_value(alg, "data-i18n"),
        Some("text_tool_jwt_verify_alg_idle")
    );

    let secret = tag_with_id(INDEX_HTML, "jwt-verify-secret");
    assert!(secret.starts_with("<input"), "#jwt-verify-secret should be an input");
    assert_eq!(
        attr_value(secret, "type"),
        Some("password"),
        "HMAC secret input must be type=password"
    );
    assert_eq!(attr_value(secret, "autocomplete"), Some("off"));
    assert_eq!(attr_value(secret, "spellcheck"), Some("false"));
    assert_eq!(
        attr_value(secret, "data-i18n-aria-label"),
        Some("text_tool_jwt_verify_secret_label")
    );
    assert_eq!(
        attr_value(secret, "data-i18n-placeholder"),
        Some("text_tool_jwt_verify_secret_ph")
    );
    assert_eq!(attr_value(secret, "aria-describedby"), Some("jwt-verify-hint"));

    let pubkey = tag_with_id(INDEX_HTML, "jwt-verify-public-key");
    assert!(
        pubkey.starts_with("<textarea"),
        "#jwt-verify-public-key should be a textarea for multi-line PEM input"
    );
    assert_eq!(attr_value(pubkey, "autocomplete"), Some("off"));
    assert_eq!(attr_value(pubkey, "spellcheck"), Some("false"));
    assert_eq!(
        attr_value(pubkey, "data-i18n-aria-label"),
        Some("text_tool_jwt_verify_pubkey_label")
    );
    assert_eq!(
        attr_value(pubkey, "data-i18n-placeholder"),
        Some("text_tool_jwt_verify_pubkey_ph")
    );
    assert_eq!(attr_value(pubkey, "aria-describedby"), Some("jwt-verify-hint"));

    let run = tag_with_id(INDEX_HTML, "jwt-verify-run");
    assert_eq!(attr_value(run, "type"), Some("button"));
    assert_eq!(
        attr_value(run, "data-i18n"),
        Some("text_tool_jwt_verify_button")
    );
    assert_eq!(attr_value(run, "aria-describedby"), Some("jwt-verify-status"));

    let hint = tag_with_id(INDEX_HTML, "jwt-verify-hint");
    assert_eq!(attr_value(hint, "data-i18n"), Some("text_tool_jwt_verify_hint"));

    let status = tag_with_id(INDEX_HTML, "jwt-verify-status");
    assert_eq!(attr_value(status, "role"), Some("status"));
    assert_eq!(attr_value(status, "aria-live"), Some("polite"));
    assert_eq!(attr_value(status, "aria-atomic"), Some("true"));

    // The panel lives inside the utility card and the 8-tool tab bar stays intact.
    let utility = slice_between(INDEX_HTML, "id=\"text-utility\"", "id=\"text-tool-status\"");
    assert!(
        utility.contains("id=\"jwt-verify-panel\"")
            && utility.contains("id=\"jwt-verify-secret\"")
            && utility.contains("id=\"jwt-verify-public-key\"")
            && utility.contains("id=\"jwt-verify-status\""),
        "verify panel controls should stay inside #text-utility"
    );
    let tabs = slice_between(
        INDEX_HTML,
        "id=\"text-tool-tabs\"",
        "class=\"text-tool-controls\"",
    );
    assert_eq!(
        tabs.matches("data-text-tool=\"").count(),
        8,
        "adding signature verification must not add or remove text tools"
    );

    for marker in [
        "function renderJwtVerify() {",
        "if (panel) panel.hidden = tool !== \"jwt\";",
        "function clearJwtVerifyState() {",
        "function resetJwtVerify() {",
        "if (secret) secret.value = \"\";",
        "if (pubkey) pubkey.value = \"\";",
        "const verifyRun = $(\"#jwt-verify-run\");",
        "if (verifyRun) verifyRun.addEventListener(\"click\", verifyJwtFromButton);",
        "for (const id of [\"jwt-verify-secret\", \"jwt-verify-public-key\"]) {",
        "clearJwtVerifyState();",
        "renderJwtVerify();",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing JWT verify UI marker {marker}"
        );
    }

    let select_fn = slice_between(
        APP_JS,
        "function selectTextTool(tool) {",
        "function selectTextToolOp(op) {",
    );
    assert!(
        select_fn.contains("if (changed) resetJwtVerify();"),
        "switching text tools should reset JWT verification state and key inputs"
    );
    let clear_fn = slice_between(
        APP_JS,
        "function clearTextTool() {",
        "function textToolDownloadFilename(",
    );
    assert!(
        clear_fn.contains("resetJwtVerify();"),
        "clearing the text tool should reset JWT verification state and key inputs"
    );
    let bind_fn = slice_between(
        APP_JS,
        "function bindTextTools() {",
        "async function runDecode() {",
    );
    for marker in [
        "verifyRun.addEventListener(\"click\", verifyJwtFromButton);",
        "field.addEventListener(\"input\", () => {",
        "input.addEventListener(\"input\", () => {",
    ] {
        assert!(
            bind_fn.contains(marker),
            "bindTextTools is missing verify interaction {marker}"
        );
    }
    assert!(
        !bind_fn.contains("localStorage") && !bind_fn.contains("saveConfig"),
        "JWT verification inputs must never be persisted to local storage or config"
    );

    let copy_fn = slice_between(
        APP_JS,
        "async function copyTextTool() {",
        "function clearTextTool() {",
    );
    assert!(
        copy_fn.contains("navigator.clipboard.writeText(state.textToolResult)"),
        "copy must only write the decoded result, never verification keys or status"
    );
    let download_fn = slice_between(
        APP_JS,
        "function downloadTextTool() {",
        "function bindTextTools() {",
    );
    assert!(
        download_fn.contains("downloadText(textToolDownloadFilename(tool), state.textToolResult, \"text/plain;charset=utf-8\");"),
        "download must only write the decoded result, never verification keys or status"
    );
}

#[test]
fn jwt_text_tool_signature_verify_logic_and_algorithms_contract() {
    let verify_core = slice_between(
        APP_JS,
        "const JWT_HMAC_ALGS = { HS256: \"SHA-256\", HS384: \"SHA-384\", HS512: \"SHA-512\" };",
        "function renderTextToolOutput() {",
    );
    for marker in [
        "const JWT_RSA_ALGS = { RS256: \"SHA-256\", RS384: \"SHA-384\", RS512: \"SHA-512\" };",
        "const JWT_VERIFY_KIND_KEYS = {",
        "const JWT_VERIFY_TONES = {",
        "function jwtVerifyMessage(result) {",
        "function parseJwtForVerify(input) {",
        "const signature = signatureSeg ? base64UrlToBytes(signatureSeg, \"Signature\") : new Uint8Array(0);",
        "function jwtDerLength(length) {",
        "function jwtDerWrap(tag, content) {",
        "function jwtPkcs1ToSpki(pkcs1) {",
        "const algorithm = [",
        "function pemToDer(pem) {",
        "const match = text.match(/^-----BEGIN ([A-Z0-9 ]+)-----([\\s\\S]*?)-----END \\1-----$/);",
        "if (label !== \"PUBLIC KEY\" && label !== \"RSA PUBLIC KEY\") {",
        "return label === \"RSA PUBLIC KEY\" ? jwtPkcs1ToSpki(der) : der;",
        "function jwtSubtleCrypto() {",
        "const subtle = cryptoObj ? cryptoObj.subtle : null;",
        "typeof subtle.importKey !== \"function\" || typeof subtle.verify !== \"function\"",
        "async function verifyJwtSignature(input, secret, publicKey) {",
        "token = parseJwtForVerify(input);",
        "const alg = typeof token.header.alg === \"string\" ? token.header.alg : \"\";",
        "if (alg && alg.toLowerCase() === \"none\") {",
        "return { kind: \"unsigned\", alg, params: {} };",
        "const hmacHash = JWT_HMAC_ALGS[alg];",
        "const rsaHash = JWT_RSA_ALGS[alg];",
        "if (!hmacHash && !rsaHash) {",
        "return { kind: \"unsupported\", alg, params: { alg } };",
        "if (secretText.length === 0) {",
        "return { kind: \"missing_key\", alg, params: { alg } };",
        "if (!keyText.trim()) {",
        "return { kind: \"unavailable\", alg, params: {} };",
        "const signingInput = utf8Encode(`${token.headerSeg}.${token.payloadSeg}`);",
        "key = await subtle.importKey(",
        "\"raw\",",
        "utf8Encode(secretText),",
        "{ name: \"HMAC\", hash: hmacHash },",
        "[\"verify\"],",
        "const ok = await subtle.verify(\"HMAC\", key, token.signature, signingInput);",
        "return { kind: ok ? \"verified\" : \"mismatch\", alg, params: { alg } };",
        "\"spki\",",
        "der,",
        "{ name: \"RSASSA-PKCS1-v1_5\", hash: rsaHash },",
        "const ok = await subtle.verify(\"RSASSA-PKCS1-v1_5\", key, token.signature, signingInput);",
        "new JwtVerifyError(\"bad_key_pem\"",
        "kind: \"bad_key_import\"",
        "kind: \"token_error\"",
        "kind: \"failed\"",
        "async function verifyJwtFromButton() {",
        "async function runJwtVerify(input) {",
        "function clearJwtVerifyState() {",
        "function renderJwtVerify() {",
        "status.dataset.state = JWT_VERIFY_TONES[result.kind] || \"error\";",
    ] {
        assert!(
            verify_core.contains(marker),
            "JWT signature verification implementation is missing {marker}"
        );
    }

    // Algorithm dispatch and failure ordering: none -> supported alg -> missing key -> Web Crypto.
    let none_check = verify_core
        .find("if (alg && alg.toLowerCase() === \"none\") {")
        .expect("verify must special-case alg=none");
    let supported_check = verify_core
        .find("const hmacHash = JWT_HMAC_ALGS[alg];")
        .expect("verify must dispatch HMAC algorithms");
    let rsa_check = verify_core
        .find("const rsaHash = JWT_RSA_ALGS[alg];")
        .expect("verify must dispatch RSA algorithms");
    let unsupported_branch = verify_core
        .find("return { kind: \"unsupported\", alg, params: { alg } };")
        .expect("verify must reject unsupported algorithms");
    let missing_key_branch = verify_core
        .find("if (secretText.length === 0) {")
        .expect("verify must report missing HMAC keys");
    let unavailable_branch = verify_core
        .find("return { kind: \"unavailable\", alg, params: {} };")
        .expect("verify must report unavailable Web Crypto");
    let hmac_import = verify_core
        .find("\"raw\",")
        .expect("HMAC verification must import the secret as a raw key");
    let hmac_verify = verify_core
        .find("const ok = await subtle.verify(\"HMAC\", key, token.signature, signingInput);")
        .expect("HMAC verification must use subtle.verify");
    let rsa_import = verify_core
        .find("\"spki\",")
        .expect("RSA verification must import the PEM as an SPKI key");
    let rsa_verify = verify_core
        .find("const ok = await subtle.verify(\"RSASSA-PKCS1-v1_5\", key, token.signature, signingInput);")
        .expect("RSA verification must use subtle.verify");
    assert!(
        none_check < supported_check
            && supported_check < rsa_check
            && rsa_check < unsupported_branch
            && unsupported_branch < missing_key_branch
            && missing_key_branch < unavailable_branch
            && unavailable_branch < hmac_import
            && hmac_import < hmac_verify
            && hmac_verify < rsa_import
            && rsa_import < rsa_verify,
        "verification should handle alg=none, algorithm support, missing keys, Web Crypto availability, then import/verify"
    );
    assert_eq!(
        verify_core.matches("subtle.verify(").count(),
        2,
        "signature comparison must be delegated to Web Crypto subtle.verify for HMAC and RSA"
    );
    assert_eq!(
        verify_core.matches("subtle.importKey(").count(),
        2,
        "keys must be imported through Web Crypto subtle.importKey"
    );
    for forbidden in [
        "timingSafeEqual",
        "token.signature ===",
        "=== token.signature",
        "signatureBytes",
    ] {
        assert!(
            !verify_core.contains(forbidden),
            "signature verification must not hand-roll comparisons ({forbidden})"
        );
    }

    // Verification results stay isolated from decode output, copy/download and persistence.
    for forbidden in [
        "state.textToolResult",
        "state.textToolError",
        "setTextToolSuccess",
        "showTextToolError",
        "localStorage",
        "sessionStorage",
        "saveConfig",
        "navigator.clipboard",
        "downloadText",
    ] {
        assert!(
            !verify_core.contains(forbidden),
            "JWT verification must not touch decode output or persistence ({forbidden})"
        );
    }
    let run_verify = slice_between(
        &verify_core,
        "async function runJwtVerify(input) {",
        "function clearJwtVerifyState() {",
    );
    assert!(
        run_verify.contains("state.jwtVerify = result;")
            && !run_verify.contains("secret:")
            && !run_verify.contains("publicKey:"),
        "runJwtVerify should store only the verification result, never the secret or public key"
    );

    let run_fn = slice_between(
        APP_JS,
        "async function runTextTool() {",
        "function swapTextTool() {",
    );
    let set_success = run_fn
        .find("setTextToolSuccess(result);")
        .expect("runTextTool should publish decode output");
    let verify_call = run_fn
        .find("if (tool === \"jwt\") runJwtVerify(input).catch(() => {});")
        .expect("runTextTool should trigger JWT verification without replacing decode output");
    assert!(
        set_success < verify_call,
        "decode output must be published before verification runs, so verification cannot block or replace it"
    );
    assert!(
        run_fn.contains("else if (tool === \"jwt\") result = decodeJwt(input);"),
        "JWT decode path must stay unchanged"
    );
    let error_fn = slice_between(
        APP_JS,
        "function showTextToolError(error) {",
        "async function runTextTool() {",
    );
    assert!(
        error_fn.contains("if (state.textTool === \"jwt\") clearJwtVerifyState();"),
        "decode errors should clear stale JWT verification state"
    );
    let button_fn = slice_between(
        APP_JS,
        "async function verifyJwtFromButton() {",
        "async function runJwtVerify(input) {",
    );
    assert!(
        button_fn.contains("await runJwtVerify(input);")
            && !button_fn.contains("decodeJwt")
            && !button_fn.contains("state.textToolResult"),
        "the verify button must only run verification and never rewrite decode output"
    );
}

#[test]
fn jwt_text_tool_signature_verify_i18n_and_responsive_css_contract() {
    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "text_tool_jwt_verify_title",
        "text_tool_jwt_verify_alg_idle",
        "text_tool_jwt_verify_alg",
        "text_tool_jwt_verify_alg_unknown",
        "text_tool_jwt_verify_secret_label",
        "text_tool_jwt_verify_secret_ph",
        "text_tool_jwt_verify_pubkey_label",
        "text_tool_jwt_verify_pubkey_ph",
        "text_tool_jwt_verify_button",
        "text_tool_jwt_verify_hint",
        "text_tool_jwt_verify_ok",
        "text_tool_jwt_verify_mismatch",
        "text_tool_jwt_verify_unsigned",
        "text_tool_jwt_verify_missing_key",
        "text_tool_jwt_verify_unsupported",
        "text_tool_jwt_verify_pem_reason_missing",
        "text_tool_jwt_verify_pem_reason_type",
        "text_tool_jwt_verify_pem_reason_empty",
        "text_tool_jwt_verify_pem_reason_base64",
        "text_tool_jwt_verify_bad_pubkey_pem",
        "text_tool_jwt_verify_bad_pubkey_import",
        "text_tool_jwt_verify_unavailable",
        "text_tool_jwt_verify_token_error",
        "text_tool_jwt_verify_failed",
    ] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    for (zh_line, en_line) in [
        (
            "text_tool_jwt_verify_ok: \"签名校验通过（算法：{alg}）\"",
            "text_tool_jwt_verify_ok: \"Signature verified (algorithm: {alg})\"",
        ),
        (
            "text_tool_jwt_verify_mismatch: \"签名不匹配：签名与令牌内容或密钥不一致（算法：{alg}）\"",
            "text_tool_jwt_verify_mismatch: \"Signature mismatch: the signature does not match the token or key (algorithm: {alg})\"",
        ),
        (
            "text_tool_jwt_verify_unsigned: \"alg=none 未签名令牌：不校验签名，也不视为通过\"",
            "text_tool_jwt_verify_unsigned: \"alg=none unsigned token: no signature to verify, not treated as verified\"",
        ),
        (
            "text_tool_jwt_verify_missing_key: \"缺少密钥：请填写 HMAC 密钥或 RSA 公钥（算法：{alg}）\"",
            "text_tool_jwt_verify_missing_key: \"Missing key: enter an HMAC secret or RSA public key (algorithm: {alg})\"",
        ),
        (
            "text_tool_jwt_verify_unsupported: \"不支持的签名算法：{alg}（仅支持 HS256/HS384/HS512 与 RS256/RS384/RS512）\"",
            "text_tool_jwt_verify_unsupported: \"Unsupported signature algorithm: {alg} (only HS256/HS384/HS512 and RS256/RS384/RS512 are supported)\"",
        ),
        (
            "text_tool_jwt_verify_unavailable: \"当前环境不支持 Web Crypto，无法校验签名（需在 HTTPS 或 localhost 下使用）\"",
            "text_tool_jwt_verify_unavailable: \"Web Crypto is unavailable, so signature verification cannot run (requires HTTPS or localhost)\"",
        ),
        (
            "text_tool_jwt_verify_bad_pubkey_pem: \"公钥解析失败：{reason}（请提供以 -----BEGIN PUBLIC KEY----- 或 -----BEGIN RSA PUBLIC KEY----- 开头的 PEM 公钥）\"",
            "text_tool_jwt_verify_bad_pubkey_pem: \"Public key parse failed: {reason} (provide a PEM public key starting with -----BEGIN PUBLIC KEY----- or -----BEGIN RSA PUBLIC KEY-----)\"",
        ),
        (
            "text_tool_jwt_verify_bad_pubkey_import: \"公钥解析失败：{error}（请确认是有效的 RSA SPKI 或 PKCS#1 PEM 公钥）\"",
            "text_tool_jwt_verify_bad_pubkey_import: \"Public key parse failed: {error} (make sure it is a valid RSA SPKI or PKCS#1 PEM public key)\"",
        ),
        (
            "text_tool_jwt_verify_token_error: \"无法校验：{error}\"",
            "text_tool_jwt_verify_token_error: \"Cannot verify: {error}\"",
        ),
        (
            "text_tool_jwt_verify_failed: \"签名校验失败：{error}\"",
            "text_tool_jwt_verify_failed: \"Signature verification failed: {error}\"",
        ),
    ] {
        assert!(
            zh_section.contains(zh_line),
            "zh dictionary is missing JWT verify text {zh_line}"
        );
        assert!(
            en_section.contains(en_line),
            "en dictionary is missing JWT verify text {en_line}"
        );
    }
    assert!(
        zh_section.contains("text_tool_jwt_verify_button: \"校验签名\"")
            && en_section.contains("text_tool_jwt_verify_button: \"Verify signature\""),
        "verify button label must be localized in both languages"
    );
    assert!(
        zh_section.contains("text_tool_jwt_verify_secret_label: \"HMAC 密钥（HS256/HS384/HS512，按 UTF-8 字节）\"")
            && en_section.contains("text_tool_jwt_verify_secret_label: \"HMAC secret (HS256/HS384/HS512, UTF-8 bytes)\""),
        "HMAC secret label must explain UTF-8 bytes in both languages"
    );
    assert!(
        zh_section.contains("text_tool_jwt_verify_pubkey_label: \"RSA 公钥 PEM（RS256/RS384/RS512，SPKI / PKCS#1）\"")
            && en_section.contains("text_tool_jwt_verify_pubkey_label: \"RSA public key PEM (RS256/RS384/RS512, SPKI / PKCS#1)\""),
        "RSA public key label must document SPKI/PKCS#1 PEM in both languages"
    );

    for marker in [
        ".jwt-verify {",
        ".jwt-verify[hidden] { display: none !important; }",
        ".jwt-verify-head {",
        ".jwt-verify-field {",
        ".jwt-verify-input {",
        "width: 100%;",
        "min-width: 0;",
        ".jwt-verify-pubkey { min-height: 76px; resize: vertical; }",
        ".jwt-verify-actions { display: flex; flex-wrap: wrap; gap: 6px; }",
        ".jwt-verify-hint { margin: 0; line-height: 1.6; overflow-wrap: anywhere; }",
        ".jwt-verify-status {",
        ".jwt-verify-status:not(:empty) { display: block; }",
        ".jwt-verify-status[data-state=\"ok\"] {",
        ".jwt-verify-status[data-state=\"warn\"] {",
        ".jwt-verify-status[data-state=\"error\"] {",
        "var(--accent2)",
        "var(--ok-soft)",
        "var(--warn)",
        "var(--warn-soft)",
        "var(--danger)",
        "var(--danger-soft)",
        "color-mix(",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing JWT verify marker {marker}"
        );
    }
    let verify_css = slice_between(
        STYLE_CSS,
        ".jwt-verify {",
        "#text-tool-load[aria-busy=\"true\"],",
    );
    assert!(
        !verify_css.contains('#'),
        "JWT verify CSS should rely on theme tokens instead of hard-coded hex colors"
    );
    assert!(
        STYLE_CSS.contains("input:focus-visible, textarea:focus-visible"),
        "new verify inputs must inherit the global focus-visible outline"
    );

    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    for marker in [
        ".jwt-verify { padding: 8px; }",
        ".jwt-verify-actions button { flex: 1 1 auto; }",
        ".jwt-verify-pubkey { min-height: 64px; }",
    ] {
        assert!(
            mobile.contains(marker),
            "mobile breakpoint is missing JWT verify responsive marker {marker}"
        );
    }
}

#[test]
fn visual_polish_round2_tokens_typography_and_elevation_contract() {
    for marker in [
        "--font-xs: 11px;",
        "--font-sm: 12px;",
        "--font-base: 13.5px;",
        "--font-md: 14.5px;",
        "--font-lg: 16px;",
        "--leading-tight: 1.25;",
        "--leading-normal: 1.55;",
        "--leading-relaxed: 1.7;",
        "--space-1: 4px;",
        "--space-2: 8px;",
        "--space-3: 12px;",
        "--space-4: 16px;",
        "--radius-xs: 6px;",
        "--radius-sm: 9px;",
        "--radius: 13px;",
        "--radius-lg: 18px;",
        "--radius-xl: 22px;",
        "--radius-full: 999px;",
        "--line-strong: color-mix(in srgb, var(--muted) 34%, var(--border));",
        "--control-border: color-mix(in srgb, var(--muted) 70%, var(--border));",
        "--bg-glow-1: color-mix(in srgb, var(--accent) 10%, transparent);",
        "--bg-glow-2: color-mix(in srgb, var(--accent2) 6%, transparent);",
        "--topbar-bg: color-mix(in srgb, var(--panel) 88%, transparent);",
        "--sidebar-bg: color-mix(in srgb, var(--panel) 90%, transparent);",
        "--field-shadow: inset 0 1px 2px rgba(0, 0, 0, .22);",
        "--topbar-shadow: 0 10px 30px rgba(0, 0, 0, .18);",
        "--shadow-card: inset 0 1px 0 rgba(255, 255, 255, .035), 0 1px 2px rgba(0, 0, 0, .24);",
        "--shadow-focus: 0 0 0 3px var(--accent-ring);",
        "font-variant-numeric: tabular-nums;",
        "font-optical-sizing: auto;",
        "font-kerning: normal;",
        "::-webkit-scrollbar { width: 8px; height: 8px; }",
        "scrollbar-color: color-mix(in srgb, var(--muted) 34%, transparent) transparent;",
        "background: var(--topbar-bg);",
        "box-shadow: var(--topbar-shadow);",
        "background: var(--sidebar-bg);",
        "padding: 14px 14px 12px;",
        "padding: 14px 16px 12px;",
        "box-shadow: var(--shadow-card);",
        "box-shadow: var(--field-shadow);",
        "box-shadow: 0 0 0 3px var(--accent-ring);",
        ".feature-group[open] > summary { background: color-mix(in srgb, var(--accent-soft) 26%, transparent); }",
        "font-variant-ligatures: none;",
        "font-size: 15px;",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "round 2 visual polish CSS is missing token/style marker {marker}"
        );
    }

    let light = slice_between(STYLE_CSS, "html[data-mode=\"light\"] {", "* { box-sizing: border-box; }");
    for marker in [
        "--control-border: color-mix(in srgb, var(--muted) 82%, var(--border));",
        "--bg-glow-1: color-mix(in srgb, var(--accent) 6%, transparent);",
        "--bg-glow-2: color-mix(in srgb, var(--accent2) 4%, transparent);",
        "--topbar-bg: color-mix(in srgb, var(--panel) 94%, transparent);",
        "--sidebar-bg: color-mix(in srgb, var(--panel) 92%, transparent);",
        "--shadow-card: inset 0 1px 0 rgba(255, 255, 255, .8), 0 1px 2px rgba(15, 23, 42, .04);",
    ] {
        assert!(
            light.contains(marker),
            "light theme visual polish is missing marker {marker}"
        );
    }

    let search = slice_between(STYLE_CSS, ".search-field {", ".search-field:hover {");
    assert!(search.contains("border: 1px solid var(--control-border);"));
    assert!(search.contains("box-shadow: var(--field-shadow);"));

    let text_tools = slice_between(STYLE_CSS, ".text-tools {", ".text-tools .panel-head");
    for marker in [
        "background: var(--surface);",
        "border: 1px solid var(--line);",
        "border-radius: var(--radius);",
        "box-shadow: var(--shadow-xs);",
    ] {
        assert!(
            text_tools.contains(marker),
            "text tools card polish is missing {marker}"
        );
    }

    let badge = slice_between(STYLE_CSS, ".badge {", ".badge::before {");
    assert!(badge.contains("border-radius: var(--radius-full);"));

    let modal = slice_between(STYLE_CSS, ".modal-box {", "@keyframes modal-in {");
    assert!(modal.contains("border-radius: var(--radius-lg);"));
    assert!(modal.contains("box-shadow: var(--shadow-lg), inset 0 1px 0"));

    let log = slice_between(STYLE_CSS, ".log {", ".log-line {");
    for marker in [
        "border-radius: 14px;",
        "font-size: 12.5px;",
        "line-height: 1.7;",
        "font-variant-ligatures: none;",
    ] {
        assert!(log.contains(marker), "log panel polish is missing {marker}");
    }

    let th = slice_between(STYLE_CSS, ".findings-table th {", ".findings-table th:hover {");
    assert!(th.contains("height: 40px;"));
    assert!(th.contains("font-size: 11px;"));

    let empty = slice_between(STYLE_CSS, ".empty-icon {", ".empty-icon svg {");
    assert!(empty.contains("width: 44px;"));
    assert!(empty.contains("border-radius: 14px;"));
    assert!(empty.contains("radial-gradient(circle at 30% 20%, var(--accent-soft), transparent 72%)"));
}

#[test]
fn visual_polish_round2_responsive_motion_and_interaction_contract() {
    for marker in [
        ":focus-visible",
        "button:focus-visible, a:focus-visible, summary:focus-visible, select:focus-visible,",
        "input:focus-visible, textarea:focus-visible {",
        "input.switch:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }",
        "box-shadow: 0 0 0 3px var(--accent-ring);",
        "transform: translateY(-1px);",
        "button.primary:active, a.button.primary:active { transform: translateY(0); filter: brightness(.98); }",
        "button.ghost:active, a.ghost:active, a.button.ghost:active { transform: translateY(1px); }",
        "transition: border-color var(--dur) var(--ease), box-shadow var(--dur) var(--ease),",
        ".drop-zone:hover, .drop-zone.drag, .drop-zone:focus-visible {",
        ".history-item:hover {",
        ".tab.active {",
        ".badge.ok {",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "round 2 interaction/motion contract is missing {marker}"
        );
    }

    let tablet = slice_between(STYLE_CSS, "@media (max-width: 960px)", "@media (max-width: 720px)");
    for marker in [
        ".topbar { flex-wrap: wrap; gap: 8px; padding: 9px 12px; }",
        ".main { padding: 12px; min-height: 0; }",
        "padding: 14px;",
        ".sidebar-backdrop.hidden { display: none; }",
    ] {
        assert!(
            tablet.contains(marker),
            "round 2 tablet breakpoint is missing {marker}"
        );
    }

    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    for marker in [
        ".main { padding: 10px; gap: 10px; }",
        ".main-head { padding: 10px; }",
        ".run-actions button { flex: 1 1 44%; height: 32px; font-size: 12px; }",
        ".log { padding: 12px; font-size: 12px; }",
        ".log-toolbar, .history-toolbar { padding: 8px; }",
        ".text-tools { padding: 10px; }",
        ".text-utility { padding: 10px; }",
        ".modal-foot { padding: 10px 12px calc(10px + env(safe-area-inset-bottom, 0px)); }",
        "button.ghost.text-tool-tab { flex: 1 1 calc(25% - 4px); min-width: 0; padding-inline: 6px; }",
    ] {
        assert!(
            mobile.contains(marker),
            "round 2 mobile breakpoint is missing {marker}"
        );
    }

    let rm_start = STYLE_CSS
        .rfind("@media (prefers-reduced-motion: reduce)")
        .expect("missing reduced motion breakpoint");
    let reduced = &STYLE_CSS[rm_start..];
    for marker in [
        "animation: none !important;",
        "html.theme-anim #app, .tab-panel.active, .modal-box, .dropdown, .toast,",
        "transform: none !important;",
        "button.primary:hover, a.button.primary:hover, button.primary:active, a.button.primary:active,",
        ".drop-zone:hover, .artifact:hover, .history-item:hover {",
    ] {
        assert!(
            reduced.contains(marker),
            "reduced motion block is missing {marker}"
        );
    }
}

fn parse_palette_hex(value: &str) -> (f64, f64, f64) {
    let hex = value.trim().trim_start_matches('#');
    assert_eq!(hex.len(), 6, "expected #rrggbb palette colour, got {value}");
    let r = u8::from_str_radix(&hex[0..2], 16).expect("bad red channel") as f64 / 255.0;
    let g = u8::from_str_radix(&hex[2..4], 16).expect("bad green channel") as f64 / 255.0;
    let b = u8::from_str_radix(&hex[4..6], 16).expect("bad blue channel") as f64 / 255.0;
    (r, g, b)
}

fn relative_luminance(color: (f64, f64, f64)) -> f64 {
    fn linearize(value: f64) -> f64 {
        if value <= 0.03928 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * linearize(color.0) + 0.7152 * linearize(color.1) + 0.0722 * linearize(color.2)
}

fn contrast_ratio(a: (f64, f64, f64), b: (f64, f64, f64)) -> f64 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

fn mix_palette(a: (f64, f64, f64), b: (f64, f64, f64), weight_a: f64) -> (f64, f64, f64) {
    (
        a.0 * weight_a + b.0 * (1.0 - weight_a),
        a.1 * weight_a + b.1 * (1.0 - weight_a),
        a.2 * weight_a + b.2 * (1.0 - weight_a),
    )
}

fn parse_theme_palettes() -> Vec<(String, BTreeMap<String, String>)> {
    let start = APP_JS
        .find("const THEME_PALETTES = {")
        .expect("missing THEME_PALETTES");
    let rest = &APP_JS[start..];
    let end = rest
        .find("\n  };")
        .expect("unterminated THEME_PALETTES")
        + start;
    let block = &APP_JS[start..end];
    let mut palettes: Vec<(String, BTreeMap<String, String>)> = Vec::new();
    let mut current: Option<(String, BTreeMap<String, String>)> = None;
    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed.ends_with(": {") {
            let key = trimmed
                .trim_end_matches(": {")
                .trim()
                .trim_matches('"')
                .to_string();
            current = Some((key, BTreeMap::new()));
            continue;
        }
        if trimmed == "}," {
            if let Some(palette) = current.take() {
                palettes.push(palette);
            }
            continue;
        }
        if let Some((_, map)) = current.as_mut() {
            let mut rest = trimmed;
            loop {
                rest = rest.trim_start_matches(|ch: char| ch == ',' || ch.is_whitespace());
                let Some(colon) = rest.find(':') else {
                    break;
                };
                let name = rest[..colon].trim().trim_matches('"').to_string();
                let after = rest[colon + 1..].trim_start();
                let Some(after_quote) = after.strip_prefix('"') else {
                    break;
                };
                let Some(close) = after_quote.find('"') else {
                    break;
                };
                map.insert(name, after_quote[..close].to_string());
                rest = &after_quote[close + 1..];
            }
        }
    }
    palettes
}

#[test]
fn theme_palettes_meet_wcag_contrast_contract() {
    let palettes = parse_theme_palettes();
    let keys: Vec<&str> = palettes.iter().map(|(key, _)| key.as_str()).collect();
    assert_eq!(keys, vec!["dark", "light", "pink0", "pink1", "pink2blue"]);
    for (key, palette) in &palettes {
        let get = |name: &str| -> (f64, f64, f64) {
            let value = palette
                .get(name)
                .unwrap_or_else(|| panic!("theme {key} missing palette colour {name}"));
            parse_palette_hex(value)
        };
        let text = get("text");
        let muted = get("muted");
        let accent = get("accent");
        let accent2 = get("accent2");
        let danger = get("danger");
        let warn = get("warn");
        let on_accent = get("on-accent");
        let border = get("border");

        for (fg_name, fg) in [
            ("text", text),
            ("muted", muted),
            ("accent", accent),
            ("accent2", accent2),
            ("danger", danger),
            ("warn", warn),
        ] {
            for surface_name in ["panel", "panel2", "input", "log"] {
                let ratio = contrast_ratio(fg, get(surface_name));
                assert!(
                    ratio >= 4.5,
                    "theme {key}: {fg_name} on {surface_name} contrast {ratio:.2} < 4.5"
                );
            }
        }

        let on_accent_ratio = contrast_ratio(on_accent, accent);
        assert!(
            on_accent_ratio >= 4.5,
            "theme {key}: on-accent on accent contrast {on_accent_ratio:.2} < 4.5"
        );
        let primary_top = mix_palette(accent, text, 0.9);
        let primary_top_ratio = contrast_ratio(on_accent, primary_top);
        assert!(
            primary_top_ratio >= 4.5,
            "theme {key}: primary button top gradient contrast {primary_top_ratio:.2} < 4.5"
        );

        let light = key == "light" || key == "pink0";
        let control = mix_palette(muted, border, if light { 0.82 } else { 0.70 });
        for surface_name in ["input", "panel", "panel2", "log"] {
            let ratio = contrast_ratio(control, get(surface_name));
            assert!(
                ratio >= 3.0,
                "theme {key}: control border on {surface_name} contrast {ratio:.2} < 3.0"
            );
        }
    }
}

#[test]
fn modern_redesign_layout_wrappers_tokens_and_components_contract() {
    for marker in [
        "<div class=\"source-card\">",
        "<div class=\"run-card\">",
        "<div class=\"log-console\">",
    ] {
        assert!(
            INDEX_HTML.contains(marker),
            "modern redesign layout wrapper missing from index.html: {marker}"
        );
    }
    let source = slice_between(INDEX_HTML, "<div class=\"source-card\">", "<div class=\"section-title\">");
    for id in ["drop-zone", "file-input", "pcap-path", "use-path"] {
        assert!(
            source.contains(&format!("id=\"{id}\"")),
            "source card wrapper lost #{id}"
        );
    }
    let run = slice_between(INDEX_HTML, "<div class=\"run-card\">", "<div class=\"tabs\"");
    for id in [
        "file-name", "file-meta", "start-btn", "pause-btn", "cancel-btn", "live-btn",
        "progress-bar", "progress-text", "job-state",
    ] {
        assert!(run.contains(&format!("id=\"{id}\"")), "run card wrapper lost #{id}");
    }
    let console = slice_between(INDEX_HTML, "<div class=\"log-console\">", "<section id=\"tab-findings\"");
    for id in ["log-meta", "log-count", "log-load-earlier", "log-new-logs", "log-latest", "log"] {
        assert!(console.contains(&format!("id=\"{id}\"")), "log console wrapper lost #{id}");
    }

    for marker in [
        "--font-xl: 18px;",
        "--font-2xl: 22px;",
        "--space-6: 24px;",
        "--space-8: 32px;",
        "--radius-2xl: 26px;",
        "--surface-raised:",
        "\"Inter\", \"Geist\", \"SF Pro Display\"",
        "\"Geist Mono\"",
        ".source-card {",
        ".run-card {",
        ".log-console {",
        "position: sticky;",
        "backdrop-filter: blur(20px) saturate(1.4);",
        "backdrop-filter: blur(14px) saturate(1.15);",
        "letter-spacing: var(--tracking-caps);",
        "text-transform: uppercase;",
        "border-radius: var(--radius-full);",
        "align-self: flex-start;",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "modern redesign CSS is missing marker {marker}"
        );
    }

    let topbar = slice_between(STYLE_CSS, ".topbar {", ".topbar-left {");
    assert!(topbar.contains("position: sticky;"));
    assert!(topbar.contains("top: 0;"));
    assert!(topbar.contains("background: var(--topbar-bg);"));
    assert!(topbar.contains("backdrop-filter: blur(20px) saturate(1.4);"));
    assert!(STYLE_CSS.contains(".topbar::after {"));

    let source_css = slice_between(STYLE_CSS, ".source-card {", ".drop-zone {");
    assert!(source_css.contains("background: var(--surface);"));
    assert!(source_css.contains("border: 1px solid var(--line);"));
    assert!(source_css.contains("border-radius: var(--radius);"));
    let run_css = slice_between(STYLE_CSS, ".run-card {", ".main-head {");
    assert!(run_css.contains("background: var(--surface);"));
    assert!(run_css.contains("border-radius: var(--radius);"));
    assert!(run_css.contains("box-shadow: var(--shadow-card);"));
    let console_css = slice_between(STYLE_CSS, ".log-console {", ".log-meta {");
    assert!(console_css.contains("display: flex;"));
    assert!(console_css.contains("flex-direction: column;"));
    assert!(console_css.contains("overflow: hidden;"));

    let tabs = slice_between(STYLE_CSS, ".tabs {", ".tabs::-webkit-scrollbar");
    assert!(tabs.contains("border-radius: var(--radius-full);"));
    assert!(tabs.contains("align-self: flex-start;"));
    let wide = slice_between(
        STYLE_CSS,
        "@media (min-width: 1180px)",
        "/* ----------------------------------------------------------- responsive */",
    );
    assert!(wide.contains("#tab-text.active"));
    assert!(wide.contains("display: grid;"));
    assert!(wide.contains("grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);"));
    assert!(wide.contains("align-items: start;"));
    assert_eq!(
        STYLE_CSS.matches("#tab-text.active").count(),
        1,
        "two-column text tools should only apply inside the wide-screen media query"
    );
}

#[test]
fn modern_redesign_theme_identity_and_background_contrast_contract() {
    let palettes = parse_theme_palettes();
    let keys: Vec<&str> = palettes.iter().map(|(key, _)| key.as_str()).collect();
    assert_eq!(keys, vec!["dark", "light", "pink0", "pink1", "pink2blue"]);
    let mut accents = BTreeSet::new();
    for (key, palette) in &palettes {
        let get = |name: &str| -> (f64, f64, f64) {
            let value = palette
                .get(name)
                .unwrap_or_else(|| panic!("theme {key} missing palette colour {name}"));
            parse_palette_hex(value)
        };
        let text = get("text");
        let muted = get("muted");
        let accent = get("accent");
        let accent2 = get("accent2");
        let danger = get("danger");
        let warn = get("warn");
        let on_accent = get("on-accent");
        let border = get("border");
        let bg = get("bg");

        for (fg_name, fg) in [
            ("text", text),
            ("muted", muted),
            ("accent", accent),
            ("accent2", accent2),
            ("danger", danger),
            ("warn", warn),
        ] {
            let ratio = contrast_ratio(fg, bg);
            assert!(
                ratio >= 4.5,
                "theme {key}: {fg_name} on page bg contrast {ratio:.2} < 4.5"
            );
        }

        let light = key == "light" || key == "pink0";
        let control = mix_palette(muted, border, if light { 0.82 } else { 0.70 });
        let control_bg_ratio = contrast_ratio(control, bg);
        assert!(
            control_bg_ratio >= 3.0,
            "theme {key}: control border on page bg contrast {control_bg_ratio:.2} < 3.0"
        );

        let primary_top = mix_palette(accent, text, 0.9);
        assert!(
            contrast_ratio(on_accent, primary_top) >= 4.5,
            "theme {key}: primary gradient contrast regressed"
        );
        assert!(
            contrast_ratio(on_accent, accent) >= 4.5,
            "theme {key}: on-accent contrast regressed"
        );

        let bg_lum = relative_luminance(bg);
        if light {
            assert!(bg_lum > 0.6, "theme {key}: light background is too dark ({bg_lum:.3})");
        } else {
            assert!(bg_lum < 0.05, "theme {key}: dark background is too bright ({bg_lum:.3})");
        }
        accents.insert(palette.get("accent").cloned().unwrap());
    }
    assert_eq!(accents.len(), 5, "all five themes should keep distinct accent colours");

    // Default dark is now a neutral graphite base with a cool accent, not warm brown/orange.
    let dark = &palettes[0].1;
    let bg = parse_palette_hex(&dark["bg"]);
    let spread = (bg.0 - bg.1).abs().max((bg.1 - bg.2).abs()).max((bg.0 - bg.2).abs());
    assert!(spread <= 0.02, "default dark bg should be near-neutral graphite, spread={spread:.3}");
    for token in ["panel", "panel2", "input", "log"] {
        let color = parse_palette_hex(&dark[token]);
        let token_spread = (color.0 - color.1).abs()
            .max((color.1 - color.2).abs())
            .max((color.0 - color.2).abs());
        assert!(
            token_spread <= 0.045,
            "default dark {token} should stay neutral graphite, spread={token_spread:.3}"
        );
    }
    let accent = parse_palette_hex(&dark["accent"]);
    assert!(
        accent.2 > accent.0 + 0.2,
        "default dark accent should be a cool electric blue, not the old warm orange"
    );
    assert!(!APP_JS.contains("#ff8a5c"), "old warm orange accent should be removed from THEME_PALETTES");
    assert!(!APP_JS.contains("#0b0d12"), "old warm-tinted dark palette should be replaced");

    let zh = i18n_section(APP_JS, "zh");
    for name in ["暖夜", "暖昼", "浅樱", "暮玫", "莓紫"] {
        assert!(zh.contains(name), "Chinese theme name {name} should be preserved");
    }
    for key in ["dark", "light", "pink0", "pink1", "pink2blue"] {
        assert!(
            APP_JS.contains(&format!("{key}: \"")),
            "THEME_NAMES_EN should keep theme key {key}"
        );
    }
}

#[test]
fn modern_redesign_responsive_motion_and_focus_contract() {
    let focus = slice_between(STYLE_CSS, ":focus-visible {", ".sr-only {");
    assert!(focus.contains("outline: 2px solid var(--accent);"));
    assert!(focus.contains("outline-offset: 2px;"));
    assert!(STYLE_CSS.contains("box-shadow: 0 0 0 3px var(--accent-ring);"));

    for name in [
        "theme-fade", "menu-in", "panel-in", "progress-flow", "pulse-dot",
        "shimmer", "toast-in", "modal-in", "sheet-in",
    ] {
        assert!(
            STYLE_CSS.contains(&format!("@keyframes {name}")),
            "missing motion keyframes {name}"
        );
    }
    let rm_start = STYLE_CSS
        .rfind("@media (prefers-reduced-motion: reduce)")
        .expect("missing reduced motion breakpoint");
    let reduced = &STYLE_CSS[rm_start..];
    for marker in [
        "animation-duration: .01ms !important;",
        "animation-iteration-count: 1 !important;",
        "transition-duration: .01ms !important;",
        "animation: none !important;",
        "transform: none !important;",
        "html.theme-anim #app, .tab-panel.active, .modal-box, .dropdown, .toast,",
    ] {
        assert!(
            reduced.contains(marker),
            "reduced motion block is missing {marker}"
        );
    }

    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    for marker in [
        ".main { padding: 10px; gap: 10px; }",
        ".main-head { padding: 10px; }",
        ".progress-wrap { padding: 0 10px 10px; }",
        ".run-actions button { flex: 1 1 44%; height: 32px; font-size: 12px; }",
        ".log { padding: 12px; font-size: 12px; }",
    ] {
        assert!(
            mobile.contains(marker),
            "390px responsive rules are missing {marker}"
        );
    }
    let tablet = slice_between(STYLE_CSS, "@media (max-width: 960px)", "@media (max-width: 720px)");
    assert!(tablet.contains(".tabs { align-self: stretch; }"));
    assert!(tablet.contains(".topbar { flex-wrap: wrap; gap: 8px; padding: 9px 12px; }"));
    assert!(STYLE_CSS.contains("overflow-x: auto;"));
    assert!(STYLE_CSS.contains("max-width: 100%;"));
    assert!(STYLE_CSS.contains("min-width: 0;"));
    assert!(STYLE_CSS.contains(".findings-pager:empty { display: none; }"));
}

#[test]
fn run_diagnostics_panel_dom_render_i18n_and_responsive_contract() {
    let log_panel = slice_between(INDEX_HTML, "id=\"tab-log\"", "id=\"tab-findings\"");
    assert!(log_panel.contains("id=\"run-diagnostics\""), "diagnostics panel should live in the log tab");
    let panel = tag_with_id(INDEX_HTML, "run-diagnostics");
    assert!(panel.starts_with("<details"), "diagnostics panel should be collapsible: {panel}");
    assert_eq!(attr_value(panel, "class"), Some("run-diagnostics hidden"));
    assert_eq!(attr_value(panel, "data-i18n-aria-label"), Some("diagnostics_title"));
    assert!(panel.contains(" open"), "diagnostics panel starts expanded: {panel}");
    for id in ["diagnostics-summary", "diagnostics-total", "diagnostics-list"] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "index.html is missing #{id}"
        );
    }
    assert!(INDEX_HTML.contains("data-i18n=\"diagnostics_title\">运行诊断</span>"));
    assert!(INDEX_HTML.contains("data-i18n=\"diagnostics_hint\">按耗时降序排列</span>"));

    let render = slice_between(
        APP_JS,
        "function diagnosticsDuration(value) {",
        "function updateJob(job, artifacts) {",
    );
    for marker in [
        "function updateDiagnostics(job) {",
        "job.feature_timings",
        "featureTitle({ checkbox: key, feature: fallback })",
        "diagnostics-summary",
        "diagnostics-total",
        "diagnostics-list",
        "panel.classList.add(\"hidden\")",
        "panel.classList.remove(\"hidden\")",
        "right.ms - left.ms",
        "diagnostics-bar-fill",
        "diagnostics-ms",
        "t(\"diagnostics_ms_unit\")",
        "t(\"diagnostics_summary\")",
        "t(\"diagnostics_total\")",
        "statusLabel(status)",
    ] {
        assert!(
            render.contains(marker),
            "diagnostics renderer is missing marker {marker}"
        );
    }
    let update = slice_between(
        APP_JS,
        "function updateJob(job, artifacts) {",
        "async function cancelJob() {",
    );
    assert!(
        update.contains("updateDiagnostics(job);"),
        "job polling updates must refresh the diagnostics panel"
    );
    let refresh = slice_between(
        APP_JS,
        "function refreshLanguageDependentUI() {",
        "function refreshJobStateBadge() {",
    );
    assert!(
        refresh.contains("renderDiagnostics();"),
        "language switching must re-render diagnostics titles and units"
    );
    assert!(
        APP_JS.contains("state.diagnostics = { timings: {}, statuses: {}, features: [], titles: [] };"),
        "attaching a new job must reset diagnostics state"
    );

    let diagnostics_css = slice_between(
        STYLE_CSS,
        "/* ---------------------------------------------------------- diagnostics */",
        ".log-console {",
    );
    for marker in [
        ".run-diagnostics {",
        ".run-diagnostics > summary {",
        ".run-diagnostics > summary:focus-visible",
        ".run-diagnostics[open] > summary::after",
        ".diagnostics-title",
        ".diagnostics-summary",
        ".diagnostics-body",
        ".diagnostics-row {",
        ".diagnostics-row-head {",
        ".diagnostics-name {",
        ".diagnostics-meta {",
        ".diagnostics-status.done",
        ".diagnostics-status.error",
        ".diagnostics-status.cancelled",
        ".diagnostics-ms {",
        "font-family: var(--mono);",
        "font-variant-numeric: tabular-nums;",
        ".diagnostics-bar-track {",
        ".diagnostics-bar-fill {",
        "var(--accent)",
        "var(--accent2)",
        "var(--surface)",
        "var(--line)",
    ] {
        assert!(
            diagnostics_css.contains(marker),
            "diagnostics CSS is missing marker {marker}"
        );
    }
    assert!(
        !diagnostics_css.contains('#'),
        "diagnostics CSS should use theme tokens instead of hard-coded hex colours"
    );
    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    for marker in [
        ".run-diagnostics > summary { padding: 8px; flex-wrap: wrap; }",
        ".diagnostics-summary { white-space: normal; overflow-wrap: anywhere; }",
        ".diagnostics-row-head { flex-wrap: wrap; gap: 2px 8px; }",
    ] {
        assert!(
            mobile.contains(marker),
            "390px diagnostics rule is missing {marker}"
        );
    }

    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "diagnostics_title",
        "diagnostics_hint",
        "diagnostics_list_label",
        "diagnostics_summary",
        "diagnostics_total",
        "diagnostics_ms_unit",
    ] {
        assert!(zh.contains(key), "missing zh diagnostics key {key}");
        assert!(en.contains(key), "missing en diagnostics key {key}");
    }
}

#[test]
fn run_diagnostics_export_copy_download_slowest_summary_and_i18n_contract() {
    let log_panel = slice_between(INDEX_HTML, "id=\"tab-log\"", "id=\"tab-findings\"");
    let diagnostics_panel = slice_between(
        log_panel,
        "id=\"run-diagnostics\"",
        "<div class=\"log-console\">",
    );
    for id in [
        "diagnostics-status-summary",
        "diagnostics-actions",
        "diagnostics-copy",
        "diagnostics-json",
        "diagnostics-csv",
    ] {
        assert!(
            diagnostics_panel.contains(&format!("id=\"{id}\"")),
            "diagnostics panel is missing #{id}"
        );
    }
    let actions = tag_with_id(INDEX_HTML, "diagnostics-actions");
    assert_eq!(attr_value(actions, "class"), Some("diagnostics-actions hidden"));
    let status_summary = tag_with_id(INDEX_HTML, "diagnostics-status-summary");
    assert_eq!(attr_value(status_summary, "role"), Some("group"));
    assert_eq!(
        attr_value(status_summary, "data-i18n-aria-label"),
        Some("diagnostics_status_summary_label")
    );
    for (id, label_key, aria_key, text) in [
        ("diagnostics-copy", "diagnostics_copy", "diagnostics_copy_aria", "复制诊断"),
        ("diagnostics-json", "diagnostics_download_json", "diagnostics_json_aria", "下载 JSON"),
        ("diagnostics-csv", "diagnostics_download_csv", "diagnostics_csv_aria", "下载 CSV"),
    ] {
        let tag = tag_with_id(INDEX_HTML, id);
        assert_eq!(attr_value(tag, "type"), Some("button"), "#{id} should be a button");
        assert!(
            attr_value(tag, "class").is_some_and(|value| value.contains("ghost") && value.contains("small")),
            "#{id} should use the compact ghost button style: {tag}"
        );
        assert_eq!(attr_value(tag, "data-i18n"), Some(label_key));
        assert_eq!(attr_value(tag, "data-i18n-aria-label"), Some(aria_key));
        assert_eq!(attr_value(tag, "data-i18n-title"), Some(aria_key));
        assert!(
            INDEX_HTML.contains(&format!("data-i18n=\"{label_key}\"")),
            "missing button label hook {label_key}"
        );
        assert!(
            INDEX_HTML.contains(&format!(">{text}</button>")),
            "missing static Chinese button label {text}"
        );
    }

    let render = slice_between(
        APP_JS,
        "function diagnosticsDuration(value) {",
        "function updateJob(job, artifacts) {",
    );
    for marker in [
        "function diagnosticsStatusClass(status) {",
        "function diagnosticsStatusBucket(status) {",
        "function diagnosticsRows() {",
        "function diagnosticsSnapshot() {",
        "function diagnosticsFileBase() {",
        "function buildDiagnosticsJson() {",
        "function buildDiagnosticsCsv() {",
        "function diagnosticsSummaryText() {",
        "async function diagnosticsCopyText(text) {",
        "navigator.clipboard.writeText(text)",
        "document.execCommand(\"copy\")",
        "async function runDiagnosticsAction(button, action) {",
        "const restoreFocus = !!button && document.activeElement === button",
        "state.diagnosticsBusy = true",
        "item.setAttribute(\"aria-busy\", \"true\")",
        "button.removeAttribute(\"aria-busy\")",
        "button.focus({ preventScroll: true })",
        "async function copyDiagnostics(button) {",
        "async function downloadDiagnosticsJson(button) {",
        "async function downloadDiagnosticsCsv(button) {",
        "const DIAGNOSTICS_CSV_COLUMNS = [\"checkbox\", \"title\", \"status\", \"ms\"]",
        "rows.map((row) => row.map(csvCell).join(\",\")).join(\"\\r\\n\") + \"\\r\\n\"",
        "job_id: snapshot.jobId",
        "job_name: snapshot.jobName",
        "generated_at: new Date().toISOString()",
        "total_ms: snapshot.totalMs",
        "feature_count: snapshot.features.length",
        "status_counts: snapshot.statusCounts",
        "slowest: snapshot.slowest",
        "features: snapshot.features",
        "slowest = rows.filter((row) => row.ms === maxMs)",
        "statusCounts = { done: 0, error: 0, skipped: 0, other: 0 }",
        "const slowest = row.ms === max;",
        "diagnostics-slowest",
        "diagnostics-row${slowest ? \" slowest\" : \"\"}",
        "diagnostics-status-summary",
        "diagnostics-actions",
        "actions.classList.add(\"hidden\")",
        "actions.classList.remove(\"hidden\")",
        "button.disabled = true",
        "button.disabled = !!state.diagnosticsBusy",
        "fnet-diagnostics-${safe || exportFileTag(raw)}",
        "downloadText(`${diagnosticsFileBase()}.json`, json, \"application/json;charset=utf-8\")",
        "downloadText(`${diagnosticsFileBase()}.csv`, csv, \"text/csv;charset=utf-8\")",
        "job.pcap_name",
        "jobId: job && job.id ? String(job.id) : \"\"",
        "diagnostics_copy_job_id",
        "diagnostics_copy_job_name",
        "diagnostics_copy_total",
        "diagnostics_copy_features",
        "diagnostics_copy_status",
        "diagnostics_copy_breakdown",
        "t(\"diagnostics_slowest\")",
        "t(\"diagnostics_copied\")",
        "t(\"diagnostics_copy_failed\")",
        "t(\"diagnostics_json_downloaded\")",
        "t(\"diagnostics_csv_downloaded\")",
        "t(\"diagnostics_export_failed\")",
        "t(\"diagnostics_empty\")",
        "t(\"diagnostics_status_done\")",
        "t(\"diagnostics_status_error\")",
        "t(\"diagnostics_status_skipped\")",
        "t(\"diagnostics_status_other\")",
    ] {
        assert!(
            render.contains(marker),
            "diagnostics export renderer is missing marker {marker}"
        );
    }
    let bind = slice_between(
        APP_JS,
        "function bindEvents() {",
        "function bindModal() {",
    );
    for marker in [
        "[\"diagnostics-copy\", copyDiagnostics]",
        "[\"diagnostics-json\", downloadDiagnosticsJson]",
        "[\"diagnostics-csv\", downloadDiagnosticsCsv]",
        "button.addEventListener(\"click\", () => handler(button))",
    ] {
        assert!(
            bind.contains(marker),
            "bindEvents is missing diagnostics wiring {marker}"
        );
    }
    assert!(
        APP_JS.matches("state.diagnosticsBusy = false;").count() >= 2,
        "attaching or clearing a job must reset diagnostics busy state"
    );
    for marker in [
        "function downloadText(filename, text, type = \"text/plain;charset=utf-8\") {",
        "new Blob([text], { type })",
        "URL.createObjectURL(blob)",
        "setTimeout(() => URL.revokeObjectURL(link.href), 2000)",
    ] {
        assert!(
            APP_JS.contains(marker),
            "diagnostics downloads must use Blob/object URL cleanup: missing {marker}"
        );
    }

    let diagnostics_css = slice_between(
        STYLE_CSS,
        "/* ---------------------------------------------------------- diagnostics */",
        ".log-console {",
    );
    for marker in [
        ".diagnostics-toolbar {",
        ".diagnostics-status-summary {",
        ".diagnostics-stat {",
        ".diagnostics-stat.done",
        ".diagnostics-stat.error",
        ".diagnostics-stat.skipped",
        ".diagnostics-stat-value {",
        ".diagnostics-actions {",
        ".diagnostics-actions button.small { height: 26px; }",
        ".diagnostics-actions button[aria-busy=\"true\"] { cursor: progress; }",
        ".diagnostics-row.slowest .diagnostics-name",
        ".diagnostics-row.slowest .diagnostics-bar-fill",
        ".diagnostics-slowest {",
        "var(--accent-soft)",
        "var(--ok-soft)",
        "var(--danger-soft)",
        "var(--warn-soft)",
        "var(--radius-full)",
    ] {
        assert!(
            diagnostics_css.contains(marker),
            "diagnostics export CSS is missing marker {marker}"
        );
    }
    assert!(
        !diagnostics_css.contains('#'),
        "diagnostics CSS should use theme tokens instead of hard-coded hex colours"
    );
    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    for marker in [
        ".diagnostics-toolbar { align-items: flex-start; }",
        ".diagnostics-status-summary { gap: 4px; }",
        ".diagnostics-actions { width: 100%; margin-left: 0; }",
        ".diagnostics-actions button.small { flex: 1 1 auto; min-width: 0; }",
    ] {
        assert!(
            mobile.contains(marker),
            "390px diagnostics export rule is missing {marker}"
        );
    }
    let reduced_start = STYLE_CSS
        .rfind("@media (prefers-reduced-motion: reduce)")
        .expect("missing reduced motion breakpoint");
    assert!(
        STYLE_CSS[reduced_start..]
            .contains(".diagnostics-bar-fill, .diagnostics-slowest { transition: none !important; }"),
        "reduced motion should disable diagnostics bar/badge transitions"
    );

    let html_keys = html_i18n_keys(INDEX_HTML);
    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "diagnostics_copy",
        "diagnostics_download_json",
        "diagnostics_download_csv",
        "diagnostics_copy_aria",
        "diagnostics_json_aria",
        "diagnostics_csv_aria",
        "diagnostics_status_summary_label",
        "diagnostics_status_done",
        "diagnostics_status_error",
        "diagnostics_status_skipped",
        "diagnostics_status_other",
        "diagnostics_slowest",
        "diagnostics_slowest_title",
        "diagnostics_copied",
        "diagnostics_copy_failed",
        "diagnostics_json_downloaded",
        "diagnostics_csv_downloaded",
        "diagnostics_export_failed",
        "diagnostics_empty",
        "diagnostics_copy_job_id",
        "diagnostics_copy_job_name",
        "diagnostics_copy_total",
        "diagnostics_copy_features",
        "diagnostics_copy_status",
        "diagnostics_copy_breakdown",
    ] {
        assert!(zh.contains(key), "missing zh diagnostics export key {key}");
        assert!(en.contains(key), "missing en diagnostics export key {key}");
    }
    for key in [
        "diagnostics_copy",
        "diagnostics_download_json",
        "diagnostics_download_csv",
        "diagnostics_copy_aria",
        "diagnostics_json_aria",
        "diagnostics_csv_aria",
        "diagnostics_status_summary_label",
    ] {
        assert!(
            html_keys.contains(key),
            "index.html is missing i18n hook for {key}"
        );
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    for (zh_text, en_text) in [
        ("diagnostics_copy: \"复制诊断\"", "diagnostics_copy: \"Copy diagnostics\""),
        ("diagnostics_download_json: \"下载 JSON\"", "diagnostics_download_json: \"Download JSON\""),
        ("diagnostics_download_csv: \"下载 CSV\"", "diagnostics_download_csv: \"Download CSV\""),
        ("diagnostics_slowest: \"最慢\"", "diagnostics_slowest: \"Slowest\""),
        ("diagnostics_status_skipped: \"跳过\"", "diagnostics_status_skipped: \"Skipped\""),
    ] {
        assert!(zh_section.contains(zh_text), "zh dictionary is missing {zh_text}");
        assert!(en_section.contains(en_text), "en dictionary is missing {en_text}");
    }
}

#[test]
fn scene_presets_sidebar_dom_apply_and_i18n_contract() {
    let presets_tag = tag_with_id(INDEX_HTML, "feature-presets");
    assert!(
        attr_value(presets_tag, "class").is_some_and(|value| value.contains("feature-presets")),
        "feature-presets should use the feature-presets class"
    );
    assert_eq!(attr_value(presets_tag, "role"), Some("group"));
    assert_eq!(
        attr_value(presets_tag, "data-i18n-aria-label"),
        Some("presets_label")
    );
    let presets_pos = INDEX_HTML.find("id=\"feature-presets\"").expect("feature-presets");
    let recent_pos = INDEX_HTML.find("id=\"recent-features\"").expect("recent-features");
    let features_pos = INDEX_HTML.find("id=\"features\"").expect("features");
    assert!(presets_pos < recent_pos, "presets should sit above recent features");
    assert!(recent_pos < features_pos, "recent features should sit above the feature list");

    for marker in [
        "function presetTitle(",
        "function presetDescription(",
        "function matchingPreset(",
        "function refreshPresetState(",
        "function renderPresets(",
        "function expandPresetCategories(",
        "function applyPreset(",
        "state.presets = meta.presets || []",
        "renderPresets();",
        "refreshPresetState();",
        "chip.setAttribute(\"data-preset-id\", preset.id)",
        "chip.setAttribute(\"aria-pressed\"",
        "chip.setAttribute(\"aria-label\"",
        "chip.title = description",
        "chip.dataset.presetId === active.id",
        "box.checked = wanted.has(box.value);",
        "expandPresetCategories(features);",
        "rememberFeatures(features);",
        "t(\"presets_applied\")",
        "已应用场景预设",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing scene preset contract marker {marker}"
        );
    }
    let refresh_language = slice_between(
        APP_JS,
        "function refreshLanguageDependentUI() {",
        "function updateTsharkBadge",
    );
    assert!(refresh_language.contains("renderPresets();"));
    let refresh_selected = slice_between(
        APP_JS,
        "function refreshSelected() {",
        "/* --------------------------------------------------- feature finder */",
    );
    assert!(refresh_selected.contains("refreshPresetState();"));
    let apply = slice_between(APP_JS, "function applyPreset(id) {", "function selectedFeatures() {");
    assert!(apply.contains("box.checked = wanted.has(box.value);"));
    assert!(apply.contains("expandPresetCategories(features);"));
    assert!(apply.contains("rememberFeatures(features);"));
    assert!(apply.contains("t(\"presets_applied\")"));

    for marker in [
        ".feature-presets {",
        ".feature-presets.hidden { display: none; }",
        ".preset-label {",
        ".preset-chip {",
        ".preset-chip:hover {",
        ".preset-chip:active {",
        ".preset-chip.active {",
        ".preset-chip:focus-visible {",
        ".preset-name {",
        ".preset-count {",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing scene preset contract marker {marker}"
        );
    }
    let presets_css = slice_between(STYLE_CSS, ".feature-presets {", ".preset-label {");
    assert!(presets_css.contains("flex-wrap: wrap;"));
    assert!(presets_css.contains("min-width: 0;"));
    assert!(presets_css.contains("max-width: 100%;"));
    let chip_css = slice_between(STYLE_CSS, ".preset-chip {", ".preset-chip:hover {");
    assert!(chip_css.contains("max-width: 100%;"));
    assert!(chip_css.contains("border-radius: var(--radius-full);"));
    let name_css = slice_between(STYLE_CSS, ".preset-name {", ".preset-count {");
    assert!(name_css.contains("min-width: 0;"));
    assert!(name_css.contains("text-overflow: ellipsis;"));
    assert!(name_css.contains("white-space: nowrap;"));
    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    assert!(mobile.contains(".feature-presets { padding: 7px; gap: 5px; }"));
    assert!(mobile.contains(".preset-chip { min-height: 28px;"));

    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    let zh = dictionary_keys(zh_section);
    let en = dictionary_keys(en_section);
    for key in ["presets_label", "presets_applied"] {
        assert!(zh.contains(key), "missing zh key {key}");
        assert!(en.contains(key), "missing en key {key}");
    }
    assert!(zh_section.contains("presets_label: \"场景预设\""));
    assert!(en_section.contains("presets_label: \"Scene presets\""));
    assert!(zh_section.contains("presets_applied: \"已应用场景预设：{name}（{count} 项）\""));
    assert!(
        en_section.contains("presets_applied: \"Applied scene preset: {name} ({count} items)\"")
    );
}

#[test]
fn builtin_samples_dom_flow_i18n_and_responsive_contract() {
    for id in ["feature-samples", "samples-title", "samples-list"] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "index.html is missing #{id}"
        );
    }
    assert!(INDEX_HTML.contains("data-i18n=\"samples_title\""));
    assert!(INDEX_HTML.contains("data-i18n=\"samples_hint\""));
    assert!(INDEX_HTML.contains("aria-labelledby=\"samples-title\""));

    for marker in [
        "renderSamples",
        "applySampleFeatures",
        "runSample",
        "button.dataset.sampleId = sample.id;",
        "button[data-sample-id]",
        "state.meta && state.meta.samples",
        "sample.available",
        "sample.features",
        "setPcap(sample.path);",
        "applySampleFeatures(sample.features);",
        "group.open = true;",
        "refreshSelected();",
        "startJob(features, collectParams(),",
        "TERMINAL.has(state.jobStatus)",
        "sample_run_pcap",
        "sample_run_log",
        "sample_unavailable",
        "sample_busy",
        "sample_no_features",
        "sample_uploading",
        "sample_running",
        "sample_job_label",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing built-in samples contract marker {marker}"
        );
    }

    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "samples_title",
        "samples_hint",
        "sample_run_pcap",
        "sample_run_log",
        "sample_running",
        "sample_job_label",
        "sample_unavailable",
        "sample_busy",
        "sample_uploading",
        "sample_no_features",
    ] {
        assert!(zh.contains(key), "missing zh sample key {key}");
        assert!(en.contains(key), "missing en sample key {key}");
    }

    for marker in [
        ".samples {",
        ".samples-list {",
        ".sample-btn {",
        ".sample-icon {",
        ".sample-body {",
        ".sample-action {",
        "overflow-wrap: anywhere;",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing built-in samples marker {marker}"
        );
    }
    let sample_css = slice_between(STYLE_CSS, ".sample-btn {", ".sample-btn:hover {");
    for marker in [
        "display: grid;",
        "grid-template-columns: 28px minmax(0, 1fr);",
        "width: 100%;",
        "min-width: 0;",
    ] {
        assert!(
            sample_css.contains(marker),
            "sample button should stay within the 390px viewport: missing {marker}"
        );
    }
    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    assert!(mobile.contains(".sample-btn { padding: 8px; gap: 7px; }"));
    let reduced = &STYLE_CSS[STYLE_CSS
        .rfind("@media (prefers-reduced-motion: reduce)")
        .expect("missing reduced motion breakpoint")..];
    assert!(reduced.contains(".sample-btn:hover { transform: none !important; }"));
}

#[test]
fn maintenance_menu_dialog_api_i18n_and_responsive_contract() {
    let settings_start = INDEX_HTML
        .find("id=\"menu-settings\"")
        .expect("index.html is missing #menu-settings");
    let settings_end = INDEX_HTML[settings_start..]
        .find("id=\"menu-tools\"")
        .expect("index.html is missing #menu-tools")
        + settings_start;
    let settings_menu = &INDEX_HTML[settings_start..settings_end];
    let menu_button = html_tags(settings_menu)
        .into_iter()
        .find(|tag| attr_value(tag, "data-action") == Some("maintenance"))
        .expect("#menu-settings is missing the maintenance entry");
    assert_eq!(attr_value(menu_button, "type"), Some("button"));
    assert_eq!(attr_value(menu_button, "data-i18n"), Some("menu_maintenance"));
    assert!(
        settings_menu.contains("data-action=\"maintenance\" data-i18n=\"menu_maintenance\">存储与清理…</button>"),
        "maintenance menu entry should keep its Chinese label"
    );

    for marker in [
        "if (action === \"maintenance\")",
        "await openMaintenanceDialog(trigger);",
        "function openMaintenanceDialog(trigger = null)",
        "function maintenanceUsageHtml(usage, ui = {})",
        "function refreshMaintenanceLanguage()",
        "let activeMaintenance = null;",
        "refreshMaintenanceLanguage();",
        "\"#maintenance-panel\"",
        "id=\"maintenance-total\"",
        "id=\"maintenance-clean-tshark\"",
        "id=\"maintenance-clean-jobs\"",
        "id=\"maintenance-clean-uploads\"",
        "data-maintenance-action=\"clean\"",
        "data-maintenance-target=\"tshark_cache\"",
        "data-maintenance-target=\"completed_jobs\"",
        "data-maintenance-target=\"uploads\"",
        "data-maintenance-action=\"confirm\"",
        "data-maintenance-action=\"cancel\"",
        "data-maintenance-item=\"tshark_cache\"",
        "data-maintenance-item=\"completed_jobs\"",
        "data-maintenance-item=\"uploads\"",
        "class=\"maintenance-confirm\"",
        "class=\"maintenance-hint\"",
        "maintenance_active_block",
        "maintenance_confirm_tshark",
        "maintenance_confirm_jobs",
        "maintenance_confirm_uploads",
        "maintenance_clean_tshark",
        "maintenance_clean_jobs",
        "maintenance_clean_uploads",
        "maintenance_jobs_meta",
        "maintenance_uploads_meta",
        "maintenance_uploads_empty",
        "maintenance_cleaned_uploads",
        "api(\"/api/maintenance\")",
        "api(\"/api/maintenance/clean\"",
        "method: \"POST\"",
        "body: { targets: [target] }",
        "cleaned.bytes_freed",
        "cleaned.jobs_deleted",
        "cleaned.files_deleted",
        "Number(ctx.usage && ctx.usage.jobs && ctx.usage.jobs.active) > 0",
        "Number(uploads.deletable) || 0",
        "Number(uploads.deletable_bytes) || 0",
        "uploadsHasDeletable",
        "uploadsEmpty",
        ".replace(\"{deletable}\", () => String(uploadsDeletable))",
        ".replace(\"{size}\", () => fmtSize(uploadsDeletableBytes))",
        "confirmBlock(\"uploads\")",
        "ctx.busy",
        "ctx.confirming",
        "disabled",
        "hideCancel: true",
        "returnFocus",
        "focusButton(\"clean\", target)",
        "focusButton(\"confirm\", target)",
        "const fallback = buttons.find((item) =>",
        "okText: t(\"close\")",
        "await pending;",
        "toast(t(\"maintenance_cleaned\")",
        "toast(t(\"maintenance_cleaned_jobs\")",
        "toast(t(\"maintenance_cleaned_uploads\")",
        "toast(t(\"maintenance_failed\")",
        ".replace(\"{size}\", () => size)",
        ".replace(\"{count}\", () => String(deleted))",
        ".replace(\"{count}\", () => String(deletedFiles))",
        ".replace(\"{error}\", () => detail)",
        "maintenance_title",
        "maintenance_total",
        "maintenance_loading",
        "maintenance_retry",
        "maintenance_tshark_cache",
        "maintenance_jobs",
        "maintenance_uploads",
        "maintenance_path",
        "maintenance_files",
        "maintenance_confirm",
        "maintenance_cancel",
        "maintenance_busy",
        "maintenance_load_failed",
        "maintenance_cleaned",
        "maintenance_cleaned_jobs",
        "maintenance_failed",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing maintenance contract marker {marker}"
        );
    }
    let refresh = slice_between(
        APP_JS,
        "function refreshLanguageDependentUI() {",
        "function refreshJobStateBadge() {",
    );
    assert!(
        refresh.contains("refreshMaintenanceLanguage();"),
        "language switching must re-render the maintenance dialog"
    );

    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "menu_maintenance",
        "maintenance_title",
        "maintenance_total",
        "maintenance_loading",
        "maintenance_retry",
        "maintenance_tshark_cache",
        "maintenance_jobs",
        "maintenance_uploads",
        "maintenance_uploads_meta",
        "maintenance_uploads_empty",
        "maintenance_path",
        "maintenance_files",
        "maintenance_jobs_meta",
        "maintenance_clean_tshark",
        "maintenance_clean_jobs",
        "maintenance_clean_uploads",
        "maintenance_confirm_tshark",
        "maintenance_confirm_jobs",
        "maintenance_confirm_uploads",
        "maintenance_confirm",
        "maintenance_cancel",
        "maintenance_busy",
        "maintenance_active_block",
        "maintenance_cleaned",
        "maintenance_cleaned_jobs",
        "maintenance_cleaned_uploads",
        "maintenance_failed",
        "maintenance_load_failed",
    ] {
        assert!(zh.contains(key), "missing zh maintenance key {key}");
        assert!(en.contains(key), "missing en maintenance key {key}");
    }
    assert!(html_i18n_keys(INDEX_HTML).contains("menu_maintenance"));
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    for needle in [
        "存储与清理…",
        "总占用",
        "tshark 缓存",
        "已完成任务",
        "上传临时文件",
        "可清理 {deletable} 个",
        "没有可清理的未引用上传文件",
        "清理 tshark 缓存",
        "清理已完成任务",
        "清理未引用上传",
        "确认清理 tshark 缓存？",
        "确认清理已完成任务？",
        "确认清理未引用上传？",
        "有活跃任务正在排队或运行",
        "清理完成，已释放 {size}",
        "清理完成：删除 {count} 个未引用上传文件",
        "清理失败：{error}",
    ] {
        assert!(
            zh_section.contains(needle),
            "zh dictionary is missing maintenance text {needle}"
        );
    }
    for needle in [
        "Storage & cleanup…",
        "Total usage",
        "tshark cache",
        "Completed jobs",
        "Uploaded temporary files",
        "{deletable} cleanable",
        "No unreferenced uploads to clean.",
        "Clean tshark cache",
        "Clean completed jobs",
        "Clean unreferenced uploads",
        "Confirm cleaning the tshark cache?",
        "Confirm cleaning completed jobs?",
        "Confirm cleaning unreferenced uploads?",
        "Active jobs are queued or running",
        "Cleanup complete, freed {size}",
        "Cleanup complete: removed {count} unreferenced upload file(s)",
        "Cleanup failed: {error}",
    ] {
        assert!(
            en_section.contains(needle),
            "en dictionary is missing maintenance text {needle}"
        );
    }

    let css = slice_between(STYLE_CSS, ".maintenance-panel {", ".compare-swap-row {");
    for marker in [
        ".maintenance-panel {",
        ".maintenance-summary {",
        ".maintenance-total-value {",
        ".maintenance-items {",
        ".maintenance-item {",
        ".maintenance-item-head {",
        ".maintenance-item-title {",
        ".maintenance-item-size {",
        ".maintenance-item-meta {",
        ".maintenance-path {",
        ".maintenance-item-actions {",
        ".maintenance-hint {",
        ".maintenance-confirm {",
        ".maintenance-confirm-text {",
        ".maintenance-confirm-actions {",
        ".maintenance-error {",
        ".maintenance-status {",
        "var(--surface-2)",
        "var(--line-soft)",
        "var(--muted)",
        "var(--accent)",
        "var(--danger)",
        "var(--danger-soft)",
        "var(--warn-soft)",
        "var(--mono)",
        "font-variant-numeric: tabular-nums;",
        "overflow-wrap: anywhere;",
        "word-break: break-word;",
        "min-width: 0;",
        "flex-wrap: wrap;",
    ] {
        assert!(
            css.contains(marker),
            "maintenance CSS is missing marker {marker}"
        );
    }
    assert!(
        !css.contains('#'),
        "maintenance CSS should use theme tokens instead of hard-coded hex colours"
    );
    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    for marker in [
        ".maintenance-summary { padding: 8px; }",
        ".maintenance-item { padding: 9px; }",
        ".maintenance-item-head { align-items: flex-start; }",
        ".maintenance-item-size { white-space: normal; }",
        ".maintenance-item-actions button,",
        ".maintenance-confirm-actions button {",
        "flex: 1 1 100%;",
        "min-width: 0;",
        "white-space: normal;",
    ] {
        assert!(
            mobile.contains(marker),
            "390px maintenance rule is missing {marker}"
        );
    }
    let uploads_section = slice_between(
        APP_JS,
        "data-maintenance-item=\"uploads\"",
        "confirmBlock(\"uploads\")",
    );
    for marker in [
        "class=\"maintenance-item-actions\"",
        "id=\"maintenance-clean-uploads\"",
        "class=\"ghost small maintenance-clean-btn\"",
        "data-maintenance-action=\"clean\" data-maintenance-target=\"uploads\"",
        "esc(uploadsMeta)",
        "uploadsHint",
        "maintenance_clean_uploads",
    ] {
        assert!(
            uploads_section.contains(marker),
            "uploads maintenance section is missing {marker}"
        );
    }
    assert!(
        mobile.contains(".maintenance-item-actions button,")
            && mobile.contains(".maintenance-confirm-actions button {"),
        "390px rules must cover the uploads clean button and confirmation actions"
    );
}

fn contains_hex_color(css: &str) -> bool {
    let bytes = css.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'#' {
            i += 1;
            continue;
        }
        let start = i + 1;
        let mut end = start;
        while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
            end += 1;
        }
        let len = end - start;
        if len == 3 || len == 4 || len == 6 || len == 8 {
            return true;
        }
        i = start;
    }
    false
}

#[test]
fn command_palette_dom_shortcut_functions_and_a11y_contract() {
    let palette = tag_with_id(INDEX_HTML, "command-palette");
    assert_eq!(attr_value(palette, "role"), Some("dialog"));
    assert_eq!(attr_value(palette, "aria-modal"), Some("true"));
    assert_eq!(
        attr_value(palette, "aria-labelledby"),
        Some("command-palette-title")
    );
    assert_eq!(
        attr_value(palette, "aria-describedby"),
        Some("command-palette-hint")
    );
    let class = attr_value(palette, "class").expect("#command-palette class");
    assert!(class.contains("modal"), "palette should reuse the modal overlay: {class}");
    assert!(class.contains("command-palette"));
    assert!(class.contains("hidden"));

    for id in [
        "command-palette-title",
        "command-palette-hint",
        "command-input",
        "command-list",
        "command-empty",
        "command-overflow",
        "command-status",
        "command-close",
        "command-palette-btn",
    ] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "index.html is missing #{id}"
        );
    }

    let input = tag_with_id(INDEX_HTML, "command-input");
    assert_eq!(attr_value(input, "role"), Some("combobox"));
    assert_eq!(attr_value(input, "aria-controls"), Some("command-list"));
    assert_eq!(attr_value(input, "aria-autocomplete"), Some("list"));
    assert_eq!(
        attr_value(input, "data-i18n-aria-label"),
        Some("command_input_label")
    );
    assert_eq!(
        attr_value(input, "data-i18n-placeholder"),
        Some("command_placeholder")
    );

    let list = tag_with_id(INDEX_HTML, "command-list");
    assert_eq!(attr_value(list, "role"), Some("listbox"));
    assert_eq!(
        attr_value(list, "data-i18n-aria-label"),
        Some("command_list_label")
    );
    assert_eq!(attr_value(list, "aria-label"), Some("命令列表"));

    let status = tag_with_id(INDEX_HTML, "command-status");
    assert_eq!(attr_value(status, "role"), Some("status"));
    assert_eq!(attr_value(status, "aria-live"), Some("polite"));
    assert_eq!(attr_value(status, "aria-atomic"), Some("true"));

    let close = tag_with_id(INDEX_HTML, "command-close");
    assert_eq!(attr_value(close, "type"), Some("button"));
    assert_eq!(
        attr_value(close, "data-i18n-aria-label"),
        Some("command_close")
    );
    assert_eq!(attr_value(close, "data-i18n-title"), Some("command_close"));

    let top_btn = tag_with_id(INDEX_HTML, "command-palette-btn");
    assert_eq!(attr_value(top_btn, "type"), Some("button"));
    assert_eq!(attr_value(top_btn, "title"), Some("命令面板 (Ctrl+Shift+P)"));
    assert_eq!(
        attr_value(top_btn, "aria-label"),
        Some("命令面板 (Ctrl+Shift+P)")
    );
    assert_eq!(
        attr_value(top_btn, "data-i18n-title"),
        Some("command_palette_button")
    );
    assert_eq!(
        attr_value(top_btn, "data-i18n-aria-label"),
        Some("command_palette_button")
    );

    let help_start = INDEX_HTML.find("id=\"menu-help\"").expect("menu-help");
    let help = &INDEX_HTML[help_start..help_start + 900.min(INDEX_HTML.len() - help_start)];
    assert!(help.contains("data-action=\"command-palette\""));
    assert!(help.contains("data-i18n=\"menu_help_command_palette\""));

    let empty = tag_with_id(INDEX_HTML, "command-empty");
    assert!(attr_value(empty, "class").is_some_and(|value| value.contains("hidden")));
    assert!(INDEX_HTML.contains("data-i18n=\"command_empty_title\""));
    assert!(INDEX_HTML.contains("data-i18n=\"command_empty_hint\""));
    assert!(INDEX_HTML.contains("data-i18n=\"command_foot_navigate\""));
    assert!(INDEX_HTML.contains("data-i18n=\"command_foot_run\""));
    assert!(INDEX_HTML.contains("data-i18n=\"command_foot_close\""));

    for marker in [
        "commandPalette: { query: \"\", activeIndex: 0, shown: [], recent: [] }",
        "const COMMAND_MAX_RESULTS = 60;",
        "const COMMAND_RECENT_KEY = \"fnet.commands.recent\";",
        "const COMMAND_RECENT_LIMIT = 5;",
        "function restoreRecentCommands()",
        "function rememberCommand(id)",
        "function buildCommandGroups()",
        "function commandMatchScore(item, query)",
        "function commandIconHtml(item)",
        "function renderCommandPalette()",
        "function setCommandOverflow(count)",
        "function setCommandActive(index, scroll = true)",
        "function moveCommandSelection(delta)",
        "function toggleFeatureFromCommand(checkbox)",
        "function executeCommandIndex(index)",
        "function openCommandPalette()",
        "function closeCommandPalette({ restoreFocus = true } = {})",
        "function bindCommandPalette()",
        "bindCommandPalette();",
        "restoreRecentCommands();",
        "event.shiftKey && !event.altKey",
        "event.key.toLowerCase() === \"p\" || event.code === \"KeyP\"",
        "if (!activeModal) openCommandPalette();",
        "else if (activeModal.id === \"command-palette\")",
        "if (activeModal.id === \"command-palette\") closeCommandPalette();",
        "if (action === \"command-palette\") { openCommandPalette(); return; }",
        "commandPaletteReturnFocus = document.activeElement;",
        "restore.focus({ preventScroll: true });",
        "syncBackgroundInert();",
        "t(\"command_group_recent\")",
        "t(\"command_group_actions\")",
        "t(\"command_group_nav\")",
        "t(\"command_group_presets\")",
        "t(\"command_group_features\")",
        "id: `action:${id}`",
        "addAction(\"pick-file\"",
        "addAction(\"start\"",
        "addAction(\"pause\"",
        "addAction(\"cancel\"",
        "addAction(\"report-view\"",
        "addAction(\"report-export\"",
        "addAction(\"export-objects\"",
        "addAction(\"rules\"",
        "addAction(\"live\"",
        "addAction(\"shortcuts\"",
        "addAction(\"about\"",
        "addAction(\"open-source\"",
        "addAction(\"update-check\"",
        "addAction(\"config-export\"",
        "addAction(\"config-import\"",
        "addAction(`theme-${theme.key}`",
        "addAction(`lang-${code}`",
        "t(\"command_theme_item\")",
        "t(\"command_lang_item\")",
        "t(\"command_nav_item\")",
        "t(\"command_preset_item\")",
        "id: `nav:${name}`",
        "activateTab(tab)",
        "switchTab(name)",
        "id: `preset:${preset.id}`",
        "applyPreset(preset.id)",
        "id: `feature:${feature.checkbox}`",
        "feature.title_en",
        "feature.description_en",
        "feature.handler",
        "feature.checkbox",
        "toggleFeatureFromCommand(feature.checkbox)",
        "group.open = true;",
        "item.scrollIntoView({",
        "rememberFeatures([checkbox]);",
        "input.dispatchEvent(new Event(\"change\", { bubbles: true }));",
        "event.key === \"ArrowDown\"",
        "event.key === \"ArrowUp\"",
        "event.key === \"Enter\"",
        "event.key === \"Escape\"",
        "aria-selected=\"${active}\"",
        "role=\"option\"",
        "role=\"group\" aria-labelledby=\"${groupId}\"",
        "aria-activedescendant",
        "input.removeAttribute(\"aria-activedescendant\")",
        "setAttribute(\"aria-activedescendant\"",
        "list.addEventListener(\"mousemove\"",
        "list.addEventListener(\"click\"",
        "t(\"command_result_count\")",
        "t(\"command_overflow\")",
        "localStorage.setItem(COMMAND_RECENT_KEY",
        "localStorage.getItem(COMMAND_RECENT_KEY)",
        "t(\"command_start_unavailable\")",
        "t(\"command_no_active_job\")",
        "keys: \"Ctrl / Cmd + Shift + P\"",
        "descKey: \"shortcuts_global_command_palette\"",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing command palette marker {marker}"
        );
    }

    let visible_modal = slice_between(
        APP_JS,
        "function visibleModal() {",
        "function focusableIn(root) {",
    );
    assert!(visible_modal.contains("\"#command-palette\""));
    assert!(visible_modal.contains("\"#modal\", \"#packet-modal\", \"#live-modal\""));
    let open = slice_between(
        APP_JS,
        "function openCommandPalette() {",
        "function closeCommandPalette(",
    );
    assert!(open.contains("syncBackgroundInert();"));
    assert!(open.contains("input.focus();"));
    let close = slice_between(
        APP_JS,
        "function closeCommandPalette(",
        "function bindCommandPalette()",
    );
    assert!(close.contains("syncBackgroundInert();"));
    assert!(close.contains("restore.focus({ preventScroll: true });"));
    let keydown = slice_between(
        APP_JS,
        "if ((event.ctrlKey || event.metaKey) && event.shiftKey",
        "if (activeModal) return;",
    );
    assert!(keydown.contains("event.key.toLowerCase() === \"p\""));
    assert!(keydown.contains("openCommandPalette();"));
}

#[test]
fn command_palette_css_token_responsive_and_motion_contract() {
    for marker in [
        ".command-palette {",
        ".command-box {",
        ".command-head {",
        ".command-head:focus-within {",
        "#command-input {",
        ".command-list {",
        ".command-group {",
        ".command-group-title {",
        ".command-option {",
        ".command-option:hover {",
        ".command-option.active {",
        ".command-icon {",
        ".command-label {",
        ".command-highlight {",
        ".command-option.active .command-highlight {",
        ".command-meta {",
        ".command-trailing {",
        ".command-check {",
        ".command-shortcut {",
        ".command-empty {",
        ".command-foot {",
        ".command-overflow {",
        ".feature-item.command-target {",
        "@keyframes command-in",
    ] {
        assert!(
            STYLE_CSS.contains(marker),
            "style.css is missing command palette marker {marker}"
        );
    }
    let css = slice_between(
        STYLE_CSS,
        "/* ------------------------------------------------------ command palette */",
        "/* Two balanced cards on wide screens for the text toolkit. */",
    );
    for token in [
        "var(--panel)",
        "var(--line)",
        "var(--line-soft)",
        "var(--line-strong)",
        "var(--shadow-lg)",
        "var(--accent)",
        "var(--accent-soft)",
        "var(--accent2)",
        "var(--muted)",
        "var(--warn)",
        "var(--radius-xl)",
        "var(--radius-sm)",
        "backdrop-filter: blur(",
        "color-mix(in srgb,",
    ] {
        assert!(
            css.contains(token),
            "command palette CSS should use token {token}"
        );
    }
    assert!(
        !contains_hex_color(css),
        "command palette CSS should not hard-code hex colors"
    );
    assert!(css.contains("max-width: 100%;"));
    assert!(css.contains("min-width: 0;"));
    assert!(css.contains("overflow-x: hidden;"));
    assert!(css.contains("grid-template-columns: 28px minmax(0, 1fr) auto;"));
    assert!(css.contains("text-overflow: ellipsis;"));
    assert!(css.contains("white-space: nowrap;"));
    assert!(css.contains("overflow-wrap: anywhere;"));

    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    for marker in [
        ".command-palette { padding: 8px; }",
        ".command-box {",
        "max-height: calc(100dvh - var(--topbar-h) - 16px);",
        ".command-head { padding: 10px; gap: 8px; }",
        ".command-kbd { display: none; }",
        ".command-option {",
        "grid-template-columns: 24px minmax(0, 1fr) auto;",
        ".command-foot { padding: 8px 10px; gap: 5px 10px; }",
    ] {
        assert!(
            mobile.contains(marker),
            "390px command palette rules are missing {marker}"
        );
    }
    let tablet = slice_between(
        STYLE_CSS,
        "@media (max-width: 720px)",
        "@media (max-width: 560px)",
    );
    assert!(tablet.contains(".command-palette {"));
    assert!(tablet.contains(".command-box {"));
    assert!(tablet.contains("max-height: 88dvh;"));

    let rm_start = STYLE_CSS
        .rfind("@media (prefers-reduced-motion: reduce)")
        .expect("missing reduced motion breakpoint");
    let reduced = &STYLE_CSS[rm_start..];
    assert!(reduced.contains(".command-box { animation: none !important; }"));
    assert!(reduced.contains(".command-option, .command-head { transition: none !important; }"));
}

#[test]
fn command_palette_i18n_keys_and_copy_are_paired() {
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    let zh = dictionary_keys(zh_section);
    let en = dictionary_keys(en_section);
    for key in [
        "command_palette_title",
        "command_palette_button",
        "command_palette_hint",
        "command_placeholder",
        "command_input_label",
        "command_close",
        "command_list_label",
        "command_empty_title",
        "command_empty_hint",
        "command_foot_navigate",
        "command_foot_page",
        "command_foot_run",
        "command_foot_close",
        "command_group_recent",
        "command_group_actions",
        "command_group_nav",
        "command_group_presets",
        "command_group_features",
        "command_current",
        "command_theme_item",
        "command_lang_item",
        "command_lang_zh",
        "command_lang_en",
        "command_nav_item",
        "command_preset_item",
        "command_resume",
        "command_feature_checked",
        "command_result_count",
        "command_overflow",
        "command_start_unavailable",
        "command_no_active_job",
        "menu_help_command_palette",
        "shortcuts_global_command_palette",
    ] {
        assert!(zh.contains(key), "missing zh command palette key {key}");
        assert!(en.contains(key), "missing en command palette key {key}");
    }
    for key in html_i18n_keys(INDEX_HTML) {
        if key.starts_with("command_") || key == "menu_help_command_palette" {
            assert!(
                zh.contains(&key),
                "html i18n key {key} missing from zh dictionary"
            );
            assert!(
                en.contains(&key),
                "html i18n key {key} missing from en dictionary"
            );
        }
    }
    for (zh_text, en_text) in [
        (
            "command_palette_title: \"命令面板\"",
            "command_palette_title: \"Command palette\"",
        ),
        (
            "command_palette_button: \"命令面板 (Ctrl+Shift+P)\"",
            "command_palette_button: \"Command palette (Ctrl+Shift+P)\"",
        ),
        (
            "command_palette_hint: \"输入关键词筛选命令，使用上下方向键或 Home/End、PageUp/PageDown 选择，Enter 执行，Esc 关闭\"",
            "command_palette_hint: \"Type to filter commands, use the arrow keys, Home/End or PageUp/PageDown to select, Enter to run, Esc to close\"",
        ),
        (
            "command_foot_page: \"翻页\"",
            "command_foot_page: \"Page\"",
        ),
        (
            "command_group_recent: \"最近使用\"",
            "command_group_recent: \"Recently used\"",
        ),
        (
            "command_group_actions: \"操作\"",
            "command_group_actions: \"Actions\"",
        ),
        (
            "command_group_nav: \"导航\"",
            "command_group_nav: \"Navigation\"",
        ),
        (
            "command_group_presets: \"场景预设\"",
            "command_group_presets: \"Scene presets\"",
        ),
        (
            "command_group_features: \"功能\"",
            "command_group_features: \"Features\"",
        ),
        (
            "command_theme_item: \"切换主题：{name}\"",
            "command_theme_item: \"Switch theme: {name}\"",
        ),
        (
            "command_lang_item: \"切换语言：{name}\"",
            "command_lang_item: \"Switch language: {name}\"",
        ),
        (
            "command_nav_item: \"切换到「{name}」\"",
            "command_nav_item: \"Switch to {name}\"",
        ),
        (
            "command_preset_item: \"应用预设：{title}\"",
            "command_preset_item: \"Apply preset: {title}\"",
        ),
        (
            "command_result_count: \"共 {count} 条结果\"",
            "command_result_count: \"{count} results\"",
        ),
        (
            "command_empty_title: \"没有匹配的命令\"",
            "command_empty_title: \"No matching commands\"",
        ),
        (
            "command_start_unavailable: \"请先选择文件并至少勾选一个功能\"",
            "command_start_unavailable: \"Choose a file and select at least one feature first\"",
        ),
        (
            "command_no_active_job: \"当前没有正在运行的任务\"",
            "command_no_active_job: \"No active job is running\"",
        ),
        (
            "shortcuts_global_command_palette: \"打开命令面板\"",
            "shortcuts_global_command_palette: \"Open the command palette\"",
        ),
        (
            "menu_help_command_palette: \"命令面板…\"",
            "menu_help_command_palette: \"Command palette…\"",
        ),
    ] {
        assert!(zh_section.contains(zh_text), "zh dictionary is missing {zh_text}");
        assert!(en_section.contains(en_text), "en dictionary is missing {en_text}");
    }
}

#[test]
fn command_palette_maintenance_and_menu_actions_contract() {
    let actions = slice_between(
        APP_JS,
        "function buildCommandGroups() {",
        "const tabIcons = {",
    );
    assert!(
        actions.contains("group: \"actions\""),
        "palette actions must stay in the actions group"
    );
    assert!(
        actions.contains("addAction(\"maintenance\", t(\"menu_maintenance\"), \"trash\","),
        "maintenance must reuse the menu_maintenance label and trash icon"
    );
    assert!(
        actions.contains("() => handleAction(\"maintenance\", {}, document.activeElement)"),
        "maintenance must pass the restored palette focus back into handleAction"
    );
    assert!(
        APP_JS.contains("trash: '<path d=\"M4 7h16\"/>"),
        "UI_ICONS must define the trash icon used by the maintenance command"
    );
    let maintenance_start = actions
        .find("addAction(\"maintenance\"")
        .expect("missing maintenance action");
    let maintenance = &actions[maintenance_start..];
    for keyword in [
        "storage", "cleanup", "cache", "jobs", "maintenance",
        "存储", "清理", "缓存", "任务",
    ] {
        assert!(
            maintenance.contains(keyword),
            "maintenance action keywords must cover {keyword}"
        );
    }
    assert!(
        INDEX_HTML.contains("data-action=\"maintenance\" data-i18n=\"menu_maintenance\""),
        "settings menu should keep the shared maintenance entry"
    );

    for (id, label_key, menu_action, handler_action) in [
        ("download-report", "menu_download_report", "download-report", "download-report"),
        ("carve", "menu_carve", "carve", "carve"),
        ("repair", "menu_repair", "repair", "repair"),
        ("etl", "menu_etl", "etl", "etl"),
        ("upload-rules", "menu_upload_rules", "upload-rules", "upload-rules"),
        ("github", "menu_help_repo", "github", "github"),
        ("save-config", "menu_save_config", "save_config", "save_config"),
        ("reload-config", "menu_reload_config", "reload_config", "reload_config"),
        ("upload-tls-keylog", "menu_upload_tls_keylog", "upload-tls-keylog", "upload-tls-keylog"),
        ("upload-tls-key", "menu_upload_tls_key", "upload-tls-key", "upload-tls-key"),
        ("open-log", "menu_open_log", "open_log", "open_log"),
    ] {
        let start = format!("addAction(\"{id}\", t(\"{label_key}\")");
        assert!(
            actions.contains(&start),
            "palette actions missing {id} with reused label {label_key}"
        );
        let block_start = actions.find(&start).expect("action start");
        let block_end = actions[block_start..]
            .find("});")
            .map(|offset| block_start + offset)
            .unwrap_or(actions.len());
        let block = &actions[block_start..block_end];
        let call = format!("handleAction(\"{handler_action}\"");
        assert!(
            block.contains(&call),
            "palette action {id} should call {call}"
        );
        assert!(
            INDEX_HTML.contains(&format!(
                "data-action=\"{menu_action}\" data-i18n=\"{label_key}\""
            )),
            "index.html menu entry for {menu_action} should reuse {label_key}"
        );
    }

    let zh = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "menu_maintenance",
        "menu_download_report",
        "menu_carve",
        "menu_repair",
        "menu_etl",
        "menu_upload_rules",
        "menu_help_repo",
        "menu_save_config",
        "menu_reload_config",
        "menu_upload_tls_keylog",
        "menu_upload_tls_key",
        "menu_open_log",
    ] {
        assert!(zh.contains(key), "zh dictionary is missing {key}");
        assert!(en.contains(key), "en dictionary is missing {key}");
    }

    let execute = slice_between(
        APP_JS,
        "function executeCommandIndex(index) {",
        "function openCommandPalette() {",
    );
    assert!(execute.contains("rememberCommand(item.id);"));
    assert!(execute.contains("closeCommandPalette();"));
    assert!(execute.contains("const result = item.run();"));
    let close = slice_between(
        APP_JS,
        "function closeCommandPalette(",
        "function bindCommandPalette()",
    );
    assert!(close.contains("syncBackgroundInert();"));
    assert!(close.contains("restore.focus({ preventScroll: true });"));
    assert!(APP_JS.contains("function openMaintenanceDialog(trigger = null)"));
    assert!(APP_JS.contains("trigger && trigger.focus"));
    assert!(APP_JS.contains("if (shown.length >= COMMAND_MAX_RESULTS) return;"));
    assert!(APP_JS.contains("group.items.slice(0, COMMAND_MAX_RESULTS - shown.length)"));
}

#[test]
fn command_palette_highlight_keyboard_recent_and_a11y_contract() {
    let highlight = slice_between(
        APP_JS,
        "function commandHighlightHtml(text, query) {",
        "function setCommandOverflow(count) {",
    );
    for marker in [
        "const source = String(text ?? \"\");",
        "return esc(source);",
        "new RegExp(pattern, \"gi\")",
        "token.replace(/[.*+?^${}()|",
        "ranges.push([match.index, match.index + match[0].length]);",
        "if (last && range[0] <= last[1]) last[1] = Math.max(last[1], range[1]);",
        "<mark class=\"command-highlight\">${esc(source.slice(start, end))}</mark>",
        "if (start > cursor) html += esc(source.slice(cursor, start));",
        "if (cursor < source.length) html += esc(source.slice(cursor));",
    ] {
        assert!(
            highlight.contains(marker),
            "commandHighlightHtml is missing marker {marker}"
        );
    }
    let render = slice_between(
        APP_JS,
        "function renderCommandPalette() {",
        "function setCommandActive(index, scroll = true) {",
    );
    assert!(render.contains("commandHighlightHtml(item.label, query)"));
    assert!(render.contains("commandHighlightHtml(item.meta, query)"));
    assert!(
        !render.contains("${query}"),
        "raw query text must never be interpolated into palette HTML"
    );
    assert!(render.contains("role=\"option\" aria-selected=\"${active}\""));
    assert!(render.contains("aria-activedescendant"));
    assert!(render.contains("aria-expanded"));

    assert!(APP_JS.contains("const COMMAND_PAGE_SIZE = 8;"));
    let bind = slice_between(
        APP_JS,
        "function bindCommandPalette() {",
        "/* ----------------------------------------------------------- maintenance */",
    );
    let keys = slice_between(
        bind,
        "input.addEventListener(\"keydown\", (event) => {",
        "const list = $(\"#command-list\");",
    );
    for marker in [
        "const plainKey = !event.ctrlKey && !event.metaKey",
        "plainKey && event.key === \"Home\"",
        "setCommandActive(0, true);",
        "plainKey && event.key === \"End\"",
        "setCommandActive((state.commandPalette.shown || []).length - 1, true);",
        "plainKey && event.key === \"PageUp\"",
        "moveCommandSelection(-COMMAND_PAGE_SIZE);",
        "plainKey && event.key === \"PageDown\"",
        "moveCommandSelection(COMMAND_PAGE_SIZE);",
        "event.key === \"ArrowDown\"",
        "event.key === \"ArrowUp\"",
        "event.key === \"Enter\"",
        "event.key === \"Escape\"",
    ] {
        assert!(
            keys.contains(marker),
            "palette keydown handler is missing marker {marker}"
        );
    }
    assert!(INDEX_HTML.contains("<kbd>Home</kbd><kbd>End</kbd>"));
    assert!(INDEX_HTML.contains("<kbd>PgUp</kbd><kbd>PgDn</kbd>"));
    assert!(INDEX_HTML.contains("data-i18n=\"command_foot_page\""));
    let zh = i18n_section(APP_JS, "zh");
    let en = i18n_section(APP_JS, "en");
    assert!(zh.contains("Home/End") && zh.contains("PageUp/PageDown"));
    assert!(en.contains("Home/End") && en.contains("PageUp/PageDown"));

    let restore = slice_between(
        APP_JS,
        "function restoreRecentCommands() {",
        "function rememberCommand(id) {",
    );
    assert!(restore.contains("Array.isArray(raw)"));
    assert!(restore.contains(".slice(0, COMMAND_RECENT_LIMIT)"));
    let remember = slice_between(
        APP_JS,
        "function rememberCommand(id) {",
        "function currentThemeKey() {",
    );
    assert!(remember.contains("[id, ...recent.filter((item) => item !== id)]"));
    assert!(remember.contains(".slice(0, COMMAND_RECENT_LIMIT)"));
    assert!(remember.contains("localStorage.setItem(COMMAND_RECENT_KEY"));

    let recent_block = slice_between(render, "if (!query) {", "} else {");
    assert!(recent_block.contains("(state.commandPalette.recent || [])"));
    assert!(recent_block.contains(".slice(0, COMMAND_RECENT_LIMIT)"));
    assert!(recent_block.contains("if (item && !recentIds.has(id))"));
    assert!(recent_block.contains("recentIds.add(id);"));
    assert!(recent_block.contains("recent.push(item);"));
    assert!(recent_block.contains("key: \"recent\""));
    assert!(recent_block.contains("title: t(\"command_group_recent\")"));
    assert!(recent_block.contains(
        "const items = group.items.filter((item) => !recentIds.has(item.id));"
    ));
    assert!(recent_block.contains("if (items.length) groups.push({ ...group, items });"));
    let search_block = slice_between(render, "} else {", "const total = groups.reduce");
    assert!(!search_block.contains("command_group_recent"));
    assert!(!search_block.contains("recentIds"));
    assert!(render.contains("const total = groups.reduce((sum, group) => sum + group.items.length, 0);"));
    assert!(render.contains("if (shown.length >= COMMAND_MAX_RESULTS) return;"));
    assert!(render.contains("const items = group.items.slice(0, COMMAND_MAX_RESULTS - shown.length);"));
}

#[test]
fn command_palette_highlight_css_contract() {
    let css = slice_between(STYLE_CSS, ".command-highlight {", ".command-meta {");
    for marker in [
        ".command-highlight {",
        "padding: 0 1px;",
        "border-radius: 4px;",
        "background: color-mix(in srgb, var(--accent) 24%, transparent);",
        "color: var(--text);",
        "font-weight: inherit;",
        ".command-option.active .command-highlight {",
        "background: color-mix(in srgb, var(--accent) 38%, transparent);",
    ] {
        assert!(
            css.contains(marker),
            "command highlight CSS is missing marker {marker}"
        );
    }
    assert!(
        !contains_hex_color(css),
        "command highlight CSS should use theme tokens instead of hard-coded hex colours"
    );
}


#[test]
fn maintenance_uploads_grace_copy_path_and_mobile_contract() {
    for marker in [
        "function maintenancePathFor(usage, target)",
        "async function copyTextWithFallback(text)",
        "async function copyMaintenancePath(text, button = null)",
        "function maintenanceCopyPathButton(target, ariaKey)",
        "navigator.clipboard",
        "document.execCommand(\"copy\")",
        "data-maintenance-action=\"copy-path\"",
        "aria-label=\"${esc(t(ariaKey))}\"",
        "title=\"${esc(t(\"maintenance_copy_path\"))}\"",
        "class=\"ghost small maintenance-copy-path-btn\"",
        "maintenance_copy_path",
        "maintenance_copy_path_tshark",
        "maintenance_copy_path_jobs",
        "maintenance_copy_path_uploads",
        "maintenance_path_copied",
        "maintenance_path_copy_failed",
        "maintenance_path_empty",
        "action === \"copy-path\"",
        "copyMaintenancePath(maintenancePathFor(ctx.usage, target), button)",
        "button.focus({ preventScroll: true })",
        "Number(uploads.recent) || 0",
        "Number(uploads.recent_bytes) || 0",
        "uploads.grace_secs",
        "maintenance_uploads_grace_minutes",
        "maintenance_uploads_grace_seconds",
        "maintenance_uploads_grace_off",
        "maintenance_uploads_recent",
        "maintenance_uploads_only_recent",
        "uploadsOnlyRecent",
        "uploadsRecentHint",
        "uploadsEmptyHint",
        "const uploadsHint = uploadsRecentHint + uploadsEmptyHint;",
        "uploadsGrace",
        "id=\"maintenance-uploads-grace\"",
        "class=\"maintenance-grace\"",
        "id=\"maintenance-uploads-recent\"",
        "class=\"maintenance-path-row\"",
        "cleaned.files_skipped_recent",
        "maintenance_cleaned_uploads_kept",
        ".replace(\"{kept}\", () => String(skippedRecent))",
    ] {
        assert!(
            APP_JS.contains(marker),
            "app.js is missing upload grace/copy-path marker {marker}"
        );
    }

    let copy_fallback = slice_between(
        APP_JS,
        "async function copyTextWithFallback(text) {",
        "async function copyMaintenancePath(text, button = null) {",
    );
    for marker in [
        "navigator.clipboard",
        "navigator.clipboard.writeText(value)",
        "document.createElement(\"textarea\")",
        "area.setAttribute(\"readonly\", \"\")",
        "document.body.appendChild(area)",
        "document.execCommand(\"copy\")",
        "area.remove()",
    ] {
        assert!(
            copy_fallback.contains(marker),
            "copyTextWithFallback is missing {marker}"
        );
    }
    let copy_path = slice_between(
        APP_JS,
        "async function copyMaintenancePath(text, button = null) {",
        "function maintenanceCopyPathButton(target, ariaKey) {",
    );
    for marker in [
        "toast(t(\"maintenance_path_empty\"), \"warn\"",
        "copyTextWithFallback(value)",
        "toast(t(\"maintenance_path_copied\"), \"good\"",
        "toast(t(\"maintenance_path_copy_failed\"), \"warn\"",
        "document.activeElement === document.body",
        "button.focus({ preventScroll: true })",
    ] {
        assert!(
            copy_path.contains(marker),
            "copyMaintenancePath is missing {marker}"
        );
    }
    let copy_button = slice_between(
        APP_JS,
        "function maintenanceCopyPathButton(target, ariaKey) {",
        "function maintenanceUsageHtml(usage, ui = {}) {",
    );
    for marker in [
        "class=\"ghost small maintenance-copy-path-btn\"",
        "data-maintenance-action=\"copy-path\"",
        "data-maintenance-target=\"${target}\"",
        "aria-label=\"${esc(t(ariaKey))}\"",
        "title=\"${esc(t(\"maintenance_copy_path\"))}\"",
        "esc(t(ariaKey))",
        "esc(t(\"maintenance_copy_path\"))",
    ] {
        assert!(
            copy_button.contains(marker),
            "copy path button is missing {marker}"
        );
    }
    let bind_actions = slice_between(
        APP_JS,
        "const bindActions = () => {",
        "ctx.render = () => {",
    );
    assert!(
        bind_actions.contains("if (action === \"copy-path\") {")
            && bind_actions.contains("copyMaintenancePath(maintenancePathFor(ctx.usage, target), button);"),
        "maintenance click handler must support copy-path with focusable button"
    );
    assert!(
        bind_actions.find("action === \"copy-path\"").unwrap()
            < bind_actions.find("if (ctx.busy) return;").unwrap(),
        "copy-path should work even while cleanup is busy"
    );

    let grace_block = slice_between(
        APP_JS,
        "const uploadsGraceText =",
        "const uploadsRecentKey =",
    );
    for marker in [
        "uploadsGraceSecs <= 0",
        "maintenance_uploads_grace_off",
        "uploadsGraceSecs % 60 === 0",
        "maintenance_uploads_grace_minutes",
        ".replace(\"{minutes}\", () => String(uploadsGraceSecs / 60))",
        "maintenance_uploads_grace_seconds",
        ".replace(\"{seconds}\", () => String(uploadsGraceSecs))",
        "id=\"maintenance-uploads-grace\"",
        "class=\"maintenance-grace\"",
    ] {
        assert!(
            grace_block.contains(marker),
            "uploads grace block is missing {marker}"
        );
    }
    let hint_block = slice_between(
        APP_JS,
        "const uploadsRecentKey =",
        "return `<div class=\"maintenance-summary\">`",
    );
    for marker in [
        "uploadsOnlyRecent",
        "\"maintenance_uploads_only_recent\"",
        "\"maintenance_uploads_recent\"",
        "uploadsEmpty && !busy",
        "\"maintenance_uploads_empty\"",
        "id=\"maintenance-uploads-recent\"",
        "id=\"maintenance-uploads-hint\"",
        ".replace(\"{count}\", () => String(uploadsRecent))",
        ".replace(\"{size}\", () => fmtSize(uploadsRecentBytes))",
    ] {
        assert!(
            hint_block.contains(marker),
            "uploads recent/empty hint block is missing {marker}"
        );
    }

    let tshark_section = slice_between(
        APP_JS,
        "data-maintenance-item=\"tshark_cache\"",
        "data-maintenance-item=\"completed_jobs\"",
    );
    let jobs_section = slice_between(
        APP_JS,
        "data-maintenance-item=\"completed_jobs\"",
        "data-maintenance-item=\"uploads\"",
    );
    let uploads_section = slice_between(
        APP_JS,
        "data-maintenance-item=\"uploads\"",
        "confirmBlock(\"uploads\")",
    );
    for (label, section, target, aria_key) in [
        ("tshark", tshark_section, "tshark_cache", "maintenance_copy_path_tshark"),
        ("jobs", jobs_section, "completed_jobs", "maintenance_copy_path_jobs"),
        ("uploads", uploads_section, "uploads", "maintenance_copy_path_uploads"),
    ] {
        for marker in [
            "class=\"maintenance-path-row\"",
            "class=\"maintenance-path\"",
            &format!("maintenanceCopyPathButton(\"{target}\", \"{aria_key}\")"),
        ] {
            assert!(
                section.contains(marker),
                "{label} maintenance section is missing {marker}"
            );
        }
    }
    for marker in [
        "uploadsGrace",
        "uploadsHint",
        "uploadsAria",
        "uploadsDisabled",
        "esc(uploadsMeta)",
        "id=\"maintenance-clean-uploads\"",
        "data-maintenance-action=\"clean\" data-maintenance-target=\"uploads\"",
    ] {
        assert!(
            uploads_section.contains(marker),
            "uploads maintenance section is missing {marker}"
        );
    }

    let zh_keys = dictionary_keys(i18n_section(APP_JS, "zh"));
    let en_keys = dictionary_keys(i18n_section(APP_JS, "en"));
    for key in [
        "maintenance_uploads_grace_minutes",
        "maintenance_uploads_grace_seconds",
        "maintenance_uploads_grace_off",
        "maintenance_uploads_recent",
        "maintenance_uploads_only_recent",
        "maintenance_copy_path",
        "maintenance_copy_path_tshark",
        "maintenance_copy_path_jobs",
        "maintenance_copy_path_uploads",
        "maintenance_path_copied",
        "maintenance_path_copy_failed",
        "maintenance_path_empty",
        "maintenance_cleaned_uploads_kept",
    ] {
        assert!(zh_keys.contains(key), "missing zh maintenance key {key}");
        assert!(en_keys.contains(key), "missing en maintenance key {key}");
    }
    let zh_section = i18n_section(APP_JS, "zh");
    let en_section = i18n_section(APP_JS, "en");
    for needle in [
        "最近 {minutes} 分钟内修改的文件会保留。",
        "最近 {seconds} 秒内修改的文件会保留。",
        "上传清理宽限期已关闭",
        "受宽限期保护",
        "复制路径",
        "复制 tshark 缓存路径",
        "复制已完成任务路径",
        "复制上传临时文件路径",
        "路径已复制",
        "复制路径失败，请手动选择文本",
        "保留 {kept} 个宽限期内的最近文件",
    ] {
        assert!(
            zh_section.contains(needle),
            "zh dictionary is missing upload grace/copy-path text {needle}"
        );
    }
    for needle in [
        "Files modified within the last {minutes} minute(s) are kept.",
        "Files modified within the last {seconds} second(s) are kept.",
        "grace period is disabled",
        "protected by the grace period",
        "Copy path",
        "Copy tshark cache path",
        "Copy completed jobs path",
        "Copy uploaded temporary files path",
        "Path copied",
        "Failed to copy path; select it manually",
        "kept {kept} recent file(s) within the grace period",
    ] {
        assert!(
            en_section.contains(needle),
            "en dictionary is missing upload grace/copy-path text {needle}"
        );
    }

    let css = slice_between(STYLE_CSS, ".maintenance-panel {", ".compare-swap-row {");
    for marker in [
        ".maintenance-path-row {",
        ".maintenance-path-row .maintenance-path {",
        ".maintenance-copy-path-btn { flex: 0 0 auto; }",
        ".maintenance-grace {",
        "color: var(--muted);",
        "flex: 1 1 180px;",
    ] {
        assert!(
            css.contains(marker),
            "maintenance CSS is missing upload grace/copy-path marker {marker}"
        );
    }
    assert!(
        !css.contains('#'),
        "maintenance copy-path/grace CSS should use theme tokens instead of hard-coded hex colours"
    );
    let mobile = slice_between(
        STYLE_CSS,
        "@media (max-width: 560px)",
        "@media (prefers-reduced-motion: reduce)",
    );
    for marker in [
        ".maintenance-path-row { align-items: stretch; }",
        ".maintenance-copy-path-btn {",
        "flex: 1 1 100%;",
        "min-width: 0;",
        "min-height: 34px;",
        "white-space: normal;",
    ] {
        assert!(
            mobile.contains(marker),
            "390px maintenance copy-path rule is missing {marker}"
        );
    }
}
