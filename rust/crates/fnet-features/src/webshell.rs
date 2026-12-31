//! Webshell and Apache Shiro ``rememberMe`` decryption.
//!
//! Port of ``fnet/features/webshell.py``: ``webshell.shiro``
//! (``checkBox_42``) and ``webshell.decrypt``.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use fnet_core::pcap::{hex_to_bytes, printable_ratio};
use fnet_core::paths;
use regex::Regex;

use crate::common::clean_cell;
use crate::query_cache;
use crate::crypto::{aes_cbc_decrypt, aes_ecb_decrypt, aes_gcm_decrypt, looks_printable};
use crate::pyutil::{
    b64_decode_str, param_or_str, py_list_repr, py_splitlines, strip_whitespace, take_chars,
};
use crate::webshell_rules as rules;

pub const JAVA_MAGIC: &[u8] = b"\xac\xed\x00\x05";

const PHP_MARKERS: &[&[u8]] = &[
    b"<?php", b"<?=", b"eval(", b"assert(", b"system(", b"cmd",
];
const JAVA_MARKERS: &[&[u8]] = &[b"java/", b"java.lang", b"javax.", b"class ", b"sun."];
const COMMON_MARKERS: &[&[u8]] = &[
    b"cmd",
    b"whoami",
    b"id",
    b"flag",
    b"key",
    b"pass",
    b"<?",
    b"{\"",
    b"success",
    b"result",
];
const MEMORY_SHELL_MARKERS: &[&[u8]] = &[
    b"requestcontextlistener",
    b"standardcontext",
    b"filterchain",
    b"filterdef",
    b"servletcontext",
    b"org.apache.catalina",
    b"javax.servlet",
    b"jakarta.servlet",
    b"listener",
    b"valve",
    b"pipeline",
    b"addfilter",
    b"addservlet",
    b"behind",
    b"godzilla",
    b"memoryshell",
    "内存马".as_bytes(),
];
const STRONG_MEMORY_MARKERS: &[&str] = &[
    "requestcontextlistener",
    "standardcontext",
    "filterdef",
    "addfilter",
    "addservlet",
    "org.apache.catalina",
    "javax.servlet",
    "jakarta.servlet",
    "behind",
    "godzilla",
    "memoryshell",
    "内存马",
];
const CMD_MARKERS: &[&[u8]] = &[
    b"$_post",
    b"$_get",
    b"$_request",
    b"$_server",
    b"base64_decode",
    b"assert(",
    b"eval(",
    b"system(",
    b"passthru",
    b"shell_exec",
    b"array_map",
    b"create_function",
    b"gzinflate",
    b"proc_open",
    b"popen(",
    b"stream_get_contents",
    b"ini_set",
    b"set_time_limit",
    b"magic_quotes",
    b"curl_exec",
    b"file_get_contents",
    b"die()",
];

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn b64_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/]{16,}={0,2}").unwrap())
}

fn hex_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(?:[0-9a-f]{2}){8,}\b").unwrap())
}

fn client_ua_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)behinder|godzilla|antsword").unwrap())
}

fn caidao_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)->\|(.*?)\|<-").unwrap())
}

fn cell(row: &[String], index: usize) -> String {
    row.get(index).cloned().unwrap_or_default()
}

/// ``_b64`` from ``fnet/features/webshell.py`` (str input with URL unquote).
fn b64_text(value: &str) -> Option<Vec<u8>> {
    let unquoted = crate::text_scan::url_unquote(value);
    let cleaned = strip_whitespace(&unquoted);
    let length = cleaned.chars().count();
    if length < 8 {
        return None;
    }
    let padding = (4 - length % 4) % 4;
    let mut candidate = cleaned;
    candidate.push_str(&"=".repeat(padding));
    b64_decode_str(&candidate)
}

fn score(data: &[u8]) -> i64 {
    if data.is_empty() {
        return -1;
    }
    if data.starts_with(JAVA_MAGIC) {
        return 100;
    }
    let ascii_text = data
        .iter()
        .filter(|&&byte| {
            (32..127).contains(&byte) || byte == 9 || byte == 10 || byte == 13
        })
        .count();
    let mut value = (ascii_text as f64 / data.len() as f64 * 50.0) as i64;
    if let Ok(text) = std::str::from_utf8(data) {
        if !text.is_empty() {
            let printable = text
                .chars()
                .filter(|ch| crate::pyutil::is_printable_char(*ch))
                .count();
            if printable as f64 / text.chars().count() as f64 > 0.9 {
                value = value.max(50);
            }
        }
    }
    let lowered: Vec<u8> = data.iter().map(|byte| byte.to_ascii_lowercase()).collect();
    for marker in PHP_MARKERS
        .iter()
        .chain(JAVA_MARKERS.iter())
        .chain(COMMON_MARKERS.iter())
    {
        if contains_bytes(&lowered, marker) {
            value += 12;
        }
    }
    if MEMORY_SHELL_MARKERS
        .iter()
        .any(|marker| contains_bytes(&lowered, marker))
    {
        value += 18;
    }
    value
}

pub fn memory_shell_markers(data: &[u8]) -> Vec<String> {
    let lowered: Vec<u8> = data.iter().map(|byte| byte.to_ascii_lowercase()).collect();
    MEMORY_SHELL_MARKERS
        .iter()
        .filter(|marker| contains_bytes(&lowered, marker))
        .map(|marker| String::from_utf8_lossy(marker).to_string())
        .collect()
}

fn java_strings(data: &[u8], minimum: usize) -> Vec<String> {
    let mut strings: Vec<String> = Vec::new();
    let mut index = 0usize;
    while index + 2 <= data.len() {
        let length = u16::from_be_bytes([data[index], data[index + 1]]) as usize;
        if (2..=512).contains(&length) && index + 2 + length <= data.len() {
            let chunk = &data[index + 2..index + 2 + length];
            if let Ok(text) = std::str::from_utf8(chunk) {
                if text.chars().all(crate::pyutil::is_printable_char)
                    && text.chars().count() >= minimum
                {
                    strings.push(text.to_string());
                    index += 2 + length;
                    continue;
                }
            }
        }
        index += 1;
    }
    let mut cursor = 0usize;
    while cursor < data.len() {
        if (0x20..=0x7e).contains(&data[cursor]) {
            let start = cursor;
            while cursor < data.len() && (0x20..=0x7e).contains(&data[cursor]) {
                cursor += 1;
            }
            if cursor - start >= 4 {
                strings.push(String::from_utf8_lossy(&data[start..cursor]).to_string());
            }
        } else {
            cursor += 1;
        }
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut unique = Vec::new();
    for text in strings {
        if seen.insert(text.clone()) {
            unique.push(text);
        }
    }
    unique
}

/// Load candidate Shiro keys (manual key + bundled key list).
pub fn load_shiro_keys(manual: &str) -> Vec<(String, Vec<u8>)> {
    let mut keys: Vec<(String, Vec<u8>)> = Vec::new();
    if !manual.is_empty() {
        let raw = match b64_text(manual) {
            Some(bytes) if !bytes.is_empty() => bytes,
            _ => manual.as_bytes().to_vec(),
        };
        if matches!(raw.len(), 16 | 24 | 32) {
            keys.push(("手动密钥".to_string(), raw));
        }
    }
    let key_file = paths::resource(&["shiro_keys.txt"]);
    if key_file.is_file() {
        if let Ok(bytes) = std::fs::read(&key_file) {
            let text = String::from_utf8_lossy(&bytes).to_string();
            for line in py_splitlines(&text) {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some(raw) = b64_text(line) {
                    if !raw.is_empty() && matches!(raw.len(), 16 | 24 | 32) {
                        keys.push((line.to_string(), raw));
                    }
                }
            }
        }
    }
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut unique = Vec::new();
    for (label, key) in keys {
        if seen.insert(key.clone()) {
            unique.push((label, key));
        }
    }
    unique
}

fn decrypt_shiro(
    blob: &[u8],
    keys: &[(String, Vec<u8>)],
) -> Option<(String, Vec<u8>, String)> {
    for (label, key) in keys {
        if key.len() < 16 {
            continue;
        }
        let mut variants: Vec<(&'static str, &[u8], Option<&[u8]>)> = Vec::new();
        if blob.len() >= 32 && blob.len() % 16 == 0 {
            variants.push(("CBC(IV=前16字节)", &blob[16..], Some(&blob[..16])));
            variants.push(("CBC(IV=key[:16])", blob, Some(&key[..16])));
        }
        if blob.len() % 16 == 0 {
            variants.push(("ECB", blob, None));
        }
        for (mode, data, iv) in variants {
            if data.len() < 16 {
                continue;
            }
            let first = match iv {
                Some(iv) => aes_cbc_decrypt(&data[..16], key, iv),
                None => aes_ecb_decrypt(&data[..16], key),
            };
            if !(first.starts_with(&JAVA_MAGIC[..4]) || looks_printable(&first, 0.8)) {
                continue;
            }
            let plain = match iv {
                Some(iv) => aes_cbc_decrypt(data, key, iv),
                None => aes_ecb_decrypt(data, key),
            };
            if score(&plain) >= 20 || first.starts_with(&JAVA_MAGIC[..4]) {
                return Some((label.clone(), plain, mode.to_string()));
            }
        }
        if blob.len() >= 32 {
            for (mode, gcm_iv) in [
                ("GCM(IV=前16字节)", &blob[..16]),
                ("GCM(IV=key[:16])", &key[..16]),
            ] {
                let (plain, valid) = aes_gcm_decrypt(&blob[16..], key, gcm_iv);
                if plain.is_empty() {
                    continue;
                }
                if valid || score(&plain) >= 40 {
                    let suffix = if valid { "" } else { " (tag 未校验)" };
                    return Some((label.clone(), plain, format!("{mode}{suffix}")));
                }
            }
        }
    }
    None
}

pub fn shiro(ctx: &mut FeatureContext) {
    let manual = param_or_str(&ctx.params, "shiro_key", "");
    let mode = param_or_str(&ctx.params, "shiro_mode", "auto");
    let keys = load_shiro_keys(if mode == "diy" { &manual } else { "" });
    if mode == "diy" && keys.is_empty() {
        ctx.report("手动模式需要有效的 Shiro 密钥（Base64 或 16/24/32 字节）", "error");
        return;
    }
    if mode != "diy" && keys.is_empty() {
        ctx.report("没有可用的 Shiro 密钥，请检查 assets/shiro_keys.txt", "error");
        return;
    }
    if mode != "diy" {
        ctx.report(&format!("自动模式：已加载 {} 个候选密钥", keys.len()), "info");
    }

    let remember = param_or_str(&ctx.params, "shiro_remember", "rememberMe");
    let display_filter = format!("http.cookie contains \"{remember}\"");
    let fields: Vec<String> = [
        "frame.number",
        "tcp.stream",
        "http.request.uri",
        "http.cookie",
        "http.host",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let rows = query_cache::rows(ctx, &fields, &display_filter, 20_000, None);
    if rows.is_empty() {
        ctx.report(
            &format!("没有发现包含 {remember} Cookie 的 HTTP 请求"),
            "warn",
        );
        return;
    }

    let mut found: Vec<(String, String)> = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        if index % 20 == 0 {
            ctx.set_progress((index as f64 / rows.len() as f64 * 95.0) as i32);
            if ctx.check_cancel().is_err() {
                return;
            }
        }
        let frame = cell(row, 0);
        let stream = cell(row, 1);
        let uri = cell(row, 2);
        let cookie = cell(row, 3);
        let host = cell(row, 4);
        let mut value = String::new();
        for part in cookie.split(';') {
            let part = part.trim();
            let (name, raw) = part.split_once('=').unwrap_or((part, ""));
            if name == remember {
                value = raw.to_string();
                break;
            }
        }
        if value.is_empty() {
            continue;
        }
        let blob = match b64_text(&value) {
            Some(bytes) if !bytes.is_empty() => bytes,
            _ => {
                ctx.report(&format!("帧 {frame} Cookie 不是有效 Base64"), "warn");
                continue;
            }
        };
        let result = decrypt_shiro(&blob, &keys);
        let Some((key_label, plain, variant)) = result else {
            ctx.report(
                &format!("帧 {frame} 未能解密（尝试了 {} 个密钥）", keys.len()),
                "warn",
            );
            continue;
        };
        if let Some(entry) = found.iter_mut().find(|(key, _)| *key == key_label) {
            entry.1 = variant.clone();
        } else {
            found.push((key_label.clone(), variant.clone()));
        }
        ctx.report(&format!("===== 帧 {frame} 解密成功 ====="), "good");
        ctx.report(&format!("Host: {host}  URI: {uri}"), "info");
        ctx.report(
            &format!("密钥: {key_label}  模式: {variant}"),
            "good",
        );
        ctx.report(
            &format!(
                "明文长度: {} 字节  是否 Java 序列化: {}",
                plain.len(),
                if plain.starts_with(JAVA_MAGIC) { "是" } else { "否" }
            ),
            "info",
        );
        let suffix;
        if plain.starts_with(JAVA_MAGIC) {
            let strings = java_strings(&plain, 4);
            if !strings.is_empty() {
                ctx.report("Java 序列化中的字符串:", "good");
                for text in strings.iter().take(80) {
                    ctx.report(&format!("  {}", clean_cell(text, 240)), "good");
                }
            }
            suffix = ".ser";
        } else {
            let text = crate::text_decode::payload_text(&plain);
            for line in py_splitlines(&text).into_iter().take(60) {
                if !line.trim().is_empty() {
                    ctx.report(&format!("  {}", clean_cell(line, 240)), "info");
                }
            }
            suffix = ".bin";
        }
        let _ = ctx.write_output(&format!("shiro_{frame}_{stream}{suffix}"), &plain);
        let plain_text = crate::text_decode::payload_text(&plain);
        let summary_target = if uri.is_empty() { &host } else { &uri };
        ctx.add_finding(
            "webshell",
            &format!("Shiro 解密 {summary_target}"),
            &frame,
            &format!(
                "密钥 {key_label} · 模式 {variant} · {suffix}\n{}",
                take_chars(&plain_text, 800)
            ),
            "good",
            None,
        );
        for flag in find_flags(&plain_text) {
            ctx.report(&format!("发现 flag: {flag}"), "good");
            ctx.add_finding(
                "flag",
                &flag,
                &frame,
                &format!("Shiro 解密结果（{key_label}）"),
                "good",
                None,
            );
        }
    }

    if !found.is_empty() {
        ctx.report("===== 命中的 Shiro 密钥 =====", "good");
        for (key, variant) in &found {
            ctx.report(&format!("{key}  ({variant})"), "good");
        }
        ctx.report(
            "提示：若解出的序列化数据包含上传的 webshell，请把该密钥填入 Webshell 解密设置后运行 Webshell 解密。",
            "info",
        );
    } else {
        ctx.report("没有成功解密的 Shiro 流量", "warn");
    }
    ctx.set_progress(100);
}

// ---------------------------------------------------------------------------
// Webshell decryption
// ---------------------------------------------------------------------------

fn plain_payload(blob: &[u8]) -> bool {
    if !looks_printable(blob, 0.7) {
        return false;
    }
    let lowered: Vec<u8> = blob.iter().map(|byte| byte.to_ascii_lowercase()).collect();
    let matches = CMD_MARKERS
        .iter()
        .filter(|marker| contains_bytes(&lowered, marker))
        .count();
    matches >= 2 || (contains_bytes(&lowered, PHP_MARKERS[0]) && matches >= 1)
}

fn extract_blobs(text: &str) -> Vec<Vec<u8>> {
    let mut blobs: Vec<Vec<u8>> = Vec::new();
    for mat in b64_re().find_iter(text) {
        if let Some(raw) = b64_text(mat.as_str()) {
            if !raw.is_empty() && raw.len() >= 16 {
                blobs.push(raw);
            }
        }
    }
    for mat in hex_re().find_iter(text) {
        let raw = hex_to_bytes(mat.as_str());
        if !raw.is_empty() {
            blobs.push(raw);
        }
    }
    blobs
}

fn printable_text(data: &[u8]) -> String {
    let text = crate::text_decode::payload_text(data);
    let lines: Vec<&str> = py_splitlines(&text)
        .into_iter()
        .filter(|line| !line.trim().is_empty())
        .take(80)
        .collect();
    lines.join("\n")
}

fn decrypt_with_family(
    data: &[u8],
    password: &str,
    family: &str,
) -> Option<(String, Vec<u8>, String)> {
    if password.is_empty() {
        return None;
    }
    let mut best: Option<(i64, String, Vec<u8>, String)> = None;
    for rule in rules::rules_for(family, "", "", "", b"") {
        let keys = rules::derive_keys(password, rule);
        if keys.is_empty() {
            continue;
        }
        for (key_label, variant, plain) in rules::decrypt_candidates(data, &keys, rule) {
            if plain.is_empty() {
                continue;
            }
            let value = score(&plain);
            let label = format!("{key_label} · {}/{} · {variant}", rule.family, rule.variant);
            if value > best.as_ref().map(|item| item.0).unwrap_or(0) {
                best = Some((value, label, plain, rule.variant.to_string()));
            }
        }
    }
    match best {
        Some((value, label, plain, variant)) if value >= 20 => Some((label, plain, variant)),
        _ => None,
    }
}

fn report_memory_shell(
    ctx: &mut FeatureContext,
    frame: &str,
    uri: &str,
    plain: &[u8],
    family: &str,
) {
    let markers = memory_shell_markers(plain);
    let strong = markers
        .iter()
        .filter(|marker| STRONG_MEMORY_MARKERS.contains(&marker.as_str()))
        .count();
    let weak = markers.len() - strong;
    if strong < 1 && weak < 2 {
        return;
    }
    ctx.report(
        &format!(
            "检测到 {family} 内存马特征（强度 {strong} 强 / {weak} 弱）: {}",
            markers.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
        ),
        "warn",
    );
    let mut extra = BTreeMap::new();
    extra.insert("strength_strong".into(), strong.to_string());
    extra.insert("strength_weak".into(), weak.to_string());
    extra.insert(
        "markers".into(),
        py_list_repr(&markers.iter().take(20).cloned().collect::<Vec<_>>()),
    );
    ctx.add_finding(
        "webshell",
        &format!("{family} 内存马特征 {uri}"),
        frame,
        &format!(
            "命中标记: {}\n强度: 强 {strong} / 弱 {weak}\n{}",
            markers.join(", "),
            take_chars(&printable_text(plain), 600)
        ),
        "warn",
        Some(extra),
    );
}

fn report_java_class(
    ctx: &mut FeatureContext,
    frame: &str,
    uri: &str,
    data: &[u8],
) -> bool {
    let Some(info) = rules::analyze_java_class(data) else {
        return false;
    };
    ctx.report("===== Java class 内存马取证 =====", "warn");
    ctx.report(&info.summary, "warn");
    ctx.report(
        &format!(
            "类名: {}  父类: {}  类型: {}",
            if info.class_name.is_empty() { "-" } else { &info.class_name },
            if info.super_class.is_empty() { "-" } else { &info.super_class },
            info.kind
        ),
        "info",
    );
    if !info.interfaces.is_empty() {
        ctx.report(
            &format!(
                "接口: {}",
                info.interfaces.iter().take(10).cloned().collect::<Vec<_>>().join(", ")
            ),
            "info",
        );
    }
    if !info.registration_markers.is_empty() {
        ctx.report(
            &format!(
                "注册/调用特征: {}",
                info.registration_markers
                    .iter()
                    .take(12)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            "info",
        );
    }
    if !info.url_patterns.is_empty() {
        ctx.report(
            &format!(
                "URL 模式: {}",
                info.url_patterns.iter().take(12).cloned().collect::<Vec<_>>().join(", ")
            ),
            "info",
        );
    }
    if !info.interesting_strings.is_empty() {
        for text in info.interesting_strings.iter().take(40) {
            ctx.report(&format!("  {}", clean_cell(text, 200)), "info");
        }
    }
    let _ = ctx.write_output(&format!("webshell_memory_{frame}.class"), data);
    let _ = ctx.write_output_text(
        &format!("webshell_memory_{frame}.txt"),
        &format!(
            "{}\n\n{}",
            info.summary,
            info.interesting_strings.join("\n")
        ),
    );
    let mut extra = BTreeMap::new();
    extra.insert("family".into(), "memory-shell".into());
    extra.insert("class".into(), info.class_name.clone());
    extra.insert("kind".into(), info.kind.clone());
    let detail = format!(
        "{}\n{}\n来源 URI: {}",
        info.summary,
        info.interesting_strings
            .iter()
            .take(30)
            .map(|text| format!("  {text}"))
            .collect::<Vec<_>>()
            .join("\n"),
        if uri.is_empty() { "-" } else { uri }
    );
    ctx.add_finding(
        "webshell",
        &format!(
            "Java 内存马 {} {}",
            info.kind,
            if info.class_name.is_empty() { "-" } else { &info.class_name }
        ),
        frame,
        &detail,
        "warn",
        Some(extra),
    );
    true
}

type ResponseIndex = HashMap<String, Vec<(i64, Vec<u8>, String)>>;

fn load_responses(ctx: &FeatureContext) -> ResponseIndex {
    let fields: Vec<String> = [
        "frame.number",
        "tcp.stream",
        "http.file_data",
        "http.content_type",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let rows = query_cache::rows(ctx, &fields, "http.response", 200_000, None);
    let mut responses: ResponseIndex = HashMap::new();
    for row in rows {
        let frame = cell(&row, 0);
        let stream = cell(&row, 1);
        let raw = cell(&row, 2);
        let ctype = cell(&row, 3);
        let data = hex_to_bytes(&raw);
        if frame.is_empty() || data.is_empty() {
            continue;
        }
        let Ok(number) = frame.parse::<i64>() else {
            continue;
        };
        responses
            .entry(stream)
            .or_default()
            .push((number, data, ctype));
    }
    responses
}

fn report_restored_output(
    ctx: &mut FeatureContext,
    frame: &str,
    uri: &str,
    text: &str,
    source: &str,
    level: &str,
) {
    let info = rules::restore_output(text);
    if !info.commands.is_empty() {
        ctx.report(
            &format!(
                "命令: {}",
                info.commands
                    .iter()
                    .take(8)
                    .map(|item| clean_cell(item, 160))
                    .collect::<Vec<_>>()
                    .join(" | ")
            ),
            "good",
        );
    }
    if !info.operations.is_empty() {
        ctx.report(&format!("操作: {}", info.operations.join(", ")), "info");
    }
    if !info.files.is_empty() {
        ctx.report(
            &format!(
                "文件: {}",
                info.files
                    .iter()
                    .take(10)
                    .map(|item| clean_cell(item, 120))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            "info",
        );
    }
    if !info.output.is_empty() {
        for line in py_splitlines(&info.output).into_iter().take(40) {
            ctx.report(&format!("  {}", clean_cell(line, 240)), "info");
        }
    }
    let commands_detail = if info.commands.is_empty() {
        "-".to_string()
    } else {
        info.commands
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };
    let operations_detail = if info.operations.is_empty() {
        "-".to_string()
    } else {
        info.operations.join(", ")
    };
    let mut extra = BTreeMap::new();
    extra.insert(
        "commands".into(),
        py_list_repr(&info.commands.iter().take(10).cloned().collect::<Vec<_>>()),
    );
    extra.insert("operations".into(), py_list_repr(&info.operations));
    extra.insert(
        "files".into(),
        py_list_repr(&info.files.iter().take(20).cloned().collect::<Vec<_>>()),
    );
    ctx.add_finding(
        "webshell",
        &format!("命令输出 {}", if uri.is_empty() { "-" } else { uri }),
        frame,
        &format!(
            "来源: {source}\n命令: {commands_detail}\n操作: {operations_detail}\n{}",
            take_chars(&info.output, 700)
        ),
        level,
        Some(extra),
    );
    for flag in &info.flags {
        ctx.report(&format!("发现 flag: {flag}"), "good");
        ctx.add_finding(
            "flag",
            flag,
            frame,
            &format!("命令输出（{source}）"),
            "good",
            None,
        );
    }
}

fn pair_responses(
    ctx: &mut FeatureContext,
    responses: &ResponseIndex,
    used: &mut HashSet<i64>,
    request_frame: &str,
    stream: &str,
    uri: &str,
    password: &str,
    family: &str,
) -> usize {
    let Ok(number) = request_frame.parse::<i64>() else {
        return 0;
    };
    let mut hits = 0usize;
    let Some(candidates) = responses.get(stream) else {
        return 0;
    };
    for (frame_number, data, ctype) in candidates {
        if *frame_number <= number || used.contains(frame_number) {
            continue;
        }
        if data.len() > 2 * 1024 * 1024 {
            continue;
        }
        let result = decrypt_with_family(data, password, family);
        let mut text = String::new();
        let mut label = String::new();
        if let Some((result_label, plain, _variant)) = result {
            label = result_label;
            text = crate::text_decode::payload_text(&plain);
            let suffix = if plain.starts_with(JAVA_MAGIC) { ".ser" } else { ".txt" };
            let _ = ctx.write_output(
                &format!("webshell_response_{frame_number}{suffix}"),
                &plain,
            );
            if plain.starts_with(rules::JAVA_MAGIC) {
                report_java_class(ctx, &frame_number.to_string(), uri, &plain);
            }
        } else if printable_ratio(data) >= 0.65 {
            text = crate::text_decode::payload_text(data);
            let lowered: Vec<u8> = data.iter().map(|byte| byte.to_ascii_lowercase()).collect();
            let marker_hit = CMD_MARKERS
                .iter()
                .any(|marker| contains_bytes(&lowered, marker));
            if !(marker_hit || !find_flags(&text).is_empty()) {
                continue;
            }
            label = format!(
                "明文响应 ({})",
                if ctype.is_empty() { "-" } else { ctype }
            );
            let _ = ctx.write_output(&format!("webshell_response_{frame_number}.txt"), data);
        }
        if text.trim().is_empty() {
            continue;
        }
        used.insert(*frame_number);
        hits += 1;
        ctx.report(
            &format!("===== 帧 {frame_number} 响应解密 ({label}) ====="),
            "good",
        );
        report_restored_output(
            ctx,
            &frame_number.to_string(),
            uri,
            &text,
            &format!("响应 · {label}"),
            "good",
        );
    }
    hits
}

fn latin1_marker(marker: &[u8]) -> String {
    marker.iter().map(|&byte| byte as char).collect()
}

fn handle_caidao(ctx: &mut FeatureContext, text: &str) -> usize {
    let mut count = 0usize;
    for caps in caidao_re().captures_iter(text) {
        let Some(group) = caps.get(1) else {
            continue;
        };
        let raw = match b64_text(group.as_str()) {
            Some(bytes) if !bytes.is_empty() => bytes,
            _ => continue,
        };
        count += 1;
        let decoded = crate::text_decode::payload_text(&raw);
        ctx.report("===== 菜刀数据块 =====", "good");
        for line in py_splitlines(&decoded).into_iter().take(40) {
            if !line.trim().is_empty() {
                ctx.report(&format!("  {}", clean_cell(line, 240)), "info");
            }
        }
        let _ = ctx.write_output_text(&format!("caidao_{count}.txt"), &decoded);
    }
    if count == 0 {
        for blob in extract_blobs(text).into_iter().take(20) {
            let decoded = crate::text_decode::payload_text(&blob);
            if PHP_MARKERS
                .iter()
                .any(|marker| decoded.contains(&latin1_marker(marker)))
            {
                count += 1;
                ctx.report("===== 菜刀候选载荷 =====", "good");
                for line in py_splitlines(&decoded).into_iter().take(40) {
                    if !line.trim().is_empty() {
                        ctx.report(&format!("  {}", clean_cell(line, 240)), "info");
                    }
                }
                let _ = ctx.write_output_text(&format!("caidao_{count}.txt"), &decoded);
            }
        }
    }
    count
}

fn scan_responses(ctx: &mut FeatureContext) -> Option<usize> {
    let fields: Vec<String> = [
        "frame.number",
        "tcp.stream",
        "http.response_in",
        "http.file_data",
        "http.content_type",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let rows = query_cache::rows(ctx, &fields, "http.response", 100_000, None);
    if rows.is_empty() {
        return Some(0);
    }
    let mut found = 0usize;
    for (index, row) in rows.iter().enumerate() {
        if index % 200 == 0 && ctx.check_cancel().is_err() {
            return None;
        }
        let frame = cell(row, 0);
        let raw = cell(row, 3);
        let ctype = cell(row, 4);
        if raw.is_empty() {
            continue;
        }
        let data = hex_to_bytes(&raw);
        if data.is_empty() || printable_ratio(&data) < 0.6 {
            continue;
        }
        let text = crate::text_decode::payload_text(&data);
        let lowered: Vec<u8> = data.iter().map(|byte| byte.to_ascii_lowercase()).collect();
        let marker_hits = CMD_MARKERS
            .iter()
            .filter(|marker| contains_bytes(&lowered, marker))
            .count();
        let flags = find_flags(&text);
        let command_output =
            marker_hits >= 1 || text.contains("X@Y") || text.contains("[S]");
        if !command_output && flags.is_empty() {
            continue;
        }
        found += 1;
        ctx.report(&format!("===== 帧 {frame} 响应数据 ====="), "good");
        ctx.report(
            &format!(
                "Content-Type: {}  长度: {} 字节",
                if ctype.is_empty() { "-" } else { &ctype },
                data.len()
            ),
            "info",
        );
        for line in py_splitlines(&text).into_iter().take(60) {
            if !line.trim().is_empty() {
                ctx.report(&format!("  {}", clean_cell(line, 240)), "info");
            }
        }
        let _ = ctx.write_output(&format!("webshell_response_{frame}.txt"), &data);
        report_restored_output(ctx, &frame, "", &text, "响应明文扫描", "good");
        for flag in flags {
            ctx.report(&format!("发现 flag: {flag}"), "good");
        }
    }
    Some(found)
}

pub fn decrypt(ctx: &mut FeatureContext) {
    let family = param_or_str(&ctx.params, "webshell_mode", "auto");
    let password = param_or_str(&ctx.params, "webshell_password", "");
    let display_filter = param_or_str(&ctx.params, "webshell_filter", "")
        .trim()
        .to_string();
    if family == "off" {
        ctx.report("Webshell 解密已关闭", "info");
        return;
    }
    if matches!(
        family.as_str(),
        "godzilla" | "behinder" | "behinder4" | "antsword" | "tianxie"
    ) && password.is_empty()
    {
        ctx.report("请在 Webshell 设置中填写连接密码/密钥", "error");
        return;
    }
    ctx.report(
        &format!(
            "Webshell 规则库: {} 条 / {} 个家族 ({})",
            rules::RULES.len(),
            rules::FAMILIES.len(),
            rules::FAMILIES.join(", ")
        ),
        "info",
    );

    let fields: Vec<String> = [
        "frame.number",
        "tcp.stream",
        "http.request.method",
        "http.request.uri",
        "http.file_data",
        "urlencoded-form.value",
        "http.cookie",
        "http.content_type",
        "http.user_agent",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let rows = if !display_filter.is_empty() {
        query_cache::rows(ctx, &fields, &display_filter, 200_000, None)
    } else {
        query_cache::rows(ctx, &fields, "http.request", 200_000, None)
    };
    if rows.is_empty() {
        ctx.report("没有发现 HTTP 请求", "warn");
        return;
    }
    let responses = load_responses(ctx);
    let mut used_responses: HashSet<i64> = HashSet::new();
    let mut response_hits = 0usize;

    let mut total = 0usize;
    let mut hits = 0usize;
    for (index, row) in rows.iter().enumerate() {
        if index % 100 == 0 {
            ctx.set_progress((index as f64 / rows.len() as f64 * 95.0) as i32);
            if ctx.check_cancel().is_err() {
                return;
            }
        }
        let frame = cell(row, 0);
        let stream = cell(row, 1);
        let method = cell(row, 2);
        let uri = cell(row, 3);
        let content_type = cell(row, 7);
        let user_agent = cell(row, 8);
        let text = format!("{}\n{}\n{}", cell(row, 4), cell(row, 5), cell(row, 6));
        if text.trim().is_empty() {
            continue;
        }
        total += 1;
        if family == "auto" && client_ua_re().is_match(&user_agent) {
            ctx.report(
                &format!("帧 {frame} 客户端特征: {}", clean_cell(&user_agent, 160)),
                "warn",
            );
        }
        if family == "auto"
            && content_type.to_lowercase().contains("octet-stream")
            && method.to_uppercase() == "POST"
        {
            ctx.report(
                &format!("帧 {frame} POST 二进制正文（可能是冰蝎 4.x 变体）"),
                "info",
            );
        }
        if family == "caidao" {
            hits += handle_caidao(ctx, &text);
            continue;
        }
        let blobs = extract_blobs(&text);
        for blob in blobs {
            if blob.len() < 16 {
                continue;
            }
            if blob.starts_with(rules::JAVA_MAGIC) {
                hits += 1;
                ctx.report(&format!("===== 帧 {frame} 上传 Java class ====="), "warn");
                report_java_class(ctx, &frame, &uri, &blob);
                continue;
            }
            if family == "auto" && plain_payload(&blob) {
                hits += 1;
                let decoded = printable_text(&blob);
                let decoded_lower = decoded.to_lowercase();
                let plain_hit = CMD_MARKERS
                    .iter()
                    .any(|marker| decoded_lower.contains(&latin1_marker(marker)));
                if !plain_hit {
                    continue;
                }
                ctx.report(&format!("===== 帧 {frame} 明文/Base64 载荷 ====="), "good");
                ctx.report(&format!("URI: {uri}  方向: 请求"), "info");
                for line in py_splitlines(&decoded).into_iter().take(50) {
                    ctx.report(&format!("  {}", clean_cell(line, 240)), "info");
                }
                let _ = ctx.write_output(&format!("webshell_{frame}_plain.txt"), &blob);
                ctx.add_finding(
                    "webshell",
                    &format!("Webshell 明文载荷 {uri}"),
                    &frame,
                    &take_chars(&decoded, 800),
                    "warn",
                    None,
                );
                report_memory_shell(ctx, &frame, &uri, &blob, "明文");
                report_restored_output(ctx, &frame, &uri, &decoded, "明文请求", "warn");
                response_hits += pair_responses(
                    ctx,
                    &responses,
                    &mut used_responses,
                    &frame,
                    &stream,
                    &uri,
                    &password,
                    &family,
                );
                for flag in find_flags(&decoded) {
                    ctx.report(&format!("发现 flag: {flag}"), "good");
                    ctx.add_finding(
                        "flag",
                        &flag,
                        &frame,
                        "Webshell 明文载荷",
                        "good",
                        None,
                    );
                }
                continue;
            }
            let families: Vec<&str> = if family == "auto" {
                vec!["godzilla", "behinder", "behinder4", "antsword", "tianxie"]
            } else {
                vec![family.as_str()]
            };
            for name in families {
                let Some((key_label, plain, variant)) =
                    decrypt_with_family(&blob, &password, name)
                else {
                    continue;
                };
                if score(&plain) < 20 {
                    continue;
                }
                hits += 1;
                ctx.report(
                    &format!("===== 帧 {frame} {name} 解密成功 ({variant}) ====="),
                    "good",
                );
                ctx.report(&format!("URI: {uri}  密钥: {key_label}"), "info");
                let decoded = printable_text(&plain);
                for line in py_splitlines(&decoded).into_iter().take(50) {
                    ctx.report(&format!("  {}", clean_cell(line, 240)), "info");
                }
                let suffix;
                if plain.starts_with(rules::JAVA_MAGIC) {
                    report_java_class(ctx, &frame, &uri, &plain);
                    suffix = ".class";
                } else {
                    suffix = if plain.starts_with(JAVA_MAGIC) { ".ser" } else { ".txt" };
                    report_restored_output(
                        ctx,
                        &frame,
                        &uri,
                        &decoded,
                        &format!("{name} 请求"),
                        "good",
                    );
                }
                let _ = ctx.write_output(
                    &format!("webshell_{frame}_{name}{suffix}"),
                    &plain,
                );
                ctx.add_finding(
                    "webshell",
                    &format!("{name} 解密 {uri}"),
                    &frame,
                    &format!(
                        "密钥 {key_label} · {variant}\n{}",
                        take_chars(&printable_text(&plain), 800)
                    ),
                    "good",
                    None,
                );
                if name.starts_with("godzilla") || name.starts_with("behinder") {
                    report_memory_shell(ctx, &frame, &uri, &plain, name);
                }
                response_hits += pair_responses(
                    ctx,
                    &responses,
                    &mut used_responses,
                    &frame,
                    &stream,
                    &uri,
                    &password,
                    name,
                );
                for flag in find_flags(&crate::text_decode::payload_text(&plain)) {
                    ctx.report(&format!("发现 flag: {flag}"), "good");
                    ctx.add_finding(
                        "flag",
                        &flag,
                        &frame,
                        &format!("{name} 解密结果"),
                        "good",
                        None,
                    );
                }
                break;
            }
        }
    }
    let Some(scanned) = scan_responses(ctx) else {
        return;
    };
    ctx.report(
        &format!(
            "扫描 {total} 个请求，成功解密 {hits} 处，请求/响应配对还原 {response_hits} 处，响应明文 {scanned} 处"
        ),
        if hits > 0 || scanned > 0 || response_hits > 0 {
            "good"
        } else {
            "warn"
        },
    );
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    const KEY_TEXT: &str = "kPH+bIxk5D2deZiIxcaaaA==";
    const IV: &[u8] = b"0123456789abcdef";

    #[test]
    fn shiro_gcm_payload_decrypts() {
        let key = base64::engine::general_purpose::STANDARD
            .decode(KEY_TEXT)
            .unwrap();
        // IV || aes_gcm_encrypt(b"flag{shiro_gcm_unit}", KEY, IV)
        let mut blob = IV.to_vec();
        blob.extend_from_slice(
            &hex_to_bytes(
                "6057528990f50c5560bea291155272e1e67c6e84997717fe8451c0fd5559e5c935ab384a",
            ),
        );
        let result = decrypt_shiro(&blob, &[("test".to_string(), key)]).unwrap();
        assert_eq!(result.0, "test");
        assert_eq!(result.1, b"flag{shiro_gcm_unit}");
        assert!(result.2.contains("GCM"));
    }

    #[test]
    fn shiro_cbc_payload_decrypts() {
        let key = crate::pyutil::tolerant_b64_decode(KEY_TEXT.as_bytes()).unwrap();
        // IV || aes_cbc_encrypt(JAVA_MAGIC + b"\x00\x05t\x00\x04testflag{cbc}", KEY, IV)
        let blob = hex_to_bytes(
            "30313233343536373839616263646566e677cef9b1b798967366a46cfd734c9326f9b94d69e0db958ea1f942851b8b81",
        );
        let result = decrypt_shiro(&blob, &[("test".to_string(), key)]).unwrap();
        assert_eq!(result.0, "test");
        assert!(result.1.starts_with(JAVA_MAGIC));
        assert!(result.2.contains("CBC"));
    }

    #[test]
    fn shiro_wrong_key_fails() {
        let mut blob = IV.to_vec();
        blob.extend_from_slice(&hex_to_bytes(
            "6057528990f50c5560bea291155272e1e67c6e84997717fe8451c0fd5559e5c935ab384a",
        ));
        let bad = b"0123456789abcdeF".to_vec();
        assert!(decrypt_shiro(&blob, &[("bad".to_string(), bad)]).is_none());
    }

    #[test]
    fn key_file_is_loaded() {
        let keys = load_shiro_keys("");
        assert!(keys.len() > 1000, "only {} keys", keys.len());
        let key = crate::pyutil::tolerant_b64_decode(KEY_TEXT.as_bytes()).unwrap();
        assert!(keys.iter().any(|(_, candidate)| *candidate == key));
    }

    #[test]
    fn plain_payload_detection() {
        let payload = b"@ini_set('display_errors','0');$s='id';system($s);echo 'flag{x}';";
        assert!(plain_payload(payload));
        assert!(!plain_payload(b"just some random text"));
    }

    #[test]
    fn memory_shell_marker_detection() {
        let mut payload = b"org.apache.catalina.core.StandardContext addFilter filterChain ".to_vec();
        payload.extend_from_slice("内存马".as_bytes());
        let markers = memory_shell_markers(&payload);
        assert!(markers.contains(&"standardcontext".to_string()));
        assert!(markers.contains(&"内存马".to_string()));
        assert!(memory_shell_markers(b"plain php code").is_empty());
    }

    #[test]
    fn java_strings_extracts_length_prefixed_and_ascii() {
        let data = b"\x00\x05hello\x00\x03abc plain ascii text";
        let strings = java_strings(data, 4);
        assert!(strings.contains(&"hello".to_string()));
        assert!(strings.contains(&"abc plain ascii text".to_string()));
    }
}
