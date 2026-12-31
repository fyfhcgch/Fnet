//! TLS/QUIC decryption with an NSS key log and/or an RSA private key.
//!
//! Port of ``fnet/features/tls.py`` (``tls.decrypt`` / checkBox_24 and the
//! extra ``tls.quic`` handler).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use fnet_core::context::FeatureContext;
use fnet_core::pcap::{file_magic, hex_to_bytes, payload_text_bytes};
use fnet_core::tshark::protocol_label;
use regex::Regex;
use serde_json::Value;

use crate::codec_w1f as codec;
use crate::common::{clean_cell, table};
use crate::query_cache;
use crate::crypto_w1f as crypto;
use crate::tlsdeep::{self, CertInfo, Hello};

pub const KEYLOG_MARKERS: &[&str] = &[
    "CLIENT_RANDOM",
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "EXPORTER_SECRET",
    "EARLY_EXPORTER_SECRET",
    "RESUMPTION_MASTER_SECRET",
];

pub const QUIC_FIELDS: &[&str] = &[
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
];

pub const QUIC_INITIAL_FIELDS: &[&str] = &[
    "frame.number",
    "udp.srcport",
    "udp.dstport",
    "udp.payload",
];

pub const FP_CLIENT_FIELDS: &[&str] = &[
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
];

pub const FP_SERVER_FIELDS: &[&str] = &[
    "frame.number",
    "tcp.stream",
    "tls.handshake.version",
    "tls.handshake.legacy_version",
    "tls.record.version",
    "tls.handshake.ciphersuite",
    "tls.handshake.extension.type",
    "tls.handshake.extensions_alpn_str",
];

fn secret_name_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(pass(word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|auth|session|jwt|ticket|cookie|csrf)",
        )
        .expect("valid regex")
    })
}

fn jwt_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
            .expect("valid regex")
    })
}

fn flag_like_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:flag|ctf|key)\{[^}\r\n]{1,200}\}").expect("valid regex")
    })
}

fn json_pair_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"["']([A-Za-z0-9_.-]{2,40})["']\s*:\s*"([^"]{1,300})""#)
            .expect("valid regex")
    })
}

fn digest_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(username|response|nonce)="([^"]+)""#).expect("valid regex")
    })
}

fn split_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[&;\r\n]+").expect("valid regex"))
}

fn is_truthy_value(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().map(|n| n != 0.0).unwrap_or(false),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

fn py_value_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(flag) => codec::python_bool_str(*flag).to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn param_truthy_string(ctx: &FeatureContext, key: &str) -> Option<String> {
    ctx.params
        .get(key)
        .filter(|value| is_truthy_value(value))
        .map(py_value_string)
}

fn param_or_config(ctx: &FeatureContext, param_key: &str, config_key: &str, section: &str) -> String {
    match param_truthy_string(ctx, param_key) {
        Some(value) => value,
        None => ctx.config.get(config_key, section, ""),
    }
}

fn take_chars(value: &str, limit: usize) -> String {
    value.chars().take(limit).collect()
}

fn padded(row: &[String], len: usize) -> Vec<String> {
    let mut out = row.to_vec();
    if out.len() < len {
        out.resize(len, String::new());
    }
    out
}

// ---------------------------------------------------------------------------
// Key discovery and merging
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct DiscoveredKeys {
    pub keylog: Vec<PathBuf>,
    pub key: Vec<PathBuf>,
}

pub fn key_kind(path: &Path) -> String {
    let Ok(bytes) = fs::read(path) else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let head: String = text.chars().take(4000).collect();
    if KEYLOG_MARKERS.iter().any(|marker| head.contains(marker)) {
        return "keylog".to_string();
    }
    if head.contains("PRIVATE KEY") {
        return "key".to_string();
    }
    String::new()
}

pub fn discover_keys() -> DiscoveredKeys {
    let mut found = DiscoveredKeys::default();
    let root = fnet_core::paths::cache_dir().join("keys");
    if !root.is_dir() {
        return found;
    }
    let Ok(entries) = fs::read_dir(&root) else {
        return found;
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect();
    paths.sort();
    for path in paths {
        match key_kind(&path).as_str() {
            "keylog" => found.keylog.push(path),
            "key" => found.key.push(path),
            _ => {}
        }
    }
    found
}

pub fn merge_keylogs(paths: &[PathBuf], destination: Option<&Path>) -> (Option<PathBuf>, usize) {
    let mut lines: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for path in paths {
        let Ok(bytes) = fs::read(path) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes).to_string();
        for line in text.lines() {
            let stripped = line.trim();
            if stripped.is_empty() || stripped.starts_with('#') {
                continue;
            }
            if seen.iter().any(|item| item == stripped) {
                continue;
            }
            seen.push(stripped.to_string());
            lines.push(stripped.to_string());
        }
    }
    if lines.is_empty() {
        return (None, 0);
    }
    let target = match destination {
        Some(value) => value.to_path_buf(),
        None => fnet_core::paths::cache_dir().join("keys").join("merged.keylog"),
    };
    if let Some(parent) = target.parent() {
        if fs::create_dir_all(parent).is_err() {
            return (None, 0);
        }
    }
    if fs::write(&target, format!("{}\n", lines.join("\n"))).is_err() {
        return (None, 0);
    }
    (Some(target), lines.len())
}

pub fn server_endpoints(ctx: &FeatureContext) -> Vec<(String, String)> {
    let fields: Vec<String> = [
        "ip.src",
        "ip.dst",
        "tcp.srcport",
        "tcp.dstport",
        "tls.handshake.type",
    ]
    .iter()
    .map(|item| item.to_string())
    .collect();
    let rows = query_cache::derived_rows(
        ctx,
        "tls.handshake",
        "tls.handshake.type == 1",
        &fields,
        20_000,
        None,
        |row| row.occurrence_contains("tls.handshake.type", "1"),
    );
    let mut endpoints: Vec<(String, String)> = Vec::new();
    for raw in rows {
        let row = padded(&raw, 5);
        let ip = row[1].clone();
        let port = row[3].clone();
        if !ip.is_empty() && !port.is_empty() && !endpoints.contains(&(ip.clone(), port.clone())) {
            endpoints.push((ip, port));
        }
    }
    endpoints
}

fn latest_by_mtime(paths: &[PathBuf]) -> Option<PathBuf> {
    let mut best: Option<(SystemTime, PathBuf)> = None;
    for path in paths {
        let Ok(meta) = fs::metadata(path) else {
            continue;
        };
        let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        match &best {
            Some((best_time, _)) if modified <= *best_time => {}
            _ => best = Some((modified, path.clone())),
        }
    }
    best.map(|(_, path)| path)
}

pub fn keylog_options(paths: &[PathBuf]) -> Vec<String> {
    if paths.is_empty() {
        return Vec::new();
    }
    if paths.len() == 1 {
        return vec![
            "-o".to_string(),
            format!("tls.keylog_file:{}", paths[0].display()),
        ];
    }
    let (merged, _count) = merge_keylogs(paths, None);
    if let Some(merged) = merged {
        return vec![
            "-o".to_string(),
            format!("tls.keylog_file:{}", merged.display()),
        ];
    }
    match latest_by_mtime(paths) {
        Some(latest) => vec![
            "-o".to_string(),
            format!("tls.keylog_file:{}", latest.display()),
        ],
        None => Vec::new(),
    }
}

fn passphrase(ctx: &FeatureContext) -> String {
    param_or_config(ctx, "tls_key_passphrase", "tls_key_passphrase", "paths")
        .trim()
        .to_string()
}

fn resolve_keys(ctx: &mut FeatureContext) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let keylog = param_or_config(ctx, "tls_keylog", "tls_keylog", "paths")
        .trim()
        .to_string();
    let private = param_or_config(ctx, "tls_private_key", "tls_private_key", "paths")
        .trim()
        .to_string();
    let configured_log: Vec<PathBuf> = if !keylog.is_empty() {
        let path = fnet_core::paths::expanduser(&keylog);
        if path.is_file() {
            vec![path]
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    let configured_key: Vec<PathBuf> = if !private.is_empty() {
        let path = fnet_core::paths::expanduser(&private);
        if path.is_file() {
            vec![path]
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    let discovered = discover_keys();
    let mut keylogs: Vec<PathBuf> = Vec::new();
    for path in configured_log.iter().chain(discovered.keylog.iter()) {
        if !keylogs.contains(path) {
            keylogs.push(path.clone());
        }
    }
    let mut keys: Vec<PathBuf> = Vec::new();
    for path in configured_key.iter().chain(discovered.key.iter()) {
        if !keys.contains(path) {
            keys.push(path.clone());
        }
    }
    if !discovered.keylog.is_empty() && configured_log.is_empty() {
        ctx.report(
            &format!(
                "自动使用已上传的 keylog: {}",
                discovered
                    .keylog
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            "info",
        );
    } else if keylogs.len() > 1 {
        ctx.report(
            &format!("将合并 {} 个 keylog 文件", keylogs.len()),
            "info",
        );
    }
    if !discovered.key.is_empty() && configured_key.is_empty() {
        ctx.report(
            &format!(
                "自动使用已上传的私钥: {}",
                keys.iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            "info",
        );
    }
    if !keylog.is_empty() && keylogs.is_empty() {
        ctx.report(&format!("keylog 文件不存在: {keylog}"), "warn");
    }
    if !private.is_empty() && keys.is_empty() {
        ctx.report(&format!("私钥文件不存在: {private}"), "warn");
    }
    (keylogs, keys)
}

fn prepare_private_keys(
    ctx: &mut FeatureContext,
    paths: &[PathBuf],
) -> (Vec<PathBuf>, String) {
    let passphrase = passphrase(ctx);
    let mut prepared: Vec<PathBuf> = Vec::new();
    for path in paths {
        if !tlsdeep::encrypt_marker(path) {
            prepared.push(path.clone());
            continue;
        }
        let mut material = fs::read(path).unwrap_or_default();
        material.extend_from_slice(passphrase.as_bytes());
        let digest: String = hex::encode(crypto::digest_sha256(&material))
            .chars()
            .take(12)
            .collect();
        let base = if ctx.output_dir.as_os_str().is_empty() {
            fnet_core::paths::cache_dir()
        } else {
            ctx.output_dir.clone()
        }
        .join("keys");
        let stem = path
            .file_stem()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        let destination = base.join(format!("{stem}-{digest}.pem"));
        let (decrypted, message) =
            tlsdeep::decrypt_private_key(path, &passphrase, Some(&destination), None);
        let level = if decrypted.is_some() { "good" } else { "warn" };
        ctx.report(&message, level);
        if let Some(path) = decrypted {
            prepared.push(path);
        }
    }
    (prepared, passphrase)
}

// ---------------------------------------------------------------------------
// Fingerprints, handshake, certificates and KeyUpdate
// ---------------------------------------------------------------------------

fn split_cells(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(|part| part.trim())
        .filter(|part| !part.is_empty())
        .map(|part| part.to_string())
        .collect()
}

fn parse_int_cell(part: &str) -> Option<i64> {
    let text = part.trim();
    if text.is_empty() {
        return None;
    }
    if text.to_lowercase().starts_with("0x") {
        i64::from_str_radix(&text[2..], 16).ok()
    } else {
        text.parse::<i64>().ok()
    }
}

fn field_ints(value: &str) -> Vec<i64> {
    let mut ints = Vec::new();
    for part in split_cells(value) {
        if let Some(value) = parse_int_cell(&part) {
            ints.push(value);
        }
    }
    ints
}

fn field_version(values: &[&str]) -> i64 {
    for text in values {
        for part in split_cells(text) {
            if let Some(value) = parse_int_cell(&part) {
                return value;
            }
        }
    }
    0
}

fn to_u16(values: Vec<i64>) -> Vec<u16> {
    values
        .into_iter()
        .map(|value| (value & 0xFFFF) as u16)
        .collect()
}

fn client_hello_from_row(row: &[String]) -> Option<Hello> {
    let row = padded(row, FP_CLIENT_FIELDS.len());
    let (_frame, _src, _sport, _dst, _dport, _stream, version, legacy, record_version, ciphers, exts, groups, formats, supported, sig_algs, sni, alpn) = (
        row[0].clone(),
        row[1].clone(),
        row[2].clone(),
        row[3].clone(),
        row[4].clone(),
        row[5].clone(),
        row[6].clone(),
        row[7].clone(),
        row[8].clone(),
        row[9].clone(),
        row[10].clone(),
        row[11].clone(),
        row[12].clone(),
        row[13].clone(),
        row[14].clone(),
        row[15].clone(),
        row[16].clone(),
    );
    if ciphers.is_empty() {
        return None;
    }
    Some(Hello {
        version: (field_version(&[&version, &legacy, &record_version]) & 0xFFFF) as u16,
        ciphers: to_u16(field_ints(&ciphers)),
        extensions: to_u16(field_ints(&exts)),
        curves: to_u16(field_ints(&groups)),
        formats: to_u16(field_ints(&formats)),
        supported_versions: to_u16(field_ints(&supported)),
        sig_algs: to_u16(field_ints(&sig_algs)),
        sni: sni.trim().to_string(),
        alpn: split_cells(&alpn),
    })
}

#[derive(Debug, Clone)]
struct ServerHelloRow {
    stream: String,
    hello: Hello,
}

fn server_hello_from_row(row: &[String]) -> Option<ServerHelloRow> {
    let row = padded(row, FP_SERVER_FIELDS.len());
    let (stream, version, legacy, record_version, ciphers, exts, alpn) = (
        row[1].clone(),
        row[2].clone(),
        row[3].clone(),
        row[4].clone(),
        row[5].clone(),
        row[6].clone(),
        row[7].clone(),
    );
    if ciphers.is_empty() {
        return None;
    }
    let cipher_list = field_ints(&ciphers);
    let alpn_list = split_cells(&alpn);
    Some(ServerHelloRow {
        stream,
        hello: Hello {
            version: (field_version(&[&version, &legacy, &record_version]) & 0xFFFF) as u16,
            ciphers: to_u16(cipher_list.into_iter().take(1).collect()),
            extensions: to_u16(field_ints(&exts)),
            alpn: alpn_list.into_iter().take(1).collect(),
            ..Default::default()
        },
    })
}

fn write_csv(ctx: &mut FeatureContext, name: &str, header: &[&str], rows: &[Vec<String>]) {
    if rows.is_empty() {
        return;
    }
    let mut lines: Vec<String> = vec![header.join("\t")];
    for row in rows {
        let cells: Vec<String> = row
            .iter()
            .map(|cell| cell.replace('\t', " ").replace('\n', " "))
            .collect();
        lines.push(cells.join("\t"));
    }
    let _ = ctx.write_output_text(name, &format!("{}\n", lines.join("\n")));
}

fn report_fingerprints(ctx: &mut FeatureContext) -> HashMap<String, Vec<String>> {
    if ctx.tshark.is_none() {
        return HashMap::new();
    }
    let client_fields: Vec<String> = FP_CLIENT_FIELDS.iter().map(|f| f.to_string()).collect();
    let rows = query_cache::derived_rows(
        ctx,
        "tls.handshake",
        "tls.handshake.type == 1",
        &client_fields,
        20_000,
        None,
        |row| row.occurrence_contains("tls.handshake.type", "1"),
    );
    if rows.is_empty() {
        return HashMap::new();
    }
    let server_fields: Vec<String> = FP_SERVER_FIELDS.iter().map(|f| f.to_string()).collect();
    let mut servers: HashMap<String, ServerHelloRow> = HashMap::new();
    for raw in query_cache::derived_rows(
        ctx,
        "tls.handshake",
        "tls.handshake.type == 2 && !(tls.handshake.type == 8)",
        &server_fields,
        20_000,
        None,
        |row| {
            row.occurrence_contains("tls.handshake.type", "2")
                && !row.occurrence_contains("tls.handshake.type", "8")
        },
    ) {
        if let Some(hello) = server_hello_from_row(&raw) {
            if !hello.stream.is_empty() && !servers.contains_key(&hello.stream) {
                servers.insert(hello.stream.clone(), hello);
            }
        }
    }
    let mut by_frame: HashMap<String, Vec<String>> = HashMap::new();
    let mut csv_rows: Vec<Vec<String>> = Vec::new();
    let mut with_server = 0usize;
    for raw in rows {
        let row = padded(&raw, FP_CLIENT_FIELDS.len());
        let frame = row[0].clone();
        let src = row[1].clone();
        let sport = row[2].clone();
        let dst = row[3].clone();
        let dport = row[4].clone();
        let stream = row[5].clone();
        let Some(hello) = client_hello_from_row(&raw) else {
            continue;
        };
        if hello.ciphers.is_empty() {
            continue;
        }
        let server = servers.get(&stream);
        let fp = tlsdeep::fingerprints(&hello, server.map(|item| &item.hello), "t");
        let endpoint = format!("{src}:{sport} -> {dst}:{dport}");
        if server.is_some() {
            with_server += 1;
        }
        by_frame.insert(frame.clone(), vec![fp.ja3.clone(), fp.ja4.clone()]);
        let sni_or_dash = if fp.sni.is_empty() { "-" } else { &fp.sni };
        let server_suffix = if server.is_some() {
            format!(" JA4S={}", fp.ja4s.as_deref().unwrap_or(""))
        } else {
            String::new()
        };
        ctx.report(
            &format!(
                "帧 {frame} TLS 指纹 {endpoint} SNI {sni_or_dash}: JA3={} JA4={}{server_suffix}",
                fp.ja3, fp.ja4
            ),
            "info",
        );
        let ja4s = fp.ja4s.clone().unwrap_or_default();
        let ja3s = fp.ja3s.clone().unwrap_or_default();
        let mut extra = BTreeMap::new();
        extra.insert("protocol".to_string(), "tls".to_string());
        extra.insert("sni".to_string(), fp.sni.clone());
        extra.insert("ja3".to_string(), fp.ja3.clone());
        extra.insert("ja4".to_string(), fp.ja4.clone());
        extra.insert("ja4s".to_string(), ja4s.clone());
        extra.insert("ja3s".to_string(), ja3s.clone());
        let summary_target = if fp.sni.is_empty() { &dst } else { &fp.sni };
        ctx.add_finding(
            "tls_fingerprint",
            &format!("TLS 指纹 {summary_target} · JA4 {}", fp.ja4),
            &frame,
            &format!(
                "{endpoint}\nSNI: {sni_or_dash}\nJA3: {}\nJA4: {}\nJA4S: {}\nJA3S: {}",
                fp.ja3,
                fp.ja4,
                if ja4s.is_empty() { "-" } else { &ja4s },
                if ja3s.is_empty() { "-" } else { &ja3s },
            ),
            "info",
            Some(extra),
        );
        csv_rows.push(vec![
            frame,
            format!("{src}:{sport}"),
            format!("{dst}:{dport}"),
            fp.sni.clone(),
            fp.ja3.clone(),
            fp.ja4.clone(),
            ja4s,
            ja3s,
        ]);
        if ctx.check_cancel().is_err() {
            return by_frame;
        }
    }
    if !csv_rows.is_empty() {
        let note = if with_server > 0 {
            format!("（{with_server} 个匹配到 Server Hello，含 JA4S/JA3S）")
        } else {
            String::new()
        };
        ctx.report(
            &format!(
                "已为 {} 个 Client Hello 计算 JA3/JA4 指纹{note}",
                csv_rows.len()
            ),
            "good",
        );
        write_csv(
            ctx,
            "tls_fingerprints.csv",
            &["帧", "客户端", "服务端", "SNI", "JA3", "JA4", "JA4S", "JA3S"],
            &csv_rows,
        );
    }
    by_frame
}

fn report_handshake(ctx: &mut FeatureContext) {
    let fingerprints = report_fingerprints(ctx);
    let handshake: Vec<String> = [
        "frame.number",
        "tls.handshake.type",
        "tls.handshake.extensions_server_name",
        "tls.record.version",
        "tls.handshake.ciphersuite",
    ]
    .iter()
    .map(|item| item.to_string())
    .collect();
    let rows = query_cache::rows(ctx, &handshake, "tls.handshake", 20_000, None);
    if rows.is_empty() {
        return;
    }
    let mut header = handshake.clone();
    if !fingerprints.is_empty() {
        header.push("JA3".to_string());
        header.push("JA4".to_string());
    }
    let table_rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            let mut out = row.clone();
            if !fingerprints.is_empty() {
                let frame = row.first().cloned().unwrap_or_default();
                if let Some(extra) = fingerprints.get(&frame) {
                    out.extend(extra.iter().cloned());
                }
            }
            out
        })
        .collect();
    table(ctx, "TLS 握手", &header, &table_rows, 150, 160);
    let sni: BTreeSet<String> = rows
        .iter()
        .filter_map(|row| row.get(2).filter(|value| !value.is_empty()).cloned())
        .collect();
    if !sni.is_empty() {
        let shown: Vec<String> = sni.iter().take(100).cloned().collect();
        ctx.report(&format!("SNI: {}", shown.join(", ")), "info");
    }
}

#[derive(Debug, Clone)]
struct ChainEntry {
    ip: String,
    port: String,
    frame: String,
    chain: Vec<CertInfo>,
    leaf: CertInfo,
    spki: Vec<u8>,
}

fn load_certificates(ctx: &FeatureContext) -> Vec<ChainEntry> {
    let fields: Vec<String> = [
        "frame.number",
        "ip.src",
        "tcp.srcport",
        "tls.handshake.certificate",
    ]
    .iter()
    .map(|item| item.to_string())
    .collect();
    let rows = query_cache::derived_rows(
        ctx,
        "tls.handshake",
        "tls.handshake.type == 11",
        &fields,
        4000,
        None,
        |row| row.occurrence_contains("tls.handshake.type", "11"),
    );
    let mut chains: Vec<ChainEntry> = Vec::new();
    for raw in rows {
        let row = padded(&raw, 4);
        let ip = row[1].clone();
        let port = row[2].clone();
        if ip.is_empty() || chains.iter().any(|c| c.ip == ip && c.port == port) {
            continue;
        }
        let mut certs: Vec<CertInfo> = Vec::new();
        for value in row[3].split(',') {
            let der = hex_to_bytes(value);
            if der.is_empty() {
                continue;
            }
            let info = tlsdeep::certificate_info(&der);
            if !info.subject.is_empty() || !info.issuer.is_empty() {
                certs.push(info);
            }
        }
        if certs.is_empty() {
            continue;
        }
        let leaf = certs[0].clone();
        let spki = leaf.spki.clone();
        chains.push(ChainEntry {
            ip,
            port,
            frame: row[0].clone(),
            chain: certs,
            leaf,
            spki,
        });
    }
    chains
}

fn report_certificates(ctx: &mut FeatureContext, chains: &[ChainEntry]) {
    if chains.is_empty() {
        return;
    }
    let fields: Vec<String> = [
        "服务端", "主体 CN", "SAN", "颁发者", "有效期", "序列号", "链", "帧",
    ]
    .iter()
    .map(|item| item.to_string())
    .collect();
    let mut rows: Vec<Vec<String>> = Vec::new();
    for item in chains.iter().take(100) {
        let leaf = &item.leaf;
        rows.push(vec![
            format!("{}:{}", item.ip, item.port),
            leaf.subject.clone(),
            take_chars(&leaf.san.join(", "), 240),
            leaf.issuer.clone(),
            format!("{} ~ {}", leaf.not_before, leaf.not_after),
            take_chars(&leaf.serial, 32),
            item.chain.len().to_string(),
            item.frame.clone(),
        ]);
        let subject = if leaf.subject.is_empty() {
            item.ip.clone()
        } else {
            leaf.subject.clone()
        };
        let issuer = if leaf.issuer.is_empty() {
            "-".to_string()
        } else {
            leaf.issuer.clone()
        };
        let san = if leaf.san.is_empty() {
            "-".to_string()
        } else {
            leaf.san.join(", ")
        };
        ctx.add_finding(
            "protocol",
            &format!("TLS 证书 {subject}"),
            &item.frame,
            &format!(
                "{}:{} · 颁发者 {issuer} · SAN {san} · 有效期 {}~{}",
                item.ip, item.port, leaf.not_before, leaf.not_after
            ),
            "info",
            None,
        );
    }
    table(ctx, "TLS 证书链", &fields, &rows, 200, 240);
    let self_signed = chains
        .iter()
        .filter(|item| {
            !item.leaf.subject.is_empty() && item.leaf.subject == item.leaf.issuer
        })
        .count();
    if self_signed > 0 {
        ctx.report(
            &format!("其中 {self_signed} 个端点使用自签名证书"),
            "warn",
        );
    }
}

fn quic_initial_forensics(ctx: &mut FeatureContext) -> usize {
    if ctx.tshark.is_none() {
        return 0;
    }
    let fields: Vec<String> = QUIC_INITIAL_FIELDS.iter().map(|f| f.to_string()).collect();
    let rows = query_cache::derived_rows(
        ctx,
        "quic",
        "quic && udp",
        &fields,
        20_000,
        None,
        |row| !row.get("udp.srcport").is_empty() || !row.get("udp.dstport").is_empty(),
    );
    let mut packets: Vec<(String, Vec<u8>)> = Vec::new();
    for raw in rows {
        let row = padded(&raw, 4);
        let data = hex_to_bytes(&row[3]);
        if !data.is_empty() && data[0] & 0x80 != 0 {
            packets.push((row[0].clone(), data));
        }
    }
    if packets.is_empty() {
        return 0;
    }
    let results = tlsdeep::quic_initial_fingerprints(&packets, "q");
    if results.is_empty() {
        return 0;
    }
    ctx.report(
        &format!(
            "无需 keylog 的 Initial 元数据提取: 从 {} 个 QUIC Initial 包解出 {} 个 ClientHello（RFC 9001 已知保护密钥，无需 keylog）",
            packets.len(),
            results.len()
        ),
        "good",
    );
    let mut csv_rows: Vec<Vec<String>> = Vec::new();
    for item in &results {
        let frame = item.frames.first().cloned().unwrap_or_default();
        let version = item.version_name.clone();
        let alpn = item.alpn.join(", ");
        let sni_or_dash = if item.sni.is_empty() { "-" } else { &item.sni };
        let alpn_suffix = if alpn.is_empty() {
            String::new()
        } else {
            format!(" ALPN={alpn}")
        };
        ctx.report(
            &format!(
                "帧 {frame} QUIC Initial（{version}）SNI {sni_or_dash}: JA3={} JA4={}{alpn_suffix}",
                item.ja3, item.ja4
            ),
            "info",
        );
        let mut extra = BTreeMap::new();
        extra.insert("protocol".to_string(), "quic".to_string());
        extra.insert("sni".to_string(), item.sni.clone());
        extra.insert("ja3".to_string(), item.ja3.clone());
        extra.insert("ja4".to_string(), item.ja4.clone());
        extra.insert("version".to_string(), version.clone());
        extra.insert("dcid".to_string(), item.dcid.clone());
        let summary_target = if item.sni.is_empty() {
            &item.dcid
        } else {
            &item.sni
        };
        ctx.add_finding(
            "tls_fingerprint",
            &format!("QUIC Initial 指纹 {summary_target} · JA4 {}", item.ja4),
            &frame,
            &format!(
                "无需 keylog 的 Initial 元数据提取（RFC 9001 已知保护密钥）\n版本: {version}\nDCID: {}\nSNI: {sni_or_dash}\nALPN: {}\nJA3: {}\nJA4: {}",
                item.dcid,
                if alpn.is_empty() { "-" } else { &alpn },
                item.ja3,
                item.ja4
            ),
            "info",
            Some(extra),
        );
        csv_rows.push(vec![
            frame,
            version,
            item.dcid.clone(),
            item.sni.clone(),
            alpn,
            item.ja3.clone(),
            item.ja4.clone(),
        ]);
        if ctx.check_cancel().is_err() {
            break;
        }
    }
    ctx.report(
        "QUIC Initial 解密只覆盖握手元数据（SNI/ALPN/指纹）；HTTP/3 头与正文仍需 keylog 才能解密。",
        "info",
    );
    write_csv(
        ctx,
        "quic_initial_fingerprints.csv",
        &["帧", "版本", "DCID", "SNI", "ALPN", "JA3", "JA4"],
        &csv_rows,
    );
    results.len()
}

fn report_key_updates(ctx: &mut FeatureContext) -> usize {
    let fields: Vec<String> = [
        "frame.number",
        "ip.src",
        "tcp.srcport",
        "ip.dst",
        "tcp.dstport",
    ]
    .iter()
    .map(|item| item.to_string())
    .collect();
    let rows = query_cache::derived_rows(
        ctx,
        "tls.handshake",
        "tls.handshake.type == 24",
        &fields,
        4000,
        None,
        |row| row.occurrence_contains("tls.handshake.type", "24"),
    );
    let updates = tlsdeep::key_update_rows(&rows);
    if updates.is_empty() {
        return 0;
    }
    let total: usize = updates.iter().map(|item| item.count).sum();
    ctx.report(
        &format!(
            "检测到 TLS 1.3 KeyUpdate {total} 次（{} 个方向）",
            updates.len()
        ),
        "warn",
    );
    for item in updates.iter().take(100) {
        let frames = item
            .frames
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join(",");
        ctx.report(
            &format!("  {} ×{} 帧 {frames}", item.endpoint, item.count),
            "info",
        );
        ctx.add_finding(
            "protocol",
            &format!("TLS 1.3 KeyUpdate ×{}", item.count),
            item.frames.first().map(|s| s.as_str()).unwrap_or(""),
            &format!(
                "{} · 帧 {frames} · Wireshark 会用 keylog 中的 traffic secret 自动派生更新后的密钥；缺少 secret 的连接在 KeyUpdate 之后无法解密",
                item.endpoint
            ),
            "warn",
            None,
        );
    }
    ctx.report(
        "可尝试：重新抓取包含完整握手与 keylog 的会话；keylog 需要包含 CLIENT_TRAFFIC_SECRET_0/SERVER_TRAFFIC_SECRET_0",
        "info",
    );
    total
}

fn report_keylog_coverage(ctx: &mut FeatureContext, keylogs: &[PathBuf]) {
    if keylogs.is_empty() {
        return;
    }
    let entries = tlsdeep::keylog_entries(keylogs);
    if entries.lines == 0 {
        return;
    }
    let labels = entries
        .labels
        .iter()
        .map(|(name, count)| format!("{name}×{count}"))
        .collect::<Vec<_>>()
        .join(", ");
    ctx.report(
        &format!(
            "keylog 共 {} 条唯一密钥（{labels}）",
            entries.lines
        ),
        "info",
    );
    let fields = vec!["tls.handshake.random".to_string()];
    let rows = query_cache::derived_rows(
        ctx,
        "tls.handshake",
        "tls.handshake.type == 1",
        &fields,
        20_000,
        None,
        |row| row.occurrence_contains("tls.handshake.type", "1"),
    );
    let randoms: Vec<String> = rows
        .into_iter()
        .filter_map(|row| row.into_iter().next())
        .filter(|value| !value.is_empty())
        .collect();
    let coverage = tlsdeep::keylog_coverage(&entries, &randoms);
    if coverage.total > 0 {
        let level = if !coverage.missing.is_empty() { "good" } else { "info" };
        ctx.report(
            &format!(
                "keylog 覆盖 {}/{} 个 Client Hello（{:.0}%）",
                coverage.covered, coverage.total, coverage.percent
            ),
            level,
        );
        if !coverage.missing.is_empty() {
            let shown: Vec<String> = coverage
                .missing
                .iter()
                .take(10)
                .map(|item| take_chars(item, 16))
                .collect();
            ctx.report(
                &format!(
                    "未覆盖的 Client Hello（这些连接无法解密）: {}",
                    shown.join(", ")
                ),
                "warn",
            );
        }
    }
}

fn private_key_options(
    ctx: &mut FeatureContext,
    paths: &[PathBuf],
    passphrase: &str,
    chains: &[ChainEntry],
) -> Vec<String> {
    let mut options: Vec<String> = Vec::new();
    let endpoints = server_endpoints(ctx);
    if endpoints.is_empty() {
        ctx.report(
            "找到私钥，但抓包里没有 TLS Client Hello，无法确定服务端地址",
            "warn",
        );
        return options;
    }
    let supported = match &ctx.tshark {
        None => true,
        Some(tshark) => tlsdeep::rsa_keylist_supported(&tshark.path),
    };
    if chains.is_empty() {
        ctx.report(
            "未从抓包中提取到证书链（TLS 1.3 需先用 keylog 解密），私钥将尝试所有服务端端点",
            "info",
        );
    }
    for path in paths {
        let spki = tlsdeep::spki_from_private_key(path, passphrase, None);
        let fingerprint = tlsdeep::key_fingerprint(spki.as_deref().filter(|value| !value.is_empty()));
        let matched: Vec<(String, String)> = match &spki {
            Some(spki_bytes) if !spki_bytes.is_empty() => chains
                .iter()
                .filter(|item| &item.spki == spki_bytes)
                .map(|item| (item.ip.clone(), item.port.clone()))
                .collect(),
            _ => Vec::new(),
        };
        let targets = if !matched.is_empty() {
            let mut subjects: Vec<String> = Vec::new();
            for (ip, port) in &matched {
                if let Some(chain) = chains.iter().find(|c| &c.ip == ip && &c.port == port) {
                    if !chain.leaf.subject.is_empty() && !subjects.contains(&chain.leaf.subject) {
                        subjects.push(chain.leaf.subject.clone());
                    }
                }
            }
            let fingerprint_or_unknown = if fingerprint.is_empty() {
                "未知指纹".to_string()
            } else {
                fingerprint.clone()
            };
            let cn = if subjects.is_empty() {
                "-".to_string()
            } else {
                subjects.join(", ")
            };
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            ctx.report(
                &format!(
                    "私钥 {name} 与证书匹配（{fingerprint_or_unknown}，CN={cn}）"
                ),
                "good",
            );
            matched
        } else if !chains.is_empty() {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            ctx.report(
                &format!(
                    "私钥 {name} 与抓包证书不匹配，已跳过；请上传正确私钥或提供 tls_key_passphrase"
                ),
                "warn",
            );
            continue;
        } else {
            endpoints.clone()
        };
        for (ip, port) in targets {
            options.push("-o".to_string());
            options.push(format!("tls.keys_list:{ip},{port},http,{}", path.display()));
        }
    }
    if !options.is_empty() && !supported {
        ctx.report(
            "当前 tshark 已移除 tls.keys_list（RSA 私钥解密）偏好，上述私钥无法用于解密；请使用 NSS keylog（推荐），或改用仍支持该偏好的 tshark 版本。",
            "warn",
        );
        return Vec::new();
    }
    if !options.is_empty() {
        let shown: Vec<String> = endpoints
            .iter()
            .take(20)
            .map(|(ip, port)| format!("{ip}:{port}"))
            .collect();
        ctx.report(
            &format!("使用私钥解密端点: {}", shown.join(", ")),
            "info",
        );
    }
    options
}

// ---------------------------------------------------------------------------
// Decrypted plaintext helpers
// ---------------------------------------------------------------------------

fn unquote_plus(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'+' {
            out.push(b' ');
            index += 1;
        } else if byte == b'%' && index + 2 < bytes.len() {
            let hi = bytes[index + 1] as char;
            let lo = bytes[index + 2] as char;
            if let (Some(h), Some(l)) = (hi.to_digit(16), lo.to_digit(16)) {
                out.push(((h << 4) | l) as u8);
                index += 3;
            } else {
                out.push(byte);
                index += 1;
            }
        } else {
            out.push(byte);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn secret_pairs(text: &str) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for part in split_re().split(text) {
        let Some((name, value)) = part.split_once('=') else {
            continue;
        };
        let name = take_chars(&unquote_plus(name.trim()), 80);
        let value = take_chars(&unquote_plus(value.trim()), 300);
        if !name.is_empty() && !value.is_empty() && secret_name_re().is_match(&name) {
            pairs.push((name, value));
        }
    }
    for caps in json_pair_re().captures_iter(text) {
        let name = caps.get(1).map(|m| m.as_str()).unwrap_or("").to_string();
        let value = caps.get(2).map(|m| m.as_str()).unwrap_or("").to_string();
        if secret_name_re().is_match(&name) {
            pairs.push((name, value));
        }
    }
    let mut unique: Vec<(String, String)> = Vec::new();
    for pair in pairs {
        if !unique.contains(&pair) {
            unique.push(pair);
        }
    }
    unique
}

fn url_query(uri: &str) -> String {
    let before_fragment = uri.split('#').next().unwrap_or(uri);
    match before_frag_then_query(before_fragment) {
        Some(query) => query.to_string(),
        None => String::new(),
    }
}

fn before_frag_then_query(value: &str) -> Option<&str> {
    let (_, query) = value.split_once('?')?;
    Some(query)
}

fn decode_basic(value: &str) -> Option<Vec<u8>> {
    crypto::tolerant_base64_decode(value.as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn report_credentials(
    ctx: &mut FeatureContext,
    frame: &str,
    method: &str,
    uri: &str,
    host: &str,
    auth: &str,
    cookie: &str,
    set_cookie: &str,
    body: &str,
) -> usize {
    let mut found = 0usize;
    if !auth.is_empty() {
        let (scheme, value) = match auth.split_once(' ') {
            Some((scheme, value)) => (scheme.trim().to_lowercase(), value.to_string()),
            None => (auth.trim().to_lowercase(), String::new()),
        };
        if scheme == "basic" && !value.is_empty() {
            match decode_basic(&value) {
                Some(raw) => {
                    let decoded = String::from_utf8_lossy(&raw).to_string();
                    let (account, secret) = match decoded.split_once(':') {
                        Some((account, secret)) => (account.to_string(), secret.to_string()),
                        None => (decoded.clone(), String::new()),
                    };
                    ctx.report(&format!("帧 {frame} Basic 认证: {decoded}"), "good");
                    let mut extra = BTreeMap::new();
                    extra.insert("protocol".to_string(), "tls-http".to_string());
                    extra.insert("account".to_string(), account.clone());
                    extra.insert("secret".to_string(), secret.clone());
                    extra.insert("host".to_string(), host.to_string());
                    extra.insert("uri".to_string(), uri.to_string());
                    ctx.add_finding(
                        "credential",
                        &format!("TLS Basic 认证 {account}"),
                        frame,
                        &format!("{method} {uri}\n密码: {secret}"),
                        "good",
                        Some(extra),
                    );
                    found += 1;
                }
                None => {
                    ctx.report(&format!("帧 {frame} Basic 认证（无法解码）"), "warn");
                }
            }
        } else if scheme == "bearer" && !value.is_empty() {
            ctx.report(
                &format!("帧 {frame} Bearer Token: {}", clean_cell(&value, 120)),
                "good",
            );
            let mut extra = BTreeMap::new();
            extra.insert("protocol".to_string(), "tls-http".to_string());
            extra.insert("secret".to_string(), value.clone());
            extra.insert("host".to_string(), host.to_string());
            extra.insert("uri".to_string(), uri.to_string());
            ctx.add_finding(
                "credential",
                "TLS Bearer Token",
                frame,
                &format!("{method} {uri}\n{value}"),
                "good",
                Some(extra),
            );
            found += 1;
        } else if scheme == "digest" {
            for caps in digest_re().captures_iter(&value) {
                let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let secret = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                let mut extra = BTreeMap::new();
                extra.insert("protocol".to_string(), "tls-http".to_string());
                extra.insert("secret".to_string(), secret.to_string());
                ctx.add_finding(
                    "credential",
                    &format!("TLS Digest {name}"),
                    frame,
                    &format!("{method} {uri}\n{secret}"),
                    "info",
                    Some(extra),
                );
                found += 1;
            }
        }
    }
    let sources: [(&str, String); 2] = [("URI", url_query(uri)), ("表单", body.to_string())];
    for (label, text) in sources {
        for (name, secret) in secret_pairs(&text).into_iter().take(20) {
            ctx.report(
                &format!("帧 {frame} {label}凭据 {name}={secret}"),
                "warn",
            );
            let mut extra = BTreeMap::new();
            extra.insert("protocol".to_string(), "tls-http".to_string());
            extra.insert("account".to_string(), name.clone());
            extra.insert("secret".to_string(), secret.clone());
            extra.insert("host".to_string(), host.to_string());
            extra.insert("uri".to_string(), uri.to_string());
            ctx.add_finding(
                "credential",
                &format!("TLS {label}凭据 {name}"),
                frame,
                &format!("{method} {uri}\n{name}={secret}"),
                "warn",
                Some(extra),
            );
            found += 1;
        }
    }
    let joined = format!("{auth} {cookie} {set_cookie} {body}");
    for mat in jwt_re().find_iter(&joined).take(10) {
        let value = mat.as_str();
        let mut extra = BTreeMap::new();
        extra.insert("protocol".to_string(), "tls-http".to_string());
        extra.insert("secret".to_string(), value.to_string());
        extra.insert("host".to_string(), host.to_string());
        extra.insert("uri".to_string(), uri.to_string());
        ctx.add_finding(
            "credential",
            "TLS JWT",
            frame,
            &format!("{method} {uri}\n{value}"),
            "good",
            Some(extra),
        );
        found += 1;
    }
    found
}


fn tshark_fields_ctx(
    ctx: &FeatureContext,
    fields: &[String],
    display_filter: &str,
    extra: Option<&[String]>,
) -> Vec<Vec<String>> {
    let Some(tshark) = ctx.tshark.as_ref() else {
        return Vec::new();
    };
    let extra_empty = extra.map(|items| items.is_empty()).unwrap_or(true);
    if tshark.protocol_prefilter && !display_filter.is_empty() && extra_empty {
        if let Some(missing) =
            tshark.filter_missing_protocols(&ctx.pcap, display_filter, Some(&ctx.cancel))
        {
            if !missing.is_empty() {
                ctx.report(
                    &format!("抓包中未出现 {} 协议，跳过", protocol_label(&missing)),
                    "info",
                );
                return Vec::new();
            }
        }
    }
    tshark.fields(
        &ctx.pcap,
        fields,
        display_filter,
        extra,
        Some(&ctx.cancel),
        false,
    )
}

fn analyze_http2(ctx: &mut FeatureContext, options: &[String]) -> usize {
    let fields: Vec<String> = [
        "frame.number",
        "http2.headers.method",
        "http2.headers.authority",
        "http2.headers.path",
        "http2.headers.status",
        "http2.headers.cookie",
        "http2.headers.authorization",
        "http2.headers.content_type",
        "http2.data.data",
    ]
    .iter()
    .map(|item| item.to_string())
    .collect();
    let rows = tshark_fields_ctx(ctx, &fields, "http2", Some(options));
    if rows.is_empty() {
        return 0;
    }
    let mut secrets = 0usize;
    let mut grpc = 0usize;
    let mut csv_rows: Vec<Vec<String>> = Vec::new();
    for raw in rows.iter().take(2000) {
        let row = padded(raw, fields.len());
        let (frame, method, authority, path, status, cookie, auth, ctype, data) = (
            row[0].clone(),
            row[1].clone(),
            row[2].clone(),
            row[3].clone(),
            row[4].clone(),
            row[5].clone(),
            row[6].clone(),
            row[7].clone(),
            row[8].clone(),
        );
        if row[..8].iter().all(|value| value.is_empty()) {
            continue;
        }
        let is_grpc = ctype.to_lowercase().contains("grpc");
        let proto = if is_grpc { "gRPC" } else { "HTTP/2" };
        if is_grpc {
            grpc += 1;
        }
        let uri = if !authority.is_empty() {
            format!("https://{authority}{path}")
        } else {
            path.clone()
        };
        let mut body = String::new();
        for chunk in data.split(',') {
            let raw_bytes = hex_to_bytes(chunk);
            if !raw_bytes.is_empty() {
                body.push_str(&payload_text_bytes(&raw_bytes));
            }
        }
        let method_label = if method.is_empty() { "DATA" } else { &method };
        if !auth.is_empty() || !cookie.is_empty() || !body.is_empty() {
            secrets += report_credentials(
                ctx,
                &frame,
                method_label,
                &uri,
                &authority,
                &auth,
                &cookie,
                "",
                &body,
            );
        }
        let flag_source = format!("{path} {body}");
        for mat in flag_like_re().find_iter(&flag_source) {
            let flag = mat.as_str();
            ctx.report(&format!("发现 flag: {flag}"), "good");
            ctx.add_finding(
                "flag",
                flag,
                &frame,
                &format!("TLS 解密后的 {proto} 正文"),
                "good",
                None,
            );
        }
        ctx.report(
            &format!(
                "帧 {frame} [{proto}] {} {method_label} {uri}",
                if status.is_empty() { "-" } else { &status }
            ),
            "info",
        );
        csv_rows.push(vec![
            frame,
            proto.to_string(),
            status,
            method,
            authority,
            path,
            ctype,
            cookie,
            auth,
            clean_cell(&body, 300),
        ]);
    }
    if grpc > 0 {
        ctx.report(
            &format!("其中 {grpc} 个 gRPC 请求（content-type: application/grpc）"),
            "info",
        );
    }
    ctx.report(&format!("解密后 HTTP/2 记录 {} 条", rows.len()), "good");
    write_csv(
        ctx,
        "tls_http2.csv",
        &[
            "帧", "协议", "状态", "方法", "主机", "路径", "类型", "Cookie",
            "认证", "正文",
        ],
        &csv_rows,
    );
    secrets
}

fn analyze_websocket(ctx: &mut FeatureContext, options: &[String]) -> usize {
    let fields: Vec<String> = [
        "frame.number",
        "tcp.stream",
        "websocket.opcode",
        "websocket.payload",
    ]
    .iter()
    .map(|item| item.to_string())
    .collect();
    let rows = tshark_fields_ctx(ctx, &fields, "websocket", Some(options));
    if rows.is_empty() {
        return 0;
    }
    let mut count = 0usize;
    let mut lines: Vec<String> = Vec::new();
    for raw in rows.iter().take(5000) {
        let row = padded(raw, fields.len());
        let frame = row[0].clone();
        let stream = row[1].clone();
        let opcode = row[2].clone();
        let payload = row[3].clone();
        let data = hex_to_bytes(&payload);
        let text = payload_text_bytes(&data);
        if text.is_empty() {
            continue;
        }
        count += 1;
        lines.push(format!(
            "[{frame}] stream={stream} opcode={opcode} {}",
            clean_cell(&text, 300)
        ));
        for mat in flag_like_re().find_iter(&text) {
            let flag = mat.as_str();
            ctx.report(&format!("发现 flag: {flag}"), "good");
            ctx.add_finding(
                "flag",
                flag,
                &frame,
                "TLS 解密后的 WebSocket 载荷",
                "good",
                None,
            );
        }
        let opcode_label = if opcode.is_empty() { "?" } else { &opcode };
        ctx.add_finding(
            "protocol",
            &format!("TLS WebSocket 帧（opcode {opcode_label}）"),
            &frame,
            &clean_cell(&text, 500),
            "info",
            None,
        );
        for (name, secret) in secret_pairs(&text).into_iter().take(10) {
            let mut extra = BTreeMap::new();
            extra.insert("protocol".to_string(), "tls-websocket".to_string());
            extra.insert("secret".to_string(), secret.clone());
            ctx.add_finding(
                "credential",
                &format!("TLS WebSocket 凭据 {name}"),
                &frame,
                &format!("{name}={secret}"),
                "info",
                Some(extra),
            );
        }
    }
    if count > 0 {
        ctx.report(&format!("解密后 WebSocket 载荷 {count} 条"), "good");
        let _ = ctx.write_output_text("tls_websocket.txt", &format!("{}\n", lines.join("\n")));
    }
    count
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn export_objects(ctx: &mut FeatureContext, options: &[String], outdir: &Path) -> Vec<PathBuf> {
    let Some(tshark) = ctx.tshark.as_ref() else {
        return Vec::new();
    };
    let tshark_path = tshark.path.clone();
    let mut cmd = vec![tshark_path, "-r".to_string(), ctx.pcap.clone()];
    cmd.extend(options.iter().cloned());
    cmd.push("--export-objects".to_string());
    cmd.push(format!("http,{}", outdir.display()));
    let _ = fnet_core::tshark::run(&cmd, 1800, None, Some(&ctx.cancel), false, None);
    let mut files = Vec::new();
    walk_files(outdir, &mut files);
    files.sort();
    files
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

pub fn decrypt(ctx: &mut FeatureContext) {
    report_handshake(ctx);
    let chains = load_certificates(ctx);
    report_certificates(ctx, &chains);
    report_key_updates(ctx);
    run_quic(ctx, true);

    let (keylogs, keys) = resolve_keys(ctx);
    if keylogs.is_empty() && keys.is_empty() {
        let discovered = discover_keys();
        ctx.report("未配置 TLS keylog 或私钥。", "warn");
        if !discovered.keylog.is_empty() || !discovered.key.is_empty() {
            ctx.report("已发现可用的密钥文件（可在设置中使用）:", "info");
            for path in &discovered.keylog {
                ctx.report(&format!("  [keylog] {}", path.display()), "info");
            }
            for path in &discovered.key {
                ctx.report(&format!("  [key] {}", path.display()), "info");
            }
        }
        ctx.report(
            "获取 keylog：设置环境变量 SSLKEYLOGFILE 后让浏览器/客户端访问目标，或在“设置 → 上传 TLS keylog / 私钥…”里上传文件。",
            "info",
        );
        return;
    }

    let mut options: Vec<String> = Vec::new();
    if !keylogs.is_empty() {
        options.extend(keylog_options(&keylogs));
        let mut head = String::new();
        if let Some(latest) = latest_by_mtime(&keylogs) {
            if let Ok(bytes) = fs::read(&latest) {
                head = String::from_utf8_lossy(&bytes).chars().take(4000).collect();
            }
        }
        if !head.is_empty() && !KEYLOG_MARKERS.iter().any(|marker| head.contains(marker)) {
            ctx.report("警告：keylog 文件看起来不是 NSS keylog 格式", "warn");
        }
        ctx.report("使用 keylog 解密 TLS…", "info");
        report_keylog_coverage(ctx, &keylogs);
    }
    if !keys.is_empty() {
        let (prepared, passphrase) = prepare_private_keys(ctx, &keys);
        if !prepared.is_empty() {
            let key_options = private_key_options(ctx, &prepared, &passphrase, &chains);
            options.extend(key_options);
            ctx.report("使用 RSA 私钥补充分支解密…", "info");
        }
    }

    if ctx.tshark.is_none() {
        ctx.report("该功能需要 tshark", "error");
        return;
    }
    let fields: Vec<&str> = vec![
        "frame.number",
        "http.request.method",
        "http.request.full_uri",
        "http.host",
        "http.request.uri",
        "http.response.code",
        "http.content_type",
        "http.content_encoding",
        "http.file_data",
        "http.cookie",
        "http.set_cookie",
        "http.authorization",
        "http.user_agent",
    ];
    let mut cmd: Vec<String> = vec![
        ctx.tshark.as_ref().unwrap().path.clone(),
        "-r".to_string(),
        ctx.pcap.clone(),
    ];
    cmd.extend(options.iter().cloned());
    cmd.push("-T".to_string());
    cmd.push("fields".to_string());
    for field in &fields {
        cmd.push("-e".to_string());
        cmd.push((*field).to_string());
    }
    cmd.extend([
        "-Y".to_string(),
        "http".to_string(),
        "-E".to_string(),
        "separator=\t".to_string(),
        "-E".to_string(),
        "occurrence=a".to_string(),
        "-E".to_string(),
        "quote=d".to_string(),
    ]);
    let (code, out) = fnet_core::tshark::run(&cmd, 1800, None, Some(&ctx.cancel), false, None);
    if code != 0 {
        ctx.report(
            &format!("tshark 解密失败: {}", take_tail(&out, 1500)),
            "error",
        );
        return;
    }
    let mut decrypted = 0usize;
    let mut secrets = 0usize;
    let mut csv_rows: Vec<Vec<String>> = Vec::new();
    for line in out.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut values: Vec<String> = line
            .split('\t')
            .map(|value| {
                if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
                    value[1..value.len() - 1].to_string()
                } else {
                    value.to_string()
                }
            })
            .collect();
        if values.len() < fields.len() {
            values.resize(fields.len(), String::new());
        }
        let (frame, method, uri, host, path, rcode, ctype, cencoding, body, cookie, set_cookie, auth, agent) = (
            values[0].clone(),
            values[1].clone(),
            values[2].clone(),
            values[3].clone(),
            values[4].clone(),
            values[5].clone(),
            values[6].clone(),
            values[7].clone(),
            values[8].clone(),
            values[9].clone(),
            values[10].clone(),
            values[11].clone(),
            values[12].clone(),
        );
        if values[..8].iter().all(|value| value.is_empty()) {
            continue;
        }
        decrypted += 1;
        let uri_or_path = if uri.is_empty() { &path } else { &uri };
        let full_uri = format!("https://{host}{uri_or_path}");
        ctx.report(
            &format!("帧 {frame} [{rcode}] {method} https://{host}{uri_or_path}"),
            "good",
        );
        ctx.add_finding(
            "http",
            &format!("TLS 解密 {method} https://{host}{uri_or_path}"),
            &frame,
            &format!(
                "状态 {rcode} · {ctype} · UA {}",
                clean_cell(&agent, 120)
            ),
            "info",
            None,
        );
        if !cookie.is_empty() {
            ctx.report(
                &format!("  Cookie: {}", clean_cell(&cookie, 240)),
                "info",
            );
        }
        if !set_cookie.is_empty() {
            ctx.report(
                &format!("  Set-Cookie: {}", clean_cell(&set_cookie, 240)),
                "info",
            );
        }
        let mut text = String::new();
        if !body.is_empty() {
            let data = hex_to_bytes(&body);
            text = payload_text_bytes(&data);
            for body_line in text.lines().take(30) {
                if !body_line.trim().is_empty() {
                    ctx.report(
                        &format!("  {}", clean_cell(body_line, 260)),
                        "info",
                    );
                }
            }
            let mut flags = codec::find_flags(&text);
            flags.extend(flag_like_re().find_iter(&text).map(|m| m.as_str().to_string()));
            for flag in flags {
                ctx.report(&format!("发现 flag: {flag}"), "good");
                ctx.add_finding(
                    "flag",
                    &flag,
                    &frame,
                    "TLS 解密后的 HTTP 正文",
                    "good",
                    None,
                );
            }
        }
        secrets += report_credentials(
            ctx,
            &frame,
            &method,
            &full_uri,
            &host,
            &auth,
            &cookie,
            &set_cookie,
            &text,
        );
        csv_rows.push(vec![
            frame,
            method,
            host,
            uri_or_path.to_string(),
            rcode,
            ctype,
            clean_cell(&cookie, 200),
            clean_cell(&auth, 200),
            clean_cell(&agent, 120),
            if cencoding.to_lowercase().contains("gzip") {
                "gzip".to_string()
            } else {
                String::new()
            },
        ]);
    }

    if decrypted == 0 {
        ctx.report(
            "密钥未能解密出 HTTP 明文（可能密钥不匹配或流量非 HTTP）",
            "warn",
        );
        let available = discover_keys();
        let candidates: Vec<PathBuf> = available
            .keylog
            .into_iter()
            .chain(available.key.into_iter())
            .collect();
        if !candidates.is_empty() {
            ctx.report("本机可用的密钥文件（可在设置中切换后重试）:", "info");
            for item in &candidates {
                let kind = key_kind(item);
                let kind = if kind.is_empty() { "未知".to_string() } else { kind };
                ctx.report(&format!("  [{kind}] {}", item.display()), "info");
            }
        }
        ctx.report(
            "可尝试：确认抓包时 SSLKEYLOGFILE 已设置、使用完整 keylog、或改用与服务器证书匹配的 RSA 私钥（仅限非前向保密套件）。",
            "info",
        );
    } else {
        ctx.report(&format!("共解密 {decrypted} 个 HTTP 报文"), "good");
        if secrets > 0 {
            ctx.report(&format!("从解密明文提取 {secrets} 个凭据/令牌"), "good");
        }
        write_csv(
            ctx,
            "tls_decrypted_http.csv",
            &[
                "帧", "方法", "主机", "URI", "状态", "类型", "Cookie", "认证",
                "User-Agent", "编码",
            ],
            &csv_rows,
        );
    }

    let h2 = analyze_http2(ctx, &options);
    let ws = analyze_websocket(ctx, &options);
    if h2 > 0 || ws > 0 {
        ctx.report(
            &format!("解密后协议分析: HTTP/2 {h2} 条凭据 · WebSocket {ws} 帧"),
            "info",
        );
    }

    let outdir = if ctx.output_dir.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        ctx.output_dir.clone()
    }
    .join("tls_http_objects");
    let _ = fs::create_dir_all(&outdir);
    let files = export_objects(ctx, &options, &outdir);
    if !files.is_empty() {
        ctx.report(
            &format!(
                "导出 {} 个 TLS 内的 HTTP 对象到 {}",
                files.len(),
                outdir.display()
            ),
            "good",
        );
    }
    let mut manifest: Vec<Vec<String>> = Vec::new();
    for flagfile in &files {
        let Ok(data) = fs::read(flagfile) else {
            continue;
        };
        let text: String = String::from_utf8_lossy(&data)
            .chars()
            .filter(|ch| *ch != '\u{FFFD}')
            .collect();
        let digest = hex::encode(crypto::digest_md5(&data));
        let rel = flagfile
            .strip_prefix(&outdir)
            .unwrap_or(flagfile)
            .to_string_lossy()
            .replace('\\', "/");
        let magic = file_magic(flagfile);
        manifest.push(vec![
            rel.clone(),
            data.len().to_string(),
            magic.clone(),
            digest.clone(),
        ]);
        ctx.add_finding(
            "file",
            &rel,
            "",
            &format!("{} 字节 · {magic} · md5={digest}", data.len()),
            "good",
            None,
        );
        for flag in codec::find_flags(&text) {
            ctx.report(&format!("发现 flag: {flag}"), "good");
            let filename = flagfile
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_default();
            ctx.add_finding(
                "flag",
                &flag,
                "",
                &format!("TLS 导出文件 {filename}"),
                "good",
                None,
            );
        }
    }
    write_csv(
        ctx,
        "tls_http_objects.csv",
        &["文件", "大小", "类型", "MD5"],
        &manifest,
    );
    ctx.set_progress(100);
}

fn take_tail(text: &str, limit: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= limit {
        text.to_string()
    } else {
        chars[chars.len() - limit..].iter().collect()
    }
}

fn run_quic(ctx: &mut FeatureContext, quiet: bool) {
    let quic_fields: Vec<String> = QUIC_FIELDS.iter().map(|f| f.to_string()).collect();
    let rows = query_cache::rows(ctx, &quic_fields, "quic", 100_000, None);
    if rows.is_empty() {
        if !quiet {
            ctx.report("未发现 QUIC/HTTP3 流量", "warn");
        }
        return;
    }
    let failed_fields = vec![
        "frame.number".to_string(),
        "quic.decryption_failed".to_string(),
    ];
    let failed = query_cache::derived_rows(
        ctx,
        "quic",
        "quic.decryption_failed",
        &failed_fields,
        2000,
        None,
        |row| row.has("quic.decryption_failed"),
    );
    let connections = tlsdeep::quic_connections(&rows, 400);
    if !failed.is_empty() {
        ctx.report(
            &format!(
                "{} 个 QUIC 包解密失败（握手密钥不完整或使用了 不支持的版本）",
                failed.len()
            ),
            "warn",
        );
    }

    let mut version_names: Vec<Vec<String>> = Vec::new();
    let mut versions: Vec<(String, usize)> = Vec::new();
    for item in &connections {
        let names: Vec<String> = item
            .versions
            .iter()
            .map(|value| tlsdeep::quic_version_name(value))
            .collect();
        if names.is_empty() {
            let fallback = "未知版本".to_string();
            if let Some((_, count)) = versions.iter_mut().find(|(name, _)| *name == fallback) {
                *count += 1;
            } else {
                versions.push((fallback, 1));
            }
        } else {
            for name in &names {
                if let Some((_, count)) = versions.iter_mut().find(|(key, _)| key == name) {
                    *count += 1;
                } else {
                    versions.push((name.clone(), 1));
                }
            }
        }
        version_names.push(names);
    }
    let versions_text = versions
        .iter()
        .map(|(name, count)| format!("{name}×{count}"))
        .collect::<Vec<_>>()
        .join(", ");
    ctx.report(
        &format!(
            "发现 {} 个 QUIC 连接，{versions_text}",
            connections.len()
        ),
        "good",
    );

    let table_fields: Vec<String> = [
        "客户端", "服务端", "版本", "SNI", "ALPN", "帧", "包类型",
    ]
    .iter()
    .map(|item| item.to_string())
    .collect();
    let mut table_rows: Vec<Vec<String>> = Vec::new();
    for (index, item) in connections.iter().take(100).enumerate() {
        let names = &version_names[index];
        let names_text = if names.is_empty() {
            "-".to_string()
        } else {
            names.join(", ")
        };
        let sni_text = if item.sni.is_empty() {
            "-".to_string()
        } else {
            item.sni.join(", ")
        };
        let alpn_text = if item.alpn.is_empty() {
            "-".to_string()
        } else {
            item.alpn.join(", ")
        };
        let packet_types_text = item
            .packet_types
            .iter()
            .map(|(name, count)| format!("{name}×{count}"))
            .collect::<Vec<_>>()
            .join(", ");
        table_rows.push(vec![
            item.client.clone(),
            item.server.clone(),
            names_text,
            sni_text,
            alpn_text,
            item.frames.to_string(),
            packet_types_text,
        ]);
        if !item.sni.is_empty() {
            let alpn_detail = if item.alpn.is_empty() {
                "-".to_string()
            } else {
                item.alpn.join(", ")
            };
            ctx.add_finding(
                "protocol",
                &format!("QUIC 连接 {}", item.sni[0]),
                item.frames_list.first().map(|s| s.as_str()).unwrap_or(""),
                &format!(
                    "{} → {} · {} · ALPN {} · {} 帧",
                    item.client,
                    item.server,
                    names.join(", "),
                    alpn_detail,
                    item.frames
                ),
                "info",
                None,
            );
        }
    }
    table(ctx, "QUIC 连接", &table_fields, &table_rows, 200, 200);
    let mut csv_rows: Vec<Vec<String>> = Vec::new();
    for (index, item) in connections.iter().enumerate() {
        let names = &version_names[index];
        csv_rows.push(vec![
            item.client.clone(),
            item.server.clone(),
            names.join(" "),
            item.sni.join(" "),
            item.alpn.join(" "),
            item.frames.to_string(),
            item.bytes.to_string(),
            item.packet_types
                .iter()
                .map(|(name, count)| format!("{name}={count}"))
                .collect::<Vec<_>>()
                .join(" "),
        ]);
    }
    write_csv(
        ctx,
        "quic_connections.csv",
        &["客户端", "服务端", "版本", "SNI", "ALPN", "帧", "字节", "包类型"],
        &csv_rows,
    );

    let (keylogs, _keys) = resolve_keys(ctx);
    if keylogs.is_empty() {
        ctx.report(
            "已识别 QUIC；配置 TLS keylog 后可进一步解密 HTTP/3 头与正文。Wireshark 会先用版本内置 salt 解密 Initial，因此 SNI/ALPN 通常无需密钥即可看到。",
            "info",
        );
        if quic_initial_forensics(ctx) == 0 {
            ctx.report(
                "未能从 QUIC Initial 包中直接提取 ClientHello（捕获可能缺少 Initial 包或使用了不支持的版本）",
                "info",
            );
        }
        ctx.set_progress(100);
        return;
    }

    let options = keylog_options(&keylogs);
    let fields: Vec<String> = [
        "frame.number",
        "http3.headers.method",
        "http3.headers.scheme",
        "http3.headers.authority",
        "http3.headers.path",
        "http3.headers.status",
        "http3.headers.cookie",
        "http3.headers.authorization",
        "http3.headers.content_type",
        "http3.body.reassembled.data",
    ]
    .iter()
    .map(|item| item.to_string())
    .collect();
    if ctx.tshark.is_none() {
        return;
    }
    let h3_rows = tshark_fields_ctx(ctx, &fields, "http3", Some(&options));
    if h3_rows.is_empty() {
        ctx.report(
            "keylog 未能解密 HTTP/3 头；请确认 keylog 包含该连接的 TLS 1.3 traffic secret，并保持抓包包含完整握手。",
            "warn",
        );
        quic_initial_forensics(ctx);
        ctx.set_progress(100);
        return;
    }
    let mut h3_csv: Vec<Vec<String>> = Vec::new();
    for raw in h3_rows.iter().take(2000) {
        let row = padded(raw, fields.len());
        let (frame, method, scheme, authority, path, status, cookie, auth, ctype, body_hex) = (
            row[0].clone(),
            row[1].clone(),
            row[2].clone(),
            row[3].clone(),
            row[4].clone(),
            row[5].clone(),
            row[6].clone(),
            row[7].clone(),
            row[8].clone(),
            row[9].clone(),
        );
        let scheme_label = if scheme.is_empty() { "https" } else { &scheme };
        let uri = format!("{scheme_label}://{authority}{path}");
        let body = payload_text_bytes(&hex_to_bytes(&body_hex));
        let method_label = if method.is_empty() { "DATA" } else { &method };
        ctx.report(
            &format!(
                "帧 {frame} [{}] {method_label} {uri}",
                if status.is_empty() { "-" } else { &status }
            ),
            "good",
        );
        ctx.add_finding(
            "http",
            &format!("QUIC/HTTP3 {method} {uri}"),
            &frame,
            &format!("状态 {status} · {ctype}"),
            "info",
            None,
        );
        let _ = report_credentials(
            ctx,
            &frame,
            &method,
            &uri,
            &authority,
            &auth,
            &cookie,
            "",
            &body,
        );
        for flag in codec::find_flags(&body) {
            ctx.add_finding(
                "flag",
                &flag,
                &frame,
                "QUIC/HTTP3 解密正文",
                "good",
                None,
            );
        }
        h3_csv.push(vec![
            frame,
            method,
            authority,
            path,
            status,
            ctype,
            clean_cell(&cookie, 200),
            clean_cell(&auth, 200),
            clean_cell(&body, 300),
        ]);
    }
    write_csv(
        ctx,
        "http3_requests.csv",
        &[
            "帧", "方法", "主机", "路径", "状态", "类型", "Cookie", "认证",
            "正文",
        ],
        &h3_csv,
    );
    ctx.report(
        &format!("解密出 {} 条 HTTP/3 记录", h3_rows.len()),
        "good",
    );
    ctx.set_progress(100);
}

pub fn quic(ctx: &mut FeatureContext) {
    run_quic(ctx, false);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_parsers() {
        assert_eq!(
            split_cells("h2, http/1.1,,"),
            vec!["h2".to_string(), "http/1.1".to_string()]
        );
        assert_eq!(field_ints("0x1301,0xc02f,16"), vec![0x1301, 0xc02f, 16]);
        assert_eq!(field_version(&["", "0x0303", "0x0301"]), 0x0303);
        assert_eq!(url_query("https://a/b?x=1&y=2#frag"), "x=1&y=2");
        assert_eq!(url_query("https://a/b"), "");
        assert_eq!(unquote_plus("a+b%20c"), "a b c");
        assert_eq!(unquote_plus("a%ZZ"), "a%ZZ");
        let pairs = secret_pairs("token=abc&other=1;password=xyz");
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[0].0, "token");
        assert_eq!(pairs[1].0, "password");
        let json = secret_pairs(r#"{"api_key": "secret", "name": "x"}"#);
        assert_eq!(json, vec![("api_key".to_string(), "secret".to_string())]);
    }

    #[test]
    fn basic_auth_decode() {
        assert_eq!(decode_basic("dXNlcjpwYXNz").unwrap(), b"user:pass");
        assert!(decode_basic("abc").is_none());
    }

    #[test]
    fn client_hello_from_row_matches_fixture() {
        let row: Vec<String> = [
            "5", "10.1.1.1", "40000", "10.1.1.2", "443", "0", "0x0303",
            "0x0303", "0x0303", "0x1301,0x1302,0x1303", "0,16,43,10,11,13",
            "29,23,24", "0", "0x0304,0x0303", "1027,2052", "test.example.org",
            "h2",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let hello = client_hello_from_row(&row).unwrap();
        assert_eq!(hello.version, 0x0303);
        assert_eq!(hello.ciphers.len(), 3);
        assert_eq!(hello.extensions.len(), 6);
        assert_eq!(hello.curves.len(), 3);
        assert_eq!(hello.supported_versions, vec![0x0304, 0x0303]);
        assert_eq!(hello.sni, "test.example.org");
        assert_eq!(hello.alpn, vec!["h2".to_string()]);
        let fp = tlsdeep::fingerprints(&hello, None, "t");
        assert_eq!(fp.ja4, "t13d0306h2_55b375c5d22e_fb71836bce29");
    }
}
