//! Cobalt Strike beacon metadata / task output decryption.
//!
//! Port of ``fnet/features/cs.py``.

use std::collections::HashMap;
use std::fs;
use std::sync::OnceLock;

use fnet_core::context::FeatureContext;
use fnet_core::pcap::{hex_to_bytes, payload_text_bytes, printable_ratio};
use regex::bytes::Regex as BytesRegex;
use regex::Regex;
use serde_json::Value;

use crate::codec_w1f as codec;
use crate::common::clean_cell;
use crate::query_cache;
use crate::crypto_w1f as crypto;
use crate::crypto_w1f::RsaKey;

pub const MAGIC: &[u8] = b"\x00\x00\xbe\xef";

pub const HTTP_FIELDS: &[&str] = &[
    "frame.number",
    "tcp.stream",
    "http.request.method",
    "http.request.full_uri",
    "http.request.uri",
    "http.cookie",
    "http.file_data",
    "http.response_in",
];
pub const RESP_FIELDS: &[&str] = &[
    "frame.number",
    "tcp.stream",
    "http.file_data",
    "http.content_type",
];
pub const TCP_FIELDS: &[&str] = &["frame.number", "tcp.stream", "tcp.payload"];

fn b64_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/]{24,}={0,2}").expect("valid regex"))
}

fn hex_run_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(?:[0-9a-f]{2}){32,}\b").expect("valid regex"))
}

fn strings_re() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(r"[\x20-\x7e]{4,}").expect("valid regex"))
}

fn b64(value: &str) -> Option<Vec<u8>> {
    let cleaned: String = value.chars().filter(|ch| !ch.is_whitespace()).collect();
    if cleaned.len() < 12 {
        return None;
    }
    let mut padded = cleaned;
    let remainder = padded.len() % 4;
    if remainder != 0 {
        padded.push_str(&"=".repeat(4 - remainder));
    }
    crypto::tolerant_base64_decode(padded.as_bytes())
}

fn load_key(ctx: &mut FeatureContext) -> Option<RsaKey> {
    let path = match ctx.params.get("cobaltstrike_keys") {
        Some(Value::String(text)) if !text.is_empty() => text.trim().to_string(),
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Number(number)) if number.as_f64().map(|n| n != 0.0).unwrap_or(false) => {
            number.to_string().trim().to_string()
        }
        Some(Value::Array(items)) if !items.is_empty() => {
            serde_json::Value::Array(items.clone()).to_string()
        }
        Some(Value::Object(map)) if !map.is_empty() => {
            serde_json::Value::Object(map.clone()).to_string()
        }
        _ => String::new(),
    };
    if path.is_empty() {
        return None;
    }
    let target = fnet_core::paths::expanduser(&path);
    if !target.is_file() {
        ctx.report(&format!("CS 密钥文件不存在: {}", target.display()), "error");
        return None;
    }
    let bytes = match fs::read(&target) {
        Ok(bytes) => bytes,
        Err(err) => {
            ctx.report(&format!("读取 CS 密钥失败: {err}"), "error");
            return None;
        }
    };
    match crypto::load_rsa_private_key(&bytes) {
        Some(key) => {
            ctx.report(
                &format!("已加载 RSA 私钥 ({} bit)", key.bit_length()),
                "good",
            );
            Some(key)
        }
        None => {
            ctx.report("无法从密钥文件中解析 RSA 私钥", "error");
            None
        }
    }
}

fn metadata_from_blob(blob: &[u8], key: Option<&RsaKey>) -> Option<Vec<u8>> {
    let key = key?;
    let mut candidates: Vec<Vec<u8>> = vec![blob.to_vec()];
    if blob.len() >= 4 {
        let limit = (blob.len() - 4).min(64);
        for big_endian in [false, true] {
            for offset in 0..limit {
                let bytes = [
                    blob[offset],
                    blob[offset + 1],
                    blob[offset + 2],
                    blob[offset + 3],
                ];
                let size = if big_endian {
                    u32::from_be_bytes(bytes) as usize
                } else {
                    u32::from_le_bytes(bytes) as usize
                };
                if size >= 32 && size <= blob.len() - offset - 4 {
                    candidates.push(blob[offset + 4..offset + 4 + size].to_vec());
                }
            }
        }
    }
    let size_bytes = key.size_bytes();
    for candidate in &candidates {
        let starts = [0usize, candidate.len().saturating_sub(size_bytes)];
        for start in starts {
            if start + size_bytes > candidate.len() {
                continue;
            }
            let cipher = &candidate[start..start + size_bytes];
            if cipher.len() < size_bytes {
                continue;
            }
            if let Some(plain) = crypto::rsa_decrypt_pkcs1v15(cipher, key) {
                if plain.starts_with(&MAGIC[..2]) {
                    return Some(plain);
                }
                let head_end = plain.len().min(16);
                if head_end >= MAGIC.len() {
                    if let Some(pos) = plain[..head_end]
                        .windows(MAGIC.len())
                        .position(|window| window == MAGIC)
                    {
                        return Some(plain[pos..].to_vec());
                    }
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Default)]
pub struct BeaconMetadata {
    pub magic: String,
    pub raw: Vec<u8>,
    pub pid: Option<u32>,
    pub port: Option<u16>,
    pub flags: Option<u8>,
    pub version: Option<u8>,
    pub aes_key: Vec<u8>,
    pub hmac_key: Vec<u8>,
    pub strings: Vec<String>,
}

fn decode_metadata(plain: &[u8]) -> BeaconMetadata {
    let mut info = BeaconMetadata {
        magic: hex::encode(&plain[..plain.len().min(4)]),
        raw: plain.to_vec(),
        ..Default::default()
    };
    if plain.len() >= 12 {
        info.pid = Some(u32::from_le_bytes([
            plain[4], plain[5], plain[6], plain[7],
        ]));
        info.port = Some(u16::from_le_bytes([plain[8], plain[9]]));
        info.flags = Some(plain[10]);
        info.version = Some(plain[11]);
    }
    if plain.len() >= 56 {
        info.aes_key = plain[24..40].to_vec();
        info.hmac_key = plain[40..56].to_vec();
    } else {
        let end = |start: usize, stop: usize| -> Vec<u8> {
            let start = start.min(plain.len());
            let stop = stop.min(plain.len());
            if start < stop {
                plain[start..stop].to_vec()
            } else {
                Vec::new()
            }
        };
        info.aes_key = end(16, 32);
        info.hmac_key = end(32, 48);
    }
    for mat in strings_re().find_iter(plain) {
        let text: String = mat
            .as_bytes()
            .iter()
            .map(|&byte| byte as char)
            .collect();
        if !text.starts_with("MZ") && !text.starts_with("http") {
            info.strings.push(text);
        }
    }
    info
}

fn try_decrypt_output(data: &[u8], key: &[u8]) -> Option<(String, Vec<u8>)> {
    if data.len() < 32 {
        return None;
    }
    let mut candidates: Vec<(String, Vec<u8>)> = Vec::new();
    let push_cbc = |candidates: &mut Vec<(String, Vec<u8>)>,
                    label: &str,
                    body: &[u8],
                    iv: &[u8]| {
        if iv.len() == 16 {
            if let Ok(plain) = crypto::aes_cbc_decrypt(body, key, iv, true) {
                candidates.push((label.to_string(), plain));
            }
        }
    };
    push_cbc(
        &mut candidates,
        "CBC(IV=前16字节)",
        &data[16..],
        &data[..16],
    );
    if key.len() >= 16 {
        push_cbc(
            &mut candidates,
            "CBC(IV=key)",
            data,
            &key[..16],
        );
    }
    if data.len() % 16 == 0 {
        if let Ok(plain) = crypto::aes_ecb_decrypt(data, key, true) {
            candidates.push(("ECB".to_string(), plain));
        }
    }
    if data.len() > 64 {
        let trimmed = &data[..data.len() - 32];
        push_cbc(
            &mut candidates,
            "CBC(IV=前16字节, 去HMAC)",
            &trimmed[16..],
            &trimmed[..16],
        );
    }
    if candidates.is_empty() {
        return None;
    }
    let mut best_index = 0usize;
    let mut best_score = f64::NEG_INFINITY;
    for (index, (_, plain)) in candidates.iter().enumerate() {
        let bonus = if plain.contains(&b'<') || contains_bytes(plain, b"cmd") {
            20.0
        } else {
            0.0
        };
        let score = printable_ratio(plain) + bonus;
        if score > best_score {
            best_score = score;
            best_index = index;
        }
    }
    let best = &candidates[best_index];
    let markers: [&[u8]; 5] = [b"cmd", b"powershell", b"<", b"{", b"\n"];
    if printable_ratio(&best.1) >= 0.6 && markers.iter().any(|marker| contains_bytes(&best.1, marker)) {
        return Some(best.clone());
    }
    None
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|window| window == needle)
}

fn candidate_blobs(text: &str) -> Vec<Vec<u8>> {
    let mut blobs = Vec::new();
    for mat in b64_re().find_iter(text) {
        if let Some(raw) = b64(mat.as_str()) {
            if raw.len() >= 64 {
                blobs.push(raw);
            }
        }
    }
    for mat in hex_run_re().find_iter(text) {
        let raw = hex_to_bytes(mat.as_str());
        if !raw.is_empty() {
            blobs.push(raw);
        }
    }
    blobs
}

fn padded_row(row: &[String], fields: &[&str]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (index, field) in fields.iter().enumerate() {
        map.insert(
            (*field).to_string(),
            row.get(index).cloned().unwrap_or_default(),
        );
    }
    map
}

fn get<'a>(item: &'a HashMap<String, String>, key: &str) -> &'a str {
    item.get(key).map(|value| value.as_str()).unwrap_or("")
}

pub fn analyze(ctx: &mut FeatureContext) {
    let key = load_key(ctx);
    let http_fields: Vec<String> = HTTP_FIELDS.iter().map(|f| f.to_string()).collect();
    let resp_fields: Vec<String> = RESP_FIELDS.iter().map(|f| f.to_string()).collect();
    let tcp_fields: Vec<String> = TCP_FIELDS.iter().map(|f| f.to_string()).collect();
    let reqs = query_cache::rows(ctx, &http_fields, "http.request", 100_000, None);
    let mut resps: Vec<HashMap<String, String>> = Vec::new();
    let mut resp_index: HashMap<String, usize> = HashMap::new();
    for raw in query_cache::rows(ctx, &resp_fields, "http.response", 100_000, None) {
        let item = padded_row(&raw, RESP_FIELDS);
        let frame = get(&item, "frame.number").to_string();
        if let Some(index) = resp_index.get(&frame) {
            resps[*index] = item;
        } else {
            resp_index.insert(frame, resps.len());
            resps.push(item);
        }
    }

    let mut metadata: Vec<BeaconMetadata> = Vec::new();
    let mut outputs = 0usize;
    let mut saved = 0usize;
    let total_reqs = reqs.len().max(1);
    for (index, raw) in reqs.iter().enumerate() {
        if index % 100 == 0 {
            ctx.set_progress((index as f64 / total_reqs as f64 * 60.0) as i32);
            if ctx.check_cancel().is_err() {
                return;
            }
        }
        let item = padded_row(raw, HTTP_FIELDS);
        let full_uri = get(&item, "http.request.full_uri");
        let tail = full_uri.split_once('?').map(|(_, rest)| rest).unwrap_or(full_uri);
        let cookie = get(&item, "http.cookie");
        let text = format!("{tail} {cookie}");
        let blobs = candidate_blobs(&text);
        if blobs.is_empty() {
            continue;
        }
        let frame = get(&item, "frame.number").to_string();
        ctx.report(
            &format!("帧 {frame} 发现 {} 个候选元数据块", blobs.len()),
            "debug",
        );
        for blob in blobs {
            let plain = metadata_from_blob(&blob, key.as_ref());
            let Some(plain) = plain else {
                if key.is_none() {
                    saved += 1;
                    let _ = ctx.write_output(
                        &format!("cs_metadata_{frame}_{saved}.bin"),
                        &blob,
                    );
                }
                continue;
            };
            let info = decode_metadata(&plain);
            ctx.report(
                &format!("===== 帧 {frame} 元数据解密成功 ====="),
                "good",
            );
            if let Some(value) = info.pid {
                ctx.report(&format!("pid: {value}"), "info");
            }
            if let Some(value) = info.port {
                ctx.report(&format!("port: {value}"), "info");
            }
            if let Some(value) = info.flags {
                ctx.report(&format!("flags: {value}"), "info");
            }
            if let Some(value) = info.version {
                ctx.report(&format!("version: {value}"), "info");
            }
            ctx.report(
                &format!("AES key: {}", hex::encode(&info.aes_key)),
                "good",
            );
            ctx.report(
                &format!("HMAC key: {}", hex::encode(&info.hmac_key)),
                "good",
            );
            if !info.strings.is_empty() {
                let shown: Vec<String> = info.strings.iter().take(20).cloned().collect();
                ctx.report(&format!("明文字符串: {}", shown.join(", ")), "info");
            }
            let _ = ctx.write_output(&format!("cs_metadata_{frame}.bin"), &plain);
            metadata.push(info);
        }
    }

    let mut aes_keys: Vec<Vec<u8>> = Vec::new();
    for info in &metadata {
        if info.aes_key.len() == 16 && !aes_keys.contains(&info.aes_key) {
            aes_keys.push(info.aes_key.clone());
        }
    }
    for resp in &resps {
        let file_data = get(resp, "http.file_data");
        if file_data.is_empty() {
            continue;
        }
        let body = payload_text_bytes(&hex_to_bytes(file_data));
        let frame = get(resp, "frame.number").to_string();
        for blob in candidate_blobs(&body) {
            for aes_key in &aes_keys {
                let Some((variant, plain)) = try_decrypt_output(&blob, aes_key) else {
                    continue;
                };
                outputs += 1;
                ctx.report(
                    &format!("===== 帧 {frame} 任务输出解密 ({variant}) ====="),
                    "good",
                );
                let decoded = payload_text_bytes(&plain);
                for line in decoded.lines().take(80) {
                    if !line.trim().is_empty() {
                        ctx.report(
                            &format!("  {}", clean_cell(line, 260)),
                            "info",
                        );
                    }
                }
                let _ = ctx.write_output(
                    &format!("cs_output_{frame}_{outputs}.txt"),
                    &plain,
                );
                for flag in codec::find_flags(&decoded) {
                    ctx.report(&format!("发现 flag: {flag}"), "good");
                }
                break;
            }
        }
    }

    if reqs.is_empty() {
        ctx.report("没有 HTTP 请求，尝试原始 TCP beacon 载荷", "info");
        let rows = query_cache::rows(ctx, &tcp_fields, "tcp", 50_000, None);
        for raw in rows {
            let frame = raw.first().cloned().unwrap_or_default();
            let payload = raw.get(2).cloned().unwrap_or_default();
            let data = hex_to_bytes(&payload);
            if data.is_empty() {
                continue;
            }
            if let Some(plain) = metadata_from_blob(&data, key.as_ref()) {
                let info = decode_metadata(&plain);
                ctx.report(
                    &format!(
                        "帧 {frame} TCP 元数据解密成功 AES={}",
                        hex::encode(&info.aes_key)
                    ),
                    "good",
                );
                let _ = ctx.write_output(&format!("cs_tcp_metadata_{frame}.bin"), &plain);
                metadata.push(info);
            }
        }
    }

    if !metadata.is_empty() {
        ctx.report(
            &format!(
                "共恢复 {} 份 beacon 元数据，{} 份任务输出",
                metadata.len(),
                outputs
            ),
            "good",
        );
    } else if key.is_none() {
        ctx.report(
            "未配置 .cobaltstrike.beacon_keys，已保存候选密文；请在设置中指定密钥后重新分析",
            "warn",
        );
        if saved > 0 {
            let _ = ctx.write_output_text(
                "cs_README.txt",
                "这些文件是疑似 Cobalt Strike 元数据密文。\n在“设置 → CS 密钥”中指定 .cobaltstrike.beacon_keys 后可解密。\n",
            );
        }
    } else {
        ctx.report("未识别到可解密的 Cobalt Strike 元数据", "warn");
    }
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_and_metadata_helpers() {
        let blobs = candidate_blobs(
            "x=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk8=",
        );
        assert_eq!(blobs.len(), 1);
        assert!(blobs[0].len() >= 64);
        let plain: Vec<u8> = (0..80u8).collect();
        let info = decode_metadata(&plain);
        assert_eq!(info.magic, "00010203");
        assert_eq!(info.pid, Some(u32::from_le_bytes([4, 5, 6, 7])));
        assert_eq!(info.port, Some(u16::from_le_bytes([8, 9])));
        assert_eq!(info.aes_key, (24..40u8).collect::<Vec<_>>());
        assert_eq!(info.hmac_key, (40..56u8).collect::<Vec<_>>());
        assert!(!info.strings.is_empty());
    }

    #[test]
    fn rsa_metadata_blob_roundtrip() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/data");
        let pem = fs::read(dir.join("tls_test_key.pem")).unwrap();
        let key = crypto::load_rsa_private_key(&pem).unwrap();
        let plain: Vec<u8> = (0..78u8).map(|i| if i < 4 { [0u8, 0, 0xbe, 0xef][i as usize] } else { i }).collect();
        let size = key.size_bytes();
        let pad_len = size - plain.len() - 3;
        let mut block = vec![0u8, 2];
        block.extend((0..pad_len).map(|i| ((i % 254) + 1) as u8));
        block.push(0);
        block.extend_from_slice(&plain);
        let value = num_bigint::BigUint::from_bytes_be(&block);
        let cipher = value.modpow(&key.e, &key.n).to_bytes_be();
        let mut cipher_padded = vec![0u8; size - cipher.len()];
        cipher_padded.extend_from_slice(&cipher);
        let recovered = metadata_from_blob(&cipher_padded, Some(&key)).unwrap();
        assert_eq!(recovered, plain);
        let mut prefixed = (cipher_padded.len() as u32).to_le_bytes().to_vec();
        prefixed.extend_from_slice(&cipher_padded);
        assert_eq!(metadata_from_blob(&prefixed, Some(&key)).unwrap(), plain);
        assert!(metadata_from_blob(&cipher_padded, None).is_none());
    }

    #[test]
    fn output_decryption_roundtrip() {
        let key = b"0123456789abcdef";
        let iv = b"abcdef0123456789";
        let plaintext = b"cmd.exe /c whoami\npowershell -enc AAAA";
        let mut data = iv.to_vec();
        data.extend_from_slice(&crypto::aes_cbc_encrypt(plaintext, key, iv, true).unwrap());
        let (variant, plain) = try_decrypt_output(&data, key).unwrap();
        assert_eq!(variant, "CBC(IV=前16字节)");
        assert_eq!(plain, plaintext);
        assert!(try_decrypt_output(b"short", key).is_none());
    }
}
