//! WinRM (5985/5986) authentication and message decryption.
//!
//! Port of ``fnet/features/winrm.py``.

use std::sync::OnceLock;

use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use fnet_core::pcap::{hex_to_bytes, payload_text_bytes};
use regex::Regex;

use crate::auth_ntlm::{b64_loose, extract_messages, parse_type2, parse_type3};
use crate::common::clean_cell;
use crate::query_cache;
use crate::crypto_w1e::{aes_cbc_decrypt, hmac_md5, nt_hash, rc4, utf16le};

pub const FIELDS: &[&str] = &[
    "frame.number",
    "tcp.stream",
    "http.request.method",
    "http.request.uri",
    "http.authorization",
    "http.www_authenticate",
    "http.content_type",
    "http.file_data",
];

fn non_hex_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)[^0-9a-f]").unwrap())
}

fn cipher_value_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)<(?:\w+:)?CipherValue[^>]*>(.*?)</(?:\w+:)?CipherValue>").unwrap()
    })
}

fn long_b64_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/]{80,}={0,2}").unwrap())
}

fn param_truthy_string(ctx: &FeatureContext, name: &str, fallback: &str) -> String {
    crate::pyutil::param_or_str(&ctx.params, name, fallback)
}

fn param_empty_string(ctx: &FeatureContext, name: &str) -> String {
    crate::pyutil::param_or_str(&ctx.params, name, "")
}

/// Derive the NTLM session base key; returns ``(key, source_or_error)``.
pub fn derive_session_key(
    password: &str,
    nthash_hex: &str,
    user: &str,
    domain: &str,
    _challenge: &[u8],
    nt_response: &[u8],
) -> (Option<Vec<u8>>, String) {
    let (nthash, source) = if !nthash_hex.is_empty() {
        let cleaned = non_hex_re().replace_all(nthash_hex, "").to_string();
        if cleaned.len() % 2 != 0 {
            return (None, "NTLM HASH 格式无效".to_string());
        }
        let Ok(bytes) = hex::decode(&cleaned) else {
            return (None, "NTLM HASH 格式无效".to_string());
        };
        if bytes.len() != 16 {
            return (None, "NTLM HASH 必须是 32 位十六进制（16 字节）".to_string());
        }
        (bytes, "NTLM HASH".to_string())
    } else if !password.is_empty() {
        (nt_hash(password).to_vec(), "password".to_string())
    } else {
        return (None, "需要 NTLM HASH 或 password".to_string());
    };
    let mut identity = utf16le(&user.to_uppercase());
    identity.extend_from_slice(&utf16le(domain));
    let response_key = hmac_md5(&nthash, &identity);
    let proof: Vec<u8> = nt_response.iter().take(16).copied().collect();
    if proof.len() < 16 {
        return (None, "NTResponse 太短".to_string());
    }
    let session_base = hmac_md5(&proof, &response_key);
    (Some(session_base), source)
}

fn sealing_keys(exported: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut keys = vec![("RC4(exported)".to_string(), exported.to_vec())];
    keys.push((
        "RC4(exported, 0)".to_string(),
        rc4(exported, &[0, 0, 0, 0]),
    ));
    keys.push((
        "RC4(exported, 0xffffffff)".to_string(),
        rc4(exported, &[0xff, 0xff, 0xff, 0xff]),
    ));
    keys.push((
        "RC4(exported, 0xaaaaaaaa)".to_string(),
        rc4(exported, &[0xaa, 0xaa, 0xaa, 0xaa]),
    ));
    keys
}

fn looks_xml(data: &[u8]) -> bool {
    let head = &data[..data.len().min(400)];
    let lowered: Vec<u8> = head.iter().map(|byte| byte.to_ascii_lowercase()).collect();
    lowered.windows(11).any(|window| window == b"<s:envelope")
        || lowered.windows(5).any(|window| window == b"<?xml")
        || lowered.windows(5).any(|window| window == b"<soap")
}

fn try_unseal(payload: &[u8], keys: &[(String, Vec<u8>)]) -> Option<(String, Vec<u8>)> {
    for (label, key) in keys {
        for offset in [0usize, 4, 16] {
            let data = if offset >= payload.len() {
                &[][..]
            } else {
                &payload[offset..]
            };
            if data.len() < 16 {
                continue;
            }
            for strip in [0usize, 16] {
                let body = if strip >= data.len() {
                    &[][..]
                } else {
                    &data[strip..]
                };
                if body.len() < 8 {
                    continue;
                }
                let plain = rc4(key, body);
                if looks_xml(&plain) {
                    return Some((
                        format!("{label}, offset={offset}, strip={strip}"),
                        plain,
                    ));
                }
                if plain.len() > 16 && looks_xml(&plain[16..]) {
                    return Some((
                        format!("{label}, offset={offset}, strip={strip}, 跳过16字节"),
                        plain[16..].to_vec(),
                    ));
                }
            }
        }
        for key_len in [16usize, 24, 32] {
            if key.len() >= key_len {
                for offset in [0usize, 16] {
                    let data = if offset >= payload.len() {
                        &[][..]
                    } else {
                        &payload[offset..]
                    };
                    if data.len() >= 32 && data.len() % 16 == 0 {
                        let plain = aes_cbc_decrypt(data, &key[..key_len], &data[..16], true);
                        if looks_xml(&plain) {
                            return Some((format!("AES-CBC({}) offset={offset}", key_len * 8), plain));
                        }
                    }
                }
            }
        }
    }
    None
}

fn extract_ciphertexts(body: &str, ctype: &str) -> Vec<Vec<u8>> {
    let mut blobs: Vec<Vec<u8>> = Vec::new();
    if ctype.to_lowercase().contains("encrypted") || body.to_lowercase().contains("encrypted") {
        for caps in cipher_value_re().captures_iter(body) {
            if let Some(value) = caps.get(1) {
                if let Some(raw) = b64_loose(value.as_str()) {
                    if !raw.is_empty() {
                        blobs.push(raw);
                    }
                }
            }
        }
    }
    for matched in long_b64_re().find_iter(body) {
        if let Some(raw) = b64_loose(matched.as_str()) {
            if raw.len() > 48 {
                blobs.push(raw);
            }
        }
    }
    blobs
}

struct AuthInfo {
    frame: String,
    user: String,
    domain: String,
    nt: Vec<u8>,
    session_key: Vec<u8>,
}

struct BodyItem {
    frame: String,
    body: String,
    ctype: String,
    _uri: String,
}

pub fn decrypt(ctx: &mut FeatureContext) {
    let field_list: Vec<String> = FIELDS.iter().map(|field| field.to_string()).collect();
    let rows = query_cache::rows(ctx, &field_list, "http", 100_000, None);
    if rows.is_empty() {
        ctx.report("没有发现 HTTP/WinRM 流量", "warn");
        return;
    }

    let mut challenge: Vec<u8> = Vec::new();
    let mut auth_info: Option<AuthInfo> = None;
    let mut bodies: Vec<BodyItem> = Vec::new();
    for raw in rows {
        let mut item = vec![String::new(); FIELDS.len()];
        for index in 0..FIELDS.len() {
            item[index] = raw.get(index).cloned().unwrap_or_default();
        }
        for column in [4usize, 5] {
            for message in extract_messages(&item[column]) {
                if message.len() < 12 {
                    continue;
                }
                let msg_type =
                    u32::from_le_bytes([message[8], message[9], message[10], message[11]]);
                if msg_type == 2 {
                    let (chal, _flags) = parse_type2(&message);
                    challenge = chal;
                } else if msg_type == 3 {
                    let mut info = AuthInfo {
                        frame: item[0].clone(),
                        user: String::new(),
                        domain: String::new(),
                        nt: Vec::new(),
                        session_key: Vec::new(),
                    };
                    if let Some(parsed) = parse_type3(&message) {
                        info.user = parsed.user;
                        info.domain = parsed.domain;
                        info.nt = parsed.nt;
                        info.session_key = parsed.session_key;
                    }
                    auth_info = Some(info);
                }
            }
        }
        if !item[7].is_empty() {
            bodies.push(BodyItem {
                frame: item[0].clone(),
                body: payload_text_bytes(&hex_to_bytes(&item[7])),
                ctype: item[6].clone(),
                _uri: item[3].clone(),
            });
        }
    }

    let Some(auth_info) = auth_info else {
        ctx.report("未发现 WinRM NTLM 认证信息", "warn");
        return;
    };
    let user = auth_info.user.clone();
    let domain = auth_info.domain.clone();
    let nt_response = auth_info.nt.clone();
    ctx.report(
        &format!(
            "WinRM 账号: {}\\{} (帧 {})",
            domain, user, auth_info.frame
        ),
        "good",
    );

    let auth_mode = param_truthy_string(ctx, "winrm_auth", "hash");
    let password = param_empty_string(ctx, "winrm_password");
    let nthash_hex = param_empty_string(ctx, "winrm_ntlm");
    let (session_base, source) = derive_session_key(
        if auth_mode == "password" { &password } else { "" },
        if auth_mode != "password" { &nthash_hex } else { "" },
        &user,
        &domain,
        &challenge,
        &nt_response,
    );
    let Some(session_base) = session_base else {
        ctx.report(&format!("无法派生会话密钥: {source}"), "warn");
        ctx.report("仍可先用 NTLM HASH 提取/离线破解得到密码", "info");
        return;
    };
    ctx.report(
        &format!(
            "使用 {source} 派生 NTLM SessionBaseKey: {}",
            hex::encode(&session_base)
        ),
        "good",
    );

    let encrypted_key = auth_info.session_key.clone();
    let exported = if !encrypted_key.is_empty() {
        let value = rc4(&session_base, &encrypted_key);
        ctx.report(
            &format!("导出会话密钥 (ExportedSessionKey): {}", hex::encode(&value)),
            "good",
        );
        value
    } else {
        session_base.clone()
    };
    let keys = sealing_keys(&exported);

    let mut decrypted = 0usize;
    for body in &bodies {
        if ctx.check_cancel().is_err() {
            return;
        }
        for cipher in extract_ciphertexts(&body.body, &body.ctype) {
            let Some((variant, plain)) = try_unseal(&cipher, &keys) else {
                continue;
            };
            decrypted += 1;
            ctx.report(
                &format!("===== 帧 {} WinRM 解密成功 ({variant}) =====", body.frame),
                "good",
            );
            let text = payload_text_bytes(&plain);
            for line in text.lines().take(100) {
                if !line.trim().is_empty() {
                    ctx.report(&format!("  {}", clean_cell(line, 300)), "info");
                }
            }
            let _ = ctx.write_output(&format!("winrm_{}.xml", body.frame), &plain);
            for flag in find_flags(&text) {
                ctx.report(&format!("发现 flag: {flag}"), "good");
            }
        }
    }

    if decrypted == 0 {
        ctx.report("未能解密 WinRM 消息体。", "warn");
        ctx.report(
            "可能原因：使用 HTTPS（需要 TLS keylog）、消息使用 Kerberos、或该抓包未包含完整的认证会话。",
            "info",
        );
        ctx.report("已成功提取认证信息与会话密钥，可用于进一步分析。", "info");
    } else {
        ctx.report(&format!("共解密 {decrypted} 个 WinRM 消息"), "good");
    }
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_session_key_from_password_and_hash() {
        let nt = nt_hash("Password123");
        let mut nt_response = vec![0u8; 40];
        nt_response[..16].copy_from_slice(&[0x11; 16]);
        let (key, source) = derive_session_key(
            "Password123",
            "",
            "alice",
            "LAB",
            &[0x22; 8],
            &nt_response,
        );
        assert_eq!(source, "password");
        assert_eq!(key.as_ref().unwrap().len(), 16);
        let (key2, source2) = derive_session_key(
            "",
            &hex::encode(nt),
            "alice",
            "LAB",
            &[0x22; 8],
            &nt_response,
        );
        assert_eq!(source2, "NTLM HASH");
        assert_eq!(key2, key);
        let (none, message) = derive_session_key("", "abc", "a", "b", &[], &[]);
        assert!(none.is_none());
        assert_eq!(message, "NTLM HASH 格式无效");
        let (none, message) = derive_session_key("", "", "a", "b", &[], &[]);
        assert!(none.is_none());
        assert_eq!(message, "需要 NTLM HASH 或 password");
    }

    #[test]
    fn unseals_rc4_xml() {
        let key = vec![0x42; 16];
        let xml = b"<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><m>flag{winrm_ok}</m></s:Envelope>";
        let cipher = rc4(&key, xml);
        let keys = vec![("RC4(exported)".to_string(), key)];
        let (variant, plain) = try_unseal(&cipher, &keys).unwrap();
        assert!(variant.contains("offset=0"));
        assert!(plain.starts_with(b"<s:Envelope"));
        assert!(String::from_utf8_lossy(&plain).contains("flag{winrm_ok}"));
    }

    #[test]
    fn extracts_cipher_values() {
        let body = "<e:EncryptedData><e:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</e:CipherValue></e:EncryptedData>";
        let blobs = extract_ciphertexts(body, "application/soap+xml");
        assert!(!blobs.is_empty());
        assert!(blobs[0].len() > 48);
    }

    #[test]
    fn params_follow_python_truthiness_and_repr() {
        use fnet_core::config::Config;
        use fnet_core::context::CancelToken;
        use fnet_core::logger::JobLog;
        use serde_json::{json, Map};
        use std::sync::Arc;

        let mut params = Map::new();
        params.insert("winrm_auth".into(), json!("password"));
        params.insert("winrm_password".into(), json!(["pw"]));
        params.insert("winrm_ntlm".into(), json!(42));
        params.insert("false_flag".into(), json!(false));
        let config = Arc::new(Config::new(Some(
            std::env::temp_dir().join("fnet-b4-winrm-config.ini"),
        )));
        let log = Arc::new(JobLog::new("test", 100));
        let ctx = FeatureContext::new(
            config,
            log,
            None,
            String::new(),
            params,
            None,
            CancelToken::new(),
            std::env::temp_dir(),
            "pcap".into(),
        );
        assert_eq!(param_truthy_string(&ctx, "winrm_auth", "hash"), "password");
        assert_eq!(param_truthy_string(&ctx, "false_flag", "hash"), "hash");
        assert_eq!(param_empty_string(&ctx, "winrm_password"), "['pw']");
        assert_eq!(param_empty_string(&ctx, "winrm_ntlm"), "42");
        assert_eq!(param_empty_string(&ctx, "false_flag"), "");
    }
}
