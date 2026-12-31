//! NTLMSSP parsing, NetNTLM hash extraction and offline password verification.
//!
//! Port of ``fnet/features/ntlm.py`` (``ntlm.extract``), ``fnet/features/ntlm_verify.py``
//! and ``fnet/utils/ntlmcrack.py``.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

use base64::Engine;
use fnet_core::context::FeatureContext;
use fnet_core::pcap::hex_to_bytes;
use regex::Regex;

use crate::common::{normalize_hex, tshark_rows};
use crate::crypto_w1e::{hmac_md5, nt_hash, utf16le};

pub const SIGNATURE: &[u8] = b"NTLMSSP\0";
pub const TYPE2: u32 = 2;
pub const TYPE3: u32 = 3;

pub const FIELDS: &[&str] = &[
    "frame.number",
    "tcp.stream",
    "ntlmssp.ntlmauthenticate",
    "ntlmssp.ntlmchallenge",
    "ntlmssp.auth.username",
    "ntlmssp.auth.domain",
    "ntlmssp.auth.hostname",
    "ntlmssp.ntlmserverchallenge",
    "ntlmssp.ntlmv2_response.ntproofstr",
    "ntlmssp.ntlmv2_response",
    "ntlmssp.auth.ntresponse",
    "ntlmssp.auth.lmresponse",
    "ntlmssp.negotiateflags",
    "http.authorization",
    "http.www_authenticate",
];

const IDX_FRAME: usize = 0;
const IDX_STREAM: usize = 1;
const IDX_USERNAME: usize = 4;
const IDX_DOMAIN: usize = 5;
const IDX_HOSTNAME: usize = 6;
const IDX_SERVER_CHALLENGE: usize = 7;
const IDX_NTPROOF: usize = 8;
const IDX_NTRESPONSE: usize = 10;
const IDX_NEGOTIATE_FLAGS: usize = 12;

#[derive(Debug, Clone, Default)]
pub struct NtlmEvent {
    pub frame: String,
    pub stream: String,
    pub msg_type: u32,
    pub raw: Vec<u8>,
    pub source: String,
    pub item: Vec<String>,
    pub challenge: Vec<u8>,
    pub flags: Option<u32>,
    pub lm: Vec<u8>,
    pub nt: Vec<u8>,
    pub domain: String,
    pub user: String,
    pub workstation: String,
    pub session_key: Vec<u8>,
    pub ntproof: Vec<u8>,
}

impl NtlmEvent {
    fn item_field(&self, index: usize) -> &str {
        self.item.get(index).map(String::as_str).unwrap_or("")
    }
}

pub fn decode_utf16(value: &[u8]) -> String {
    crate::crypto_w1e::decode_utf16le_ignore(value)
}

fn find_subslice(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start >= haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| offset + start)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find_subslice(haystack, needle, 0).is_some()
}

fn read_field(msg: &[u8], length_at: usize, offset_at: usize) -> Vec<u8> {
    if length_at + 2 > msg.len() || offset_at + 4 > msg.len() {
        return Vec::new();
    }
    let length = u16::from_le_bytes([msg[length_at], msg[length_at + 1]]) as usize;
    let offset =
        u32::from_le_bytes([msg[offset_at], msg[offset_at + 1], msg[offset_at + 2], msg[offset_at + 3]])
            as usize;
    if length == 0 || offset == 0 || offset.saturating_add(length) > msg.len() {
        return Vec::new();
    }
    msg[offset..offset + length].to_vec()
}

pub fn parse_type2(msg: &[u8]) -> (Vec<u8>, u32) {
    let challenge = if msg.len() >= 32 {
        msg[24..32].to_vec()
    } else {
        Vec::new()
    };
    let flags = if msg.len() >= 24 {
        u32::from_le_bytes([msg[20], msg[21], msg[22], msg[23]])
    } else {
        0
    };
    (challenge, flags)
}

#[derive(Debug, Clone, Default)]
pub struct Type3 {
    pub lm: Vec<u8>,
    pub nt: Vec<u8>,
    pub domain: String,
    pub user: String,
    pub workstation: String,
    pub session_key: Vec<u8>,
    pub flags: u32,
}

pub fn parse_type3(msg: &[u8]) -> Option<Type3> {
    if msg.len() < 64 {
        return None;
    }
    let flags = u32::from_le_bytes([msg[60], msg[61], msg[62], msg[63]]);
    Some(Type3 {
        lm: read_field(msg, 12, 16),
        nt: read_field(msg, 20, 24),
        domain: decode_utf16(&read_field(msg, 28, 32)),
        user: decode_utf16(&read_field(msg, 36, 40)),
        workstation: decode_utf16(&read_field(msg, 44, 48)),
        session_key: read_field(msg, 52, 56),
        flags,
    })
}

fn base64_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/=]{20,}").unwrap())
}

fn hex_colon_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)[0-9a-f]{2}:").unwrap())
}

pub fn b64_loose(value: &str) -> Option<Vec<u8>> {
    let cleaned: String = value.chars().filter(|ch| !ch.is_whitespace()).collect();
    let mut padded = cleaned;
    let remainder = padded.len() % 4;
    if remainder != 0 {
        padded.extend(std::iter::repeat('=').take(4 - remainder));
    }
    base64::engine::general_purpose::STANDARD.decode(padded).ok()
}

/// Find NTLMSSP messages inside a hex/base64 tshark field.
pub fn extract_messages(raw: &str) -> Vec<Vec<u8>> {
    let mut messages = Vec::new();
    if raw.is_empty() {
        return messages;
    }
    let mut data = if hex_colon_re().is_match(raw) {
        hex_to_bytes(raw)
    } else {
        Vec::new()
    };
    if data.is_empty() || !contains(&data, SIGNATURE) {
        for matched in base64_re().find_iter(raw) {
            if let Some(decoded) = b64_loose(matched.as_str()) {
                if contains(&decoded, SIGNATURE) {
                    data = decoded;
                    break;
                }
            }
        }
    }
    let mut pos = find_subslice(&data, SIGNATURE, 0);
    while let Some(start) = pos {
        let mut message = data[start..].to_vec();
        if message.len() >= 12 {
            let msg_type =
                u32::from_le_bytes([message[8], message[9], message[10], message[11]]);
            if msg_type == TYPE3 && message.len() >= 64 {
                let pairs = [(12usize, 16usize), (20, 24), (28, 32), (36, 40), (44, 48), (52, 56)];
                let mut ends: Vec<usize> = Vec::new();
                for (length_at, offset_at) in pairs {
                    if length_at + 2 <= message.len() && offset_at + 4 <= message.len() {
                        let length = u16::from_le_bytes([
                            message[length_at],
                            message[length_at + 1],
                        ]) as usize;
                        let offset = u32::from_le_bytes([
                            message[offset_at],
                            message[offset_at + 1],
                            message[offset_at + 2],
                            message[offset_at + 3],
                        ]) as usize;
                        if offset != 0 && length != 0 {
                            ends.push(offset.saturating_add(length));
                        }
                    }
                }
                if let Some(&max_end) = ends.iter().max() {
                    if max_end < message.len() {
                        message.truncate(max_end);
                    }
                }
            }
        }
        messages.push(message);
        pos = find_subslice(&data, SIGNATURE, start + 8);
    }
    messages
}

fn to_int(value: &str) -> u32 {
    let text = value.trim().split(',').next().unwrap_or("").trim();
    if text.is_empty() {
        return 0;
    }
    if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(rest, 16).unwrap_or(0) as u32
    } else {
        text.parse::<u64>().unwrap_or(0) as u32
    }
}

fn decode_hex_field(value: &str) -> Vec<u8> {
    let cleaned = normalize_hex(value);
    if cleaned.is_empty() || cleaned.len() % 2 != 0 {
        return Vec::new();
    }
    hex::decode(cleaned).unwrap_or_default()
}

pub fn collect(ctx: &FeatureContext) -> Vec<NtlmEvent> {
    let field_list: Vec<String> = FIELDS.iter().map(|field| field.to_string()).collect();
    let rows = tshark_rows(
        ctx,
        &field_list,
        "ntlmssp or http.authorization or smb2",
        200_000,
        None,
    );
    let mut events: Vec<NtlmEvent> = Vec::new();
    for raw in rows {
        let mut item: Vec<String> = Vec::with_capacity(FIELDS.len());
        for index in 0..FIELDS.len() {
            item.push(raw.get(index).cloned().unwrap_or_default());
        }
        let stream = item[IDX_STREAM].clone();
        let frame = item[IDX_FRAME].clone();
        for column in [2usize, 3, 13, 14] {
            for message in extract_messages(&item[column]) {
                if message.len() < 12 {
                    continue;
                }
                let msg_type =
                    u32::from_le_bytes([message[8], message[9], message[10], message[11]]);
                let mut event = NtlmEvent {
                    frame: frame.clone(),
                    stream: stream.clone(),
                    msg_type,
                    raw: message.clone(),
                    source: FIELDS[column].to_string(),
                    item: item.clone(),
                    ..Default::default()
                };
                if msg_type == TYPE2 {
                    let (challenge, flags) = parse_type2(&message);
                    event.challenge = challenge;
                    event.flags = Some(flags);
                } else if msg_type == TYPE3 {
                    if let Some(parsed) = parse_type3(&message) {
                        event.lm = parsed.lm;
                        event.nt = parsed.nt;
                        event.domain = parsed.domain;
                        event.user = parsed.user;
                        event.workstation = parsed.workstation;
                        event.session_key = parsed.session_key;
                        event.flags = Some(parsed.flags);
                    }
                }
                events.push(event);
            }
        }
        let challenge = normalize_hex(&item[IDX_SERVER_CHALLENGE]);
        let ntproof = normalize_hex(&item[IDX_NTPROOF]);
        let ntresponse = normalize_hex(&item[IDX_NTRESPONSE]);
        let username = item[IDX_USERNAME].clone();
        if !challenge.is_empty() && username.is_empty() {
            events.push(NtlmEvent {
                frame: frame.clone(),
                stream: stream.clone(),
                msg_type: TYPE2,
                challenge: decode_hex_field(&challenge),
                source: "structured".to_string(),
                item: item.clone(),
                ..Default::default()
            });
        }
        if (!challenge.is_empty() || !ntproof.is_empty()) && !username.is_empty() {
            events.push(NtlmEvent {
                frame: frame.clone(),
                stream: stream.clone(),
                msg_type: TYPE3,
                user: username,
                domain: item[IDX_DOMAIN].clone(),
                challenge: if challenge.is_empty() {
                    Vec::new()
                } else {
                    decode_hex_field(&challenge)
                },
                ntproof: if ntproof.is_empty() {
                    Vec::new()
                } else {
                    decode_hex_field(&ntproof)
                },
                nt: if ntresponse.is_empty() {
                    Vec::new()
                } else {
                    decode_hex_field(&ntresponse)
                },
                source: "structured".to_string(),
                item: item.clone(),
                ..Default::default()
            });
        }
    }
    events.sort_by_key(|event| event.frame.trim().parse::<i64>().unwrap_or(0));
    events
}

fn hex_string(data: &[u8]) -> String {
    hex::encode(data)
}

pub fn extract(ctx: &mut FeatureContext) {
    let events = collect(ctx);
    if events.is_empty() {
        ctx.report("没有发现 NTLMSSP 认证流量", "warn");
        return;
    }

    let mut challenge_by_stream: HashMap<String, Vec<u8>> = HashMap::new();
    let mut reported_challenges: HashSet<(String, String)> = HashSet::new();
    let mut hashes: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut users: HashSet<String> = HashSet::new();

    for event in &events {
        if ctx.check_cancel().is_err() {
            return;
        }
        let stream = event.stream.clone();
        if event.msg_type == TYPE2 {
            if !event.challenge.is_empty() {
                challenge_by_stream.insert(stream.clone(), event.challenge.clone());
                let key = (stream.clone(), hex_string(&event.challenge));
                if reported_challenges.insert(key) {
                    ctx.report(
                        &format!(
                            "帧 {} NTLM CHALLENGE: {}",
                            event.frame,
                            hex_string(&event.challenge)
                        ),
                        "info",
                    );
                }
            }
            continue;
        }
        if event.msg_type != TYPE3 {
            continue;
        }
        let user = if !event.user.is_empty() {
            event.user.clone()
        } else {
            event.item_field(IDX_USERNAME).to_string()
        };
        let domain = if !event.domain.is_empty() {
            event.domain.clone()
        } else {
            event.item_field(IDX_DOMAIN).to_string()
        };
        let host = event.item_field(IDX_HOSTNAME).to_string();
        let challenge = if !event.challenge.is_empty() {
            event.challenge.clone()
        } else if let Some(found) = challenge_by_stream.get(&stream) {
            found.clone()
        } else {
            decode_hex_field(event.item_field(IDX_SERVER_CHALLENGE))
        };
        let nt = if !event.nt.is_empty() {
            event.nt.clone()
        } else {
            decode_hex_field(event.item_field(IDX_NTRESPONSE))
        };
        let lm = event.lm.clone();
        let ntproof = if !event.ntproof.is_empty() {
            event.ntproof.clone()
        } else {
            decode_hex_field(event.item_field(IDX_NTPROOF))
        };
        let identity = format!("{domain}\\{user}");
        users.insert(identity.clone());
        ctx.report(
            &format!("===== 帧 {} NTLM AUTHENTICATE =====", event.frame),
            "good",
        );
        ctx.report(
            &format!(
                "账号: {}  主机: {}",
                if identity.is_empty() { "(空)" } else { &identity },
                if host.is_empty() { "-" } else { &host }
            ),
            "good",
        );
        if !event.workstation.is_empty() {
            ctx.report(&format!("工作站: {}", event.workstation), "info");
        }

        let mut line = String::new();
        if nt.len() > 24 || !ntproof.is_empty() {
            let proof: Vec<u8> = if !ntproof.is_empty() {
                ntproof.clone()
            } else {
                nt[..nt.len().min(16)].to_vec()
            };
            let blob: Vec<u8> = if nt.len() > 16 {
                nt[16..].to_vec()
            } else {
                Vec::new()
            };
            if !challenge.is_empty() && !proof.is_empty() && !blob.is_empty() {
                line = format!(
                    "{user}::{domain}:{}:{}:{}",
                    hex_string(&challenge),
                    hex_string(&proof),
                    hex_string(&blob)
                );
                ctx.report("NetNTLMv2 (hashcat -m 5600):", "good");
                ctx.report(&line, "good");
            }
        } else if !nt.is_empty() && !challenge.is_empty() {
            line = format!(
                "{user}::{domain}:{}:{}:{}",
                hex_string(&lm),
                hex_string(&nt),
                hex_string(&challenge)
            );
            ctx.report("NetNTLMv1 (hashcat -m 5500):", "good");
            ctx.report(&line, "good");
        }
        if !line.is_empty() && seen.insert(line.clone()) {
            hashes.push(line.clone());
            let is_v2 = nt.len() > 24 || !ntproof.is_empty();
            let mut extra = BTreeMap::new();
            extra.insert("protocol".into(), "ntlm".into());
            extra.insert("account".into(), identity.clone());
            extra.insert("domain".into(), domain.clone());
            extra.insert("hash".into(), line.clone());
            extra.insert("mode".into(), if is_v2 { "5600" } else { "5500" }.into());
            ctx.add_finding(
                "hash",
                &format!("{identity} {}", if is_v2 { "NetNTLMv2" } else { "NetNTLMv1" }),
                &event.frame,
                &line,
                "good",
                Some(extra),
            );
        }

        let mut flags = event.flags.unwrap_or(0);
        if flags == 0 {
            flags = to_int(event.item_field(IDX_NEGOTIATE_FLAGS));
        }
        if flags != 0 {
            ctx.report(&format!("协商标志: 0x{flags:08x}"), "info");
        }
        if !event.session_key.is_empty() {
            ctx.report("加密会话密钥存在（WinRM/RDP 解密可用）", "info");
        }
    }

    ctx.report(
        &format!("共识别 {} 个账号，{} 条哈希", users.len(), hashes.len()),
        "good",
    );
    if !hashes.is_empty() {
        let text = format!("{}\n", hashes.join("\n"));
        let _ = ctx.write_output("ntlm_hashes.txt", text.as_bytes());
        ctx.report("可直接用于 hashcat：", "info");
        ctx.report("  NetNTLMv2: hashcat -m 5600 ntlm_hashes.txt wordlist.txt", "info");
        ctx.report("  NetNTLMv1: hashcat -m 5500 ntlm_hashes.txt wordlist.txt", "info");
    }
    ctx.set_progress(100);
}

// ---------------------------------------------------------------------------
// ntlm_verify.verify
// ---------------------------------------------------------------------------
const DEFAULT_CANDIDATES: &[(&str, &[&str])] = &[(
    "examples",
    &["Password123", "admin", "password", "123456", "alice"],
)];

fn param_string(ctx: &FeatureContext, name: &str, default: &str) -> String {
    let text = match ctx.param(name) {
        Some(value) if crate::pyutil::py_truthy(value) => crate::pyutil::py_str_value(value),
        Some(_) => String::new(),
        None => default.to_string(),
    };
    text.trim().to_string()
}

fn parse_bool_param(ctx: &FeatureContext, name: &str) -> bool {
    matches!(
        param_string(ctx, name, "0").to_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn split_candidates(value: &str) -> Vec<String> {
    value
        .replace(',', ";")
        .split(';')
        .map(|part| part.trim().to_string())
        .filter(|part| !part.is_empty())
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct VerifyTarget {
    pub frame: String,
    pub user: String,
    pub domain: String,
    pub challenge: Vec<u8>,
    pub proof: Vec<u8>,
    pub blob: Vec<u8>,
    pub nt: Vec<u8>,
    pub identity: String,
}

pub fn verify(ctx: &mut FeatureContext) {
    let events = collect(ctx);
    if events.is_empty() {
        ctx.report("没有发现 NTLMSSP 认证流量，跳过密码验证", "warn");
        return;
    }

    let explicit_password = param_string(ctx, "password", "");
    let candidates_text = param_string(ctx, "password_candidates", "");
    let do_bruteforce = parse_bool_param(ctx, "bruteforce");

    let mut challenge_by_stream: HashMap<String, Vec<u8>> = HashMap::new();
    let mut targets: Vec<VerifyTarget> = Vec::new();
    for event in &events {
        if ctx.check_cancel().is_err() {
            return;
        }
        let stream = event.stream.clone();
        if event.msg_type == TYPE2 {
            if !event.challenge.is_empty() {
                challenge_by_stream.insert(stream, event.challenge.clone());
            }
            continue;
        }
        if event.msg_type != TYPE3 {
            continue;
        }
        let user = if !event.user.is_empty() {
            event.user.clone()
        } else {
            event.item_field(IDX_USERNAME).to_string()
        };
        let domain = if !event.domain.is_empty() {
            event.domain.clone()
        } else {
            event.item_field(IDX_DOMAIN).to_string()
        };
        let challenge = if !event.challenge.is_empty() {
            event.challenge.clone()
        } else {
            challenge_by_stream.get(&stream).cloned().unwrap_or_default()
        };
        let nt = event.nt.clone();
        let ntproof = event.ntproof.clone();
        if !user.is_empty()
            && !challenge.is_empty()
            && (nt.len() > 24 || !ntproof.is_empty())
        {
            let proof: Vec<u8> = if !ntproof.is_empty() {
                ntproof
            } else {
                nt[..nt.len().min(16)].to_vec()
            };
            let blob: Vec<u8> = if nt.len() > 16 {
                nt[16..].to_vec()
            } else {
                Vec::new()
            };
            if !proof.is_empty() && !blob.is_empty() {
                targets.push(VerifyTarget {
                    frame: event.frame.clone(),
                    identity: format!("{domain}\\{user}"),
                    user,
                    domain,
                    challenge,
                    proof,
                    blob,
                    nt,
                });
            }
        }
    }
    if targets.is_empty() {
        ctx.report("未找到同时含 challenge 与 nt_response 的 NTLMv2 账号", "warn");
        return;
    }
    ctx.report(
        &format!("找到 {} 个可验证的 NetNTLMv2 账号", targets.len()),
        "info",
    );

    let mut candidates: Vec<String> = Vec::new();
    if !explicit_password.is_empty() {
        candidates.push(explicit_password.clone());
    }
    if !candidates_text.is_empty() {
        for token in split_candidates(&candidates_text) {
            if let Some((_, words)) = DEFAULT_CANDIDATES.iter().find(|(name, _)| *name == token) {
                candidates.extend(words.iter().map(|word| word.to_string()));
            } else {
                candidates.push(token);
            }
        }
    }
    if do_bruteforce {
        let generated = generate_candidates(
            6,
            Some(6),
            "ascii_letters+digits",
            Some(200_000),
            &|| !ctx.cancelled(),
        );
        candidates.extend(generated);
    }

    let mut resolved: Vec<(VerifyTarget, Option<String>)> = Vec::new();
    for target in targets {
        let mut found: Option<String> = None;
        let mut nt_response = target.proof.clone();
        nt_response.extend_from_slice(&target.blob);
        if !candidates.is_empty() {
            found = brute_force_ntlmv2(
                &target.challenge,
                &nt_response,
                &target.user,
                &target.domain,
                Some(&candidates),
                None,
                500_000,
                &|| !ctx.cancelled(),
            );
        } else if !explicit_password.is_empty() {
            if verify_password(
                &explicit_password,
                &target.challenge,
                &nt_response,
                &target.user,
                Some(target.domain.as_str()),
                None,
            ) {
                found = Some(explicit_password.clone());
            }
        }

        if let Some(password) = &found {
            ctx.report(
                &format!(
                    "帧 {} 账号 {} 命中密码: {}",
                    target.frame, target.identity, password
                ),
                "good",
            );
            let mut extra = BTreeMap::new();
            extra.insert("kind".into(), "ntlm-password".into());
            extra.insert("account".into(), target.identity.clone());
            extra.insert("user".into(), target.user.clone());
            extra.insert("domain".into(), target.domain.clone());
            extra.insert("password".into(), password.clone());
            ctx.add_finding(
                "credential",
                &format!("NTLM 密码 {}=>{}", target.user, password),
                &target.frame,
                &format!("{} 的 NetNTLMv2 密码验证命中", target.identity),
                "good",
                Some(extra),
            );
        } else {
            ctx.report(
                &format!(
                    "帧 {} 账号 {} 未命中，可改用 hashcat -m 5600（NetNTLMv2）/ -m 5500（NetNTLMv1）",
                    target.frame, target.identity
                ),
                "warn",
            );
        }
        resolved.push((target, found));
    }

    let hits: Vec<&(VerifyTarget, Option<String>)> =
        resolved.iter().filter(|item| item.1.is_some()).collect();
    if !hits.is_empty() {
        let lines: Vec<String> = hits
            .iter()
            .map(|(target, found)| {
                format!("{}    {}", target.identity, found.as_deref().unwrap_or(""))
            })
            .collect();
        let text = format!("{}\n", lines.join("\n"));
        let _ = ctx.write_output("ntlm_passwords.txt", text.as_bytes());
    }
    ctx.report(
        &format!(
            "验证完成：{}/{} 个账号命中密码",
            hits.len(),
            resolved.len()
        ),
        "info",
    );
    ctx.set_progress(100);
}

// ---------------------------------------------------------------------------
// ntlmcrack
// ---------------------------------------------------------------------------
pub fn normalize_account(user: &str) -> String {
    let mut value = user;
    if let Some((_, rest)) = value.rsplit_once('\\') {
        value = rest;
    }
    if let Some((head, _)) = value.split_once('@') {
        value = head;
    }
    value.trim().to_uppercase()
}

pub fn nt_hash_from_hex(value: &str) -> Vec<u8> {
    let cleaned: String = value
        .trim()
        .chars()
        .filter(|ch| ch.is_ascii_hexdigit())
        .collect();
    if cleaned.len() != 32 {
        return Vec::new();
    }
    hex::decode(cleaned).unwrap_or_default()
}

pub fn verify_ntlmv2(
    nt_hash: &[u8],
    challenge: &[u8],
    nt_response: &[u8],
    user: &str,
    domain: Option<&str>,
) -> bool {
    if nt_hash.len() != 16 || nt_response.len() <= 24 || challenge.len() != 8 {
        return false;
    }
    let proof = &nt_response[..16];
    let blob = &nt_response[16..];
    let mut identity = utf16le(&normalize_account(user));
    identity.extend_from_slice(&utf16le(&domain.unwrap_or("").trim().to_uppercase()));
    let response_key = hmac_md5(nt_hash, &identity);
    let mut data = challenge.to_vec();
    data.extend_from_slice(blob);
    let expected = hmac_md5(&response_key, &data);
    expected == proof
}

pub fn verify_password(
    password: &str,
    challenge: &[u8],
    nt_response: &[u8],
    user: &str,
    domain: Option<&str>,
    hash: Option<&[u8]>,
) -> bool {
    let owned;
    let nt_hash: &[u8] = match hash {
        Some(value) => value,
        None => {
            owned = nt_hash(password);
            &owned
        }
    };
    verify_ntlmv2(nt_hash, challenge, nt_response, user, domain)
}

fn resolve_alphabet(alphabet: &str) -> Vec<char> {
    const ASCII_LETTERS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const ASCII_LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
    const ASCII_UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const DIGITS: &str = "0123456789";
    const HEXDIGITS: &str = "0123456789abcdefABCDEF";
    const PUNCTUATION: &str = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
    let name = alphabet.trim();
    if name.is_empty() {
        return format!("{ASCII_LETTERS}{DIGITS}").chars().collect();
    }
    let lookup = |part: &str| -> Option<&'static str> {
        match part {
            "ascii_letters" | "letters" => Some(ASCII_LETTERS),
            "ascii_lowercase" | "lower" => Some(ASCII_LOWER),
            "ascii_uppercase" | "upper" => Some(ASCII_UPPER),
            "digits" => Some(DIGITS),
            "hexdigits" => Some(HEXDIGITS),
            "punctuation" => Some(PUNCTUATION),
            _ => None,
        }
    };
    if let Some(value) = lookup(name) {
        return value.chars().collect();
    }
    let mut combined = String::new();
    for part in name.split('+') {
        let piece = part.trim();
        if let Some(value) = lookup(piece) {
            combined.push_str(value);
        } else {
            combined.push_str(piece);
        }
    }
    if combined.is_empty() {
        format!("{ASCII_LETTERS}{DIGITS}").chars().collect()
    } else {
        combined.chars().collect()
    }
}

pub fn generate_candidates(
    min_len: i64,
    max_len: Option<i64>,
    alphabet: &str,
    max_count: Option<usize>,
    cancel: &dyn Fn() -> bool,
) -> Vec<String> {
    let max_len = max_len.unwrap_or(min_len);
    let lo = min_len.max(1);
    let hi = max_len.max(lo);
    let chars = resolve_alphabet(alphabet);
    if chars.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut count: usize = 0;
    for length in lo..=hi {
        let length = length as usize;
        let mut indices = vec![0usize; length];
        loop {
            count += 1;
            let keep_going = std::panic::catch_unwind(std::panic::AssertUnwindSafe(cancel))
                .unwrap_or(false);
            if !keep_going {
                return out;
            }
            if let Some(limit) = max_count {
                if count > limit {
                    return out;
                }
            }
            let candidate: String = indices.iter().map(|index| chars[*index]).collect();
            out.push(candidate);
            // increment mixed-radix counter
            let mut position = length;
            let mut overflow = true;
            while position > 0 {
                position -= 1;
                indices[position] += 1;
                if indices[position] < chars.len() {
                    overflow = false;
                    break;
                }
                indices[position] = 0;
            }
            if overflow {
                break;
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub fn brute_force_ntlmv2(
    challenge: &[u8],
    nt_response: &[u8],
    user: &str,
    domain: &str,
    candidates: Option<&[String]>,
    nt_hash: Option<&[u8]>,
    max_attempts: usize,
    cancel: &dyn Fn() -> bool,
) -> Option<String> {
    let candidates = candidates?;
    if candidates.is_empty() {
        return None;
    }
    let mut attempts = 0usize;
    for candidate in candidates {
        if attempts >= max_attempts {
            break;
        }
        let should_stop = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(cancel)) {
            Ok(keep_going) => !keep_going,
            Err(_) => true,
        };
        if should_stop {
            break;
        }
        attempts += 1;
        if verify_password(
            candidate,
            challenge,
            nt_response,
            user,
            Some(domain),
            nt_hash,
        ) {
            return Some(candidate.clone());
        }
    }
    None
}

/// Kept for API parity with ``ntlmcrack.verify_ntlmv1`` (always false).
pub fn verify_ntlmv1(_nt_hash: &[u8], _challenge: &[u8], _nt_response: &[u8]) -> bool {
    false
}

pub fn nt_hash_from_password(password: &str) -> [u8; 16] {
    nt_hash(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_type3(user: &str, domain: &str, nt: &[u8], lm: &[u8]) -> Vec<u8> {
        let mut msg = vec![0u8; 64];
        msg[..8].copy_from_slice(SIGNATURE);
        msg[8..12].copy_from_slice(&3u32.to_le_bytes());
        let domain_bytes = utf16le(domain);
        let user_bytes = utf16le(user);
        let mut offset = 64usize;
        let mut write = |msg: &mut Vec<u8>, data: &[u8]| -> (u16, u32) {
            let len = data.len() as u16;
            let off = offset as u32;
            msg.extend_from_slice(data);
            offset += data.len();
            (len, off)
        };
        let (lm_len, lm_off) = write(&mut msg, lm);
        msg[12..14].copy_from_slice(&lm_len.to_le_bytes());
        msg[16..20].copy_from_slice(&lm_off.to_le_bytes());
        let (nt_len, nt_off) = write(&mut msg, nt);
        msg[20..22].copy_from_slice(&nt_len.to_le_bytes());
        msg[24..28].copy_from_slice(&nt_off.to_le_bytes());
        let (dom_len, dom_off) = write(&mut msg, &domain_bytes);
        msg[28..30].copy_from_slice(&dom_len.to_le_bytes());
        msg[32..36].copy_from_slice(&dom_off.to_le_bytes());
        let (user_len, user_off) = write(&mut msg, &user_bytes);
        msg[36..38].copy_from_slice(&user_len.to_le_bytes());
        msg[40..44].copy_from_slice(&user_off.to_le_bytes());
        msg
    }

    #[test]
    fn parses_type2_and_type3() {
        let mut t2 = vec![0u8; 32];
        t2[..8].copy_from_slice(SIGNATURE);
        t2[8..12].copy_from_slice(&2u32.to_le_bytes());
        t2[20..24].copy_from_slice(&0x8205u32.to_le_bytes());
        t2[24..32].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        let (challenge, flags) = parse_type2(&t2);
        assert_eq!(challenge, vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        assert_eq!(flags, 0x8205);

        let nt = [0xaa; 40];
        let lm = [0xbb; 24];
        let msg = build_type3("vuser", "CORP", &nt, &lm);
        let parsed = parse_type3(&msg).unwrap();
        assert_eq!(parsed.user, "vuser");
        assert_eq!(parsed.domain, "CORP");
        assert_eq!(parsed.nt, nt);
        assert_eq!(parsed.lm, lm);
        assert!(parse_type3(b"NTLMSSP\0short").is_none());
    }

    #[test]
    fn extracts_base64_messages() {
        let nt = [0xaa; 40];
        let msg = build_type3("alice", "CTF", &nt, &[]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(&msg);
        let messages = extract_messages(&encoded);
        assert_eq!(messages.len(), 1);
        assert!(messages[0].starts_with(SIGNATURE));
        assert_eq!(messages[0].len(), msg.len());
        assert!(extract_messages("Basic dXNlcjpwYXNz").is_empty());
    }

    #[test]
    fn ntlmv2_verification_vector() {
        let user = "alice";
        let domain = "LAB";
        let password = "Password123";
        let challenge = hex::decode("0123456789abcdef").unwrap();
        let mut blob = vec![0u8; 8];
        blob.extend_from_slice(&[0, 0, 0, 0]);
        blob.extend_from_slice(&hex::decode("0000000000000001").unwrap());
        blob.extend_from_slice(&hex::decode("1122334455667788").unwrap());
        blob.extend_from_slice(&[0u8; 8]);
        let hash = nt_hash(password);
        let mut identity = utf16le(&normalize_account(user));
        identity.extend_from_slice(&utf16le(domain));
        let response_key = hmac_md5(&hash, &identity);
        let mut data = challenge.clone();
        data.extend_from_slice(&blob);
        let proof = hmac_md5(&response_key, &data);
        let mut response = proof;
        response.extend_from_slice(&blob);
        assert!(verify_ntlmv2(&hash, &challenge, &response, user, Some(domain)));
        assert!(verify_ntlmv2(
            &hash,
            &challenge,
            &response,
            "LAB\\alice",
            Some(domain)
        ));
        assert!(!verify_password(
            "WrongPass",
            &challenge,
            &response,
            user,
            Some(domain),
            None
        ));
        assert_eq!(normalize_account("LAB\\alice"), "ALICE");
        assert_eq!(normalize_account("alice@corp"), "ALICE");
        assert_eq!(nt_hash_from_hex("xyz").len(), 0);
    }

    #[test]
    fn candidate_generation() {
        let all = generate_candidates(1, Some(1), "ab", None, &|| true);
        assert_eq!(all, vec!["a", "b"]);
        let limited = generate_candidates(1, Some(2), "a", Some(3), &|| true);
        assert_eq!(limited, vec!["a", "aa"]);
    }

    #[test]
    fn param_string_matches_python_truthiness() {
        use fnet_core::config::Config;
        use fnet_core::context::CancelToken;
        use fnet_core::logger::JobLog;
        use serde_json::{json, Map};
        use std::sync::Arc;

        let make = |params: Map<String, serde_json::Value>| -> FeatureContext {
            let config = Arc::new(Config::new(Some(
                std::env::temp_dir().join("fnet-b4-test-config.ini"),
            )));
            let log = Arc::new(JobLog::new("test", 100));
            FeatureContext::new(
                config,
                log,
                None,
                String::new(),
                params,
                None,
                CancelToken::new(),
                std::env::temp_dir(),
                "pcap".into(),
            )
        };
        let mut params = Map::new();
        params.insert("missing".into(), json!(" fallback "));
        params.insert("false_flag".into(), json!(false));
        params.insert("zero".into(), json!(0));
        params.insert("true_flag".into(), json!(true));
        params.insert("number".into(), json!(42));
        params.insert("nothing".into(), json!(null));
        params.insert("empty_list".into(), json!([]));
        params.insert("list".into(), json!([1, "a"]));
        params.insert("empty_map".into(), json!({}));
        params.insert("map".into(), json!({"a": 1}));
        params.insert("text".into(), json!("  secret  "));
        let ctx = make(params);
        assert_eq!(param_string(&ctx, "missing", "default"), "fallback");
        assert_eq!(param_string(&ctx, "absent", " 0 "), "0");
        assert_eq!(param_string(&ctx, "false_flag", ""), "");
        assert_eq!(param_string(&ctx, "zero", ""), "");
        assert_eq!(param_string(&ctx, "true_flag", ""), "True");
        assert_eq!(param_string(&ctx, "number", ""), "42");
        assert_eq!(param_string(&ctx, "nothing", ""), "");
        assert_eq!(param_string(&ctx, "empty_list", ""), "");
        assert_eq!(param_string(&ctx, "list", ""), "[1, 'a']");
        assert_eq!(param_string(&ctx, "empty_map", ""), "");
        assert_eq!(param_string(&ctx, "map", ""), "{'a': 1}");
        assert_eq!(param_string(&ctx, "text", ""), "secret");
        assert!(!parse_bool_param(&ctx, "false_flag"));
        assert!(parse_bool_param(&ctx, "true_flag"));
        assert!(!parse_bool_param(&ctx, "missing"));
    }
}
