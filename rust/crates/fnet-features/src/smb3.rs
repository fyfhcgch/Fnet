//! SMB3 transform decryption (SMB 3.0 / 3.0.2 / 3.1.1).
//!
//! Port of ``fnet/smb3.py``.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use fnet_core::pcap::payload_text_bytes;

use crate::crypto_w1e::{
    aes_gcm_decrypt, ccm_decrypt, hmac_md5, hmac_sha256, md4, rc4, sha512, utf16le,
};
use crate::proto_smb::{
    dialect_name, file_id_key, is_pipe, parse_messages, parse_packet, safe_name, FileKey,
    Smb2Message,
};
use crate::streams::{reassemble_rows, STREAM_FIELDS};

pub const MAX_TRANSFORMS: usize = 4000;
pub const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;
pub const CIPHERS: &[&str] = &["AES-GCM", "AES-CCM"];
pub const KDF_LABELS: &[&str] = &["SMBC2SCipherKey", "SMBS2CCipherKey"];
pub const KEYS_FILE_NAME: &str = "smb3_keys.txt";
pub const KEYS_COLUMNS: &[&str] = &[
    "stream",
    "session_id",
    "cipher",
    "key_source",
    "session_key",
    "cipher_key",
    "user",
    "domain",
];

#[derive(Debug, Clone, Default)]
pub struct Smb3Session {
    pub stream: String,
    pub client: String,
    pub server: String,
    pub user: String,
    pub domain: String,
    pub workstation: String,
    pub session_id: String,
    pub dialect: String,
    pub cipher: String,
    pub preauth: String,
    pub preauth_frames: Vec<String>,
    pub session_key: String,
    pub nt_session_key: String,
    pub key_source: String,
    pub decrypted: usize,
}

#[derive(Debug, Clone, Default)]
pub struct KeyRecord {
    pub stream: String,
    pub session_id: String,
    pub cipher: String,
    pub key_source: String,
    pub session_key: String,
    pub cipher_key: String,
    pub user: String,
    pub domain: String,
    pub decrypted: usize,
}

#[derive(Debug, Clone, Default)]
pub struct WrittenFile {
    pub name: String,
    pub size: usize,
}

#[derive(Debug, Clone, Default)]
pub struct DecryptResult {
    pub ok: bool,
    pub text: String,
    pub log: Vec<String>,
    pub sessions: Vec<Smb3Session>,
    pub keys: Vec<KeyRecord>,
    pub files: Vec<WrittenFile>,
    pub flags: Vec<String>,
    pub decrypted: usize,
    pub error: String,
}

#[derive(Debug, Clone)]
pub struct DecryptedMessage {
    pub frame: String,
    pub stream: String,
    pub direction: String,
    pub cipher: String,
    pub message: Smb2Message,
}

pub fn nt_hash_from_password(password: &str) -> Vec<u8> {
    md4(&utf16le(password)).to_vec()
}

pub fn nt_hash_from_hex(text: &str) -> Option<Vec<u8>> {
    let cleaned: String = text
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != ':' && *ch != '-')
        .collect();
    if cleaned.len() != 32 || !cleaned.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    hex::decode(cleaned).ok()
}

pub fn kdf(key: &[u8], label: &str, context: &[u8], length: usize) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&1u32.to_be_bytes());
    data.extend_from_slice(label.as_bytes());
    data.push(0);
    data.push(0);
    data.extend_from_slice(context);
    data.extend_from_slice(&((length * 8) as u32).to_be_bytes());
    let digest = hmac_sha256(key, &data);
    digest[..length.min(digest.len())].to_vec()
}

pub fn session_key_candidates(
    auth: &crate::proto_smb::NtlmType3,
    nt_hash: &[u8],
) -> Vec<(String, Vec<u8>)> {
    let user = auth.user.clone();
    let domain = auth.domain.clone();
    let nt_proof = auth.nt_proof.clone();
    if user.is_empty() && domain.is_empty() {
        return Vec::new();
    }
    if nt_proof.is_empty() {
        return Vec::new();
    }
    let identity = utf16le(&(user.to_uppercase() + &domain));
    let response_key = hmac_md5(nt_hash, &identity);
    let session_base = hmac_md5(&response_key, &nt_proof);
    let mut candidates: Vec<(String, Vec<u8>)> = Vec::new();
    let encrypted = auth.session_key.clone();
    if !encrypted.is_empty() {
        let exchange = hmac_md5(&session_base, b"session key exchange");
        candidates.push((
            "ntlmv2+key-exchange".to_string(),
            rc4(&exchange, &encrypted),
        ));
        candidates.push((
            "ntlmv2+no-exchange".to_string(),
            rc4(&session_base, &encrypted),
        ));
    }
    candidates.push(("ntlmv2-base".to_string(), session_base));
    candidates
}

pub fn preauth_candidates(messages: &[(i64, String, String, Smb2Message)]) -> Vec<(Vec<u8>, Vec<String>)> {
    let mut start = None;
    for (index, item) in messages.iter().enumerate() {
        let message = &item.3;
        if message.command == 0 && !message.is_response() && !message.raw.is_empty() {
            start = Some(index);
            break;
        }
    }
    let Some(start) = start else {
        return Vec::new();
    };
    let mut digest = vec![0u8; 64];
    let mut frames: Vec<String> = Vec::new();
    let mut out: Vec<(Vec<u8>, Vec<String>)> = Vec::new();
    for (_sort, frame, _direction, message) in &messages[start..] {
        if (message.command != 0 && message.command != 1) || message.raw.is_empty() {
            continue;
        }
        let mut raw = message.raw.clone();
        if raw.len() >= 64 {
            for byte in &mut raw[48..64] {
                *byte = 0;
            }
        }
        let mut input = digest.clone();
        input.extend_from_slice(&raw);
        digest = sha512(&input).to_vec();
        frames.push(frame.clone());
        out.push((digest.clone(), frames.clone()));
        if message.command == 1
            && message.is_response()
            && message.success()
            && !message.raw.is_empty()
        {
            break;
        }
    }
    out.reverse();
    out
}

pub fn decrypt_transform(
    key: &[u8],
    cipher: &str,
    message: &Smb2Message,
) -> (Vec<u8>, bool) {
    let raw = &message.raw;
    if raw.len() < 52 || !matches!(key.len(), 16 | 24 | 32) {
        return (Vec::new(), false);
    }
    let aad = &raw[20..52];
    let nonce = &raw[20..36];
    let mut data = raw[52..].to_vec();
    data.extend_from_slice(&raw[4..20]);
    if cipher == "AES-GCM" {
        aes_gcm_decrypt(&data, key, &nonce[..12], aad, 16)
    } else {
        ccm_decrypt(key, &nonce[..11], aad, &data, 16)
    }
}

#[derive(Debug, Clone)]
pub struct Scheme {
    pub source: String,
    pub cipher: String,
    pub key: Vec<u8>,
    pub preauth: Vec<u8>,
    pub frames: Vec<String>,
    pub base: Vec<u8>,
}

pub fn cipher_keys(
    session_keys: &[(String, Vec<u8>)],
    preauth_list: &[(Vec<u8>, Vec<String>)],
) -> Vec<Scheme> {
    let mut schemes = Vec::new();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    for (source, session_key) in session_keys {
        for (preauth, frames) in preauth_list {
            for label in KDF_LABELS {
                for size in [16usize, 32] {
                    let key = kdf(session_key, label, preauth, size);
                    if !seen.insert(key.clone()) {
                        continue;
                    }
                    for cipher in CIPHERS {
                        schemes.push(Scheme {
                            source: format!("{source}:{label}:{}", size * 8),
                            cipher: (*cipher).to_string(),
                            key: key.clone(),
                            preauth: preauth.clone(),
                            frames: frames.clone(),
                            base: session_key.clone(),
                        });
                    }
                }
            }
        }
        if session_key.len() == 16 || session_key.len() == 32 {
            for cipher in CIPHERS {
                schemes.push(Scheme {
                    source: format!("{source}:direct"),
                    cipher: (*cipher).to_string(),
                    key: session_key.clone(),
                    preauth: vec![0u8; 64],
                    frames: Vec::new(),
                    base: session_key.clone(),
                });
            }
        }
    }
    schemes
}

fn try_schemes(
    transform: &Smb2Message,
    schemes: &[Scheme],
) -> (Option<Scheme>, Vec<u8>) {
    for scheme in schemes {
        let (plain, ok) = decrypt_transform(&scheme.key, &scheme.cipher, transform);
        if ok {
            return (Some(scheme.clone()), plain);
        }
    }
    (None, Vec::new())
}

fn frame_number(frame: &str) -> i64 {
    frame.trim().parse::<i64>().unwrap_or(1_000_000_000)
}

fn stream_messages(
    group: &[&crate::streams::StreamData],
) -> Vec<(i64, String, String, Smb2Message)> {
    let mut combined = Vec::new();
    for stream in group {
        let direction = stream.direction();
        for message in parse_messages(&stream.data) {
            let frame = stream.frame_at(message.offset);
            combined.push((frame_number(&frame), frame, direction.clone(), message));
        }
    }
    combined.sort_by_key(|item| item.0);
    combined
}

fn dialect_of(messages: &[(i64, String, String, Smb2Message)]) -> u16 {
    let mut responses: Vec<u16> = messages
        .iter()
        .filter(|item| {
            item.3.command == 0
                && item.3.is_response()
                && item.3.dialect != 0
                && dialect_name(item.3.dialect).is_some()
        })
        .map(|item| item.3.dialect)
        .collect();
    if !responses.is_empty() {
        responses.sort_unstable();
        return *responses.last().unwrap();
    }
    for (_sort, _frame, _direction, message) in messages {
        if message.command == 0 && !message.dialects.is_empty() {
            return *message.dialects.iter().max().unwrap();
        }
    }
    0
}

fn find_type3(messages: &[(i64, String, String, Smb2Message)]) -> Option<crate::proto_smb::NtlmType3> {
    for (_sort, _frame, _direction, message) in messages {
        if !message.security_blob.is_empty() {
            if let Some(found) = crate::proto_smb::find_ntlm_type3(&message.security_blob) {
                return Some(found);
            }
        }
    }
    None
}

fn flags_in(data: &[u8]) -> Vec<String> {
    find_flags(&payload_text_bytes(data))
}

#[derive(Debug, Clone)]
struct ExportEntry {
    number: usize,
    name: String,
    #[allow(dead_code)]
    share: String,
    path: String,
    data: Vec<u8>,
    size: usize,
    md5: String,
    frame: String,
}

#[derive(Debug, Clone, Default)]
struct FilesEntry {
    name: String,
    share: String,
    write: Vec<(u64, Vec<u8>)>,
    read: Vec<(u64, Vec<u8>)>,
    frame: String,
    pipe: bool,
}

struct Files {
    shares: std::collections::HashMap<u32, String>,
    pending_shares: std::collections::HashMap<u64, String>,
    names: std::collections::HashMap<u64, String>,
    frames: std::collections::HashMap<u64, String>,
    entries: Vec<(FileKey, FilesEntry)>,
    read_ranges: std::collections::HashMap<u64, (FileKey, u64)>,
}

impl Files {
    fn new() -> Files {
        Files {
            shares: std::collections::HashMap::new(),
            pending_shares: std::collections::HashMap::new(),
            names: std::collections::HashMap::new(),
            frames: std::collections::HashMap::new(),
            entries: Vec::new(),
            read_ranges: std::collections::HashMap::new(),
        }
    }

    fn entry(&mut self, key: &FileKey) -> &mut FilesEntry {
        if let Some(position) = self.entries.iter().position(|(item, _)| item == key) {
            return &mut self.entries[position].1;
        }
        self.entries.push((key.clone(), FilesEntry::default()));
        let position = self.entries.len() - 1;
        &mut self.entries[position].1
    }

    fn feed(&mut self, frame: &str, message: &Smb2Message) {
        let command = message.command_name.as_str();
        if command == "TREE_CONNECT" {
            if !message.is_response() && !message.share.is_empty() {
                self.pending_shares
                    .insert(message.message_id, message.share.clone());
                self.shares
                    .entry(message.tree_id)
                    .or_insert_with(|| message.share.clone());
            } else if message.is_response() {
                let share = self
                    .pending_shares
                    .get(&message.message_id)
                    .cloned()
                    .unwrap_or_default();
                if !share.is_empty() {
                    self.shares.insert(message.tree_id, share);
                }
            }
        } else if command == "CREATE" {
            if !message.is_response() && !message.file_name.is_empty() {
                self.names
                    .insert(message.message_id, message.file_name.clone());
                self.frames
                    .insert(message.message_id, frame.to_string());
                let key = file_id_key(message);
                let share = self
                    .shares
                    .get(&message.tree_id)
                    .cloned()
                    .unwrap_or_default();
                let pipe = is_pipe(message);
                let entry = self.entry(&key);
                entry.name = message.file_name.clone();
                entry.share = share;
                entry.pipe = pipe;
                if entry.frame.is_empty() {
                    entry.frame = frame.to_string();
                }
            } else if message.is_response() && !message.file_id.is_empty() {
                let name = self
                    .names
                    .get(&message.message_id)
                    .cloned()
                    .unwrap_or_default();
                if !name.is_empty() {
                    let key = file_id_key(message);
                    let share = self
                        .shares
                        .get(&message.tree_id)
                        .cloned()
                        .unwrap_or_default();
                    let entry_frame = self
                        .frames
                        .get(&message.message_id)
                        .cloned()
                        .unwrap_or_else(|| frame.to_string());
                    let entry = self.entry(&key);
                    entry.name = name;
                    entry.share = share;
                    entry.frame = entry_frame;
                }
            }
        } else if command == "READ" {
            if !message.is_response() {
                self.read_ranges.insert(
                    message.message_id,
                    (file_id_key(message), message.file_offset),
                );
            } else if !message.read_data.is_empty() {
                if let Some((key, offset)) = self.read_ranges.get(&message.message_id).cloned() {
                    let entry = self.entry(&key);
                    let existing_len = entry
                        .read
                        .iter()
                        .find(|(item, _)| *item == offset)
                        .map(|(_, data)| data.len())
                        .unwrap_or(0);
                    if existing_len < message.read_data.len() {
                        if let Some(item) = entry.read.iter_mut().find(|(item, _)| *item == offset) {
                            item.1 = message.read_data.clone();
                        } else {
                            entry.read.push((offset, message.read_data.clone()));
                        }
                    }
                }
            }
        } else if command == "WRITE" && !message.is_response() && !message.write_data.is_empty() {
            let key = file_id_key(message);
            let entry = self.entry(&key);
            if let Some(item) = entry
                .write
                .iter_mut()
                .find(|(item, _)| *item == message.file_offset)
            {
                item.1 = message.write_data.clone();
            } else {
                entry.write.push((message.file_offset, message.write_data.clone()));
            }
            if entry.frame.is_empty() {
                entry.frame = frame.to_string();
            }
        }
    }

    fn export(&self) -> Vec<ExportEntry> {
        let mut exported = Vec::new();
        let mut number = 0usize;
        for (_key, entry) in &self.entries {
            let write_data = concat_offsets(&entry.write);
            let read_data = concat_offsets(&entry.read);
            let mut data = if !write_data.is_empty() {
                write_data
            } else {
                read_data
            };
            if data.is_empty() || entry.pipe {
                continue;
            }
            number += 1;
            if data.len() > MAX_EXPORT_BYTES {
                data.truncate(MAX_EXPORT_BYTES);
            }
            let name = if entry.name.is_empty() {
                format!("file{number}")
            } else {
                entry.name.clone()
            };
            let display = if entry.name.is_empty() {
                "?".to_string()
            } else {
                entry.name.clone()
            };
            let md5 = crate::crypto_w1e::md5_hex(&data);
            exported.push(ExportEntry {
                number,
                name,
                share: entry.share.clone(),
                path: format!("{}\\{}", entry.share, display),
                size: data.len(),
                md5,
                data,
                frame: entry.frame.clone(),
            });
        }
        exported
    }
}

fn concat_offsets(store: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut sorted: Vec<&(u64, Vec<u8>)> = store.iter().collect();
    sorted.sort_by_key(|(offset, _)| *offset);
    let mut out = Vec::new();
    for (_, data) in sorted {
        out.extend_from_slice(data);
    }
    out
}

fn field(value: &str) -> String {
    let mut text = value.to_string();
    for ch in ['\t', '\r', '\n', '\u{0b}', '\0'] {
        text = text.replace(ch, " ");
    }
    text.trim().to_string()
}

pub fn keys_file_text(keys: &[KeyRecord]) -> String {
    let mut rows: Vec<Vec<String>> = Vec::new();
    for item in keys {
        rows.push(vec![
            field(&item.stream),
            field(&item.session_id),
            field(&item.cipher),
            field(&item.key_source),
            field(&item.session_key),
            field(&item.cipher_key),
            field(&item.user),
            field(&item.domain),
        ]);
    }
    rows.sort_by(|a, b| {
        (a[0].chars().count(), &a[0], &a[1]).cmp(&(b[0].chars().count(), &b[0], &b[1]))
    });
    let mut lines = vec![format!("# {}", KEYS_COLUMNS.join("\t"))];
    for row in &rows {
        lines.push(row.join("\t"));
    }
    format!("{}\n", lines.join("\n"))
}

fn unique_sorted(values: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        if !out.contains(value) {
            out.push(value.clone());
        }
    }
    out.sort();
    out
}

pub fn decrypt_capture(
    ctx: &FeatureContext,
    password: &str,
    nt_hash: &str,
    session_key: &str,
    user: &str,
    domain: &str,
    stream: &str,
    output_dir: Option<&Path>,
) -> DecryptResult {
    let mut empty = DecryptResult::default();
    let Some(tshark) = ctx.tshark.as_ref() else {
        empty.error = "未找到 tshark，无法读取流量包".into();
        return empty;
    };
    let filter_text = if !stream.trim().is_empty() {
        match stream.trim().parse::<i64>() {
            Ok(number) => format!("tcp.stream == {number} && tcp.len > 0"),
            Err(_) => {
                empty.error = "TCP 流编号必须是数字".into();
                return empty;
            }
        }
    } else {
        "tcp.len > 0".to_string()
    };
    let fields: Vec<String> = STREAM_FIELDS.iter().map(|name| name.to_string()).collect();
    let rows = tshark.fields(
        &ctx.pcap,
        &fields,
        &filter_text,
        None,
        Some(&ctx.cancel),
        false,
    );
    let streams = reassemble_rows(&rows);
    if streams.is_empty() {
        empty.error = "流量包中没有 TCP 载荷".into();
        return empty;
    }
    let mut groups: Vec<(String, Vec<&crate::streams::StreamData>)> = Vec::new();
    for item in &streams {
        if let Some((_, group)) = groups.iter_mut().find(|(sid, _)| *sid == item.stream) {
            group.push(item);
        } else {
            groups.push((item.stream.clone(), vec![item]));
        }
    }

    let given_key: Option<Vec<u8>> = if !session_key.trim().is_empty() {
        let cleaned: String = session_key
            .chars()
            .filter(|ch| !ch.is_whitespace() && *ch != ':' && *ch != '-')
            .collect();
        if (cleaned.len() == 32 || cleaned.len() == 64)
            && cleaned.chars().all(|ch| ch.is_ascii_hexdigit())
        {
            hex::decode(cleaned).ok()
        } else {
            None
        }
    } else {
        None
    };
    let mut given_nt = nt_hash_from_hex(nt_hash);
    if given_nt.is_none() && !password.is_empty() {
        given_nt = Some(nt_hash_from_password(password));
    }

    let mut log: Vec<String> = Vec::new();
    let mut sessions: Vec<Smb3Session> = Vec::new();
    let mut decrypted_messages: Vec<DecryptedMessage> = Vec::new();
    let mut files = Files::new();
    let mut flags: Vec<String> = Vec::new();

    let mut stream_ids: Vec<String> = groups.iter().map(|(sid, _)| sid.clone()).collect();
    stream_ids.sort_by(|a, b| (a.chars().count(), a).cmp(&(b.chars().count(), b)));

    for stream_id in stream_ids {
        if ctx.cancelled() {
            let mut result = DecryptResult::default();
            result.error = "解密已取消".into();
            return result;
        }
        let group = groups
            .iter()
            .find(|(sid, _)| *sid == stream_id)
            .map(|(_, group)| group.clone())
            .unwrap_or_default();
        let messages = stream_messages(&group);
        if messages.is_empty() {
            continue;
        }
        let transforms: Vec<&(i64, String, String, Smb2Message)> = messages
            .iter()
            .filter(|item| item.3.encrypted)
            .collect();
        if transforms.is_empty() {
            continue;
        }
        let mut client = String::new();
        let mut server = String::new();
        let mut endpoints: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for item in &group {
            endpoints.insert(
                item.direction(),
                format!("{}:{}", item.src, item.sport),
            );
        }
        for item in &messages {
            let message = &item.3;
            if message.command == 0 && !message.is_response() {
                if client.is_empty() {
                    client = endpoints
                        .get(&item.2)
                        .cloned()
                        .unwrap_or_else(|| item.2.clone());
                }
            } else if message.command == 0 && message.is_response() && server.is_empty() {
                server = endpoints
                    .get(&item.2)
                    .cloned()
                    .unwrap_or_else(|| item.2.clone());
            }
        }

        let auth = find_type3(&messages);
        let dialect = dialect_of(&messages);
        let mut preauth_list = preauth_candidates(&messages);
        if preauth_list.is_empty() {
            preauth_list = vec![(vec![0u8; 64], Vec::new())];
        }
        let auth_user = auth.as_ref().map(|item| item.user.clone()).unwrap_or_default();
        let auth_domain = auth
            .as_ref()
            .map(|item| item.domain.clone())
            .unwrap_or_default();
        let auth_workstation = auth
            .as_ref()
            .map(|item| item.workstation.clone())
            .unwrap_or_default();
        let resolved_user = if !auth_user.is_empty() {
            auth_user
        } else {
            user.to_string()
        };
        let resolved_domain = if !auth_domain.is_empty() {
            auth_domain
        } else {
            domain.to_string()
        };
        let dialect_str = dialect_name(dialect)
            .map(str::to_string)
            .unwrap_or_else(|| format!("0x{dialect:04x}"));

        let mut key_list: Vec<(String, Vec<u8>)> = Vec::new();
        if let Some(key) = &given_key {
            key_list.push(("会话密钥".to_string(), key.clone()));
        }
        if let (Some(nt), Some(auth)) = (&given_nt, &auth) {
            key_list.extend(session_key_candidates(auth, nt));
        }
        if key_list.is_empty() {
            log.push(format!(
                "流 {stream_id}: 有 {} 个 SMB3 加密消息，但缺少 NT 哈希/密码/会话密钥",
                transforms.len()
            ));
            sessions.push(Smb3Session {
                stream: stream_id.clone(),
                client,
                server,
                user: resolved_user,
                domain: resolved_domain,
                workstation: auth_workstation,
                dialect: dialect_str,
                preauth_frames: preauth_list[0].1.clone(),
                ..Default::default()
            });
            continue;
        }

        let schemes = cipher_keys(&key_list, &preauth_list);
        let mut session = Smb3Session {
            stream: stream_id.clone(),
            client,
            server,
            user: resolved_user,
            domain: resolved_domain,
            workstation: auth_workstation,
            dialect: dialect_str,
            ..Default::default()
        };
        let mut by_direction: Vec<(String, Vec<&(i64, String, String, Smb2Message)>)> = Vec::new();
        for item in &transforms {
            if let Some((_, items)) = by_direction
                .iter_mut()
                .find(|(direction, _)| *direction == item.2)
            {
                items.push(*item);
            } else {
                by_direction.push((item.2.clone(), vec![*item]));
            }
        }

        for (direction, items) in by_direction {
            let (scheme, _plain) = try_schemes(&items[0].3, &schemes);
            let Some(scheme) = scheme else {
                log.push(format!(
                    "流 {stream_id} [{direction}]: {} 个加密消息未能解密（密钥/哈希不匹配）",
                    items.len()
                ));
                continue;
            };
            session.cipher = scheme.cipher.clone();
            session.session_key = hex::encode(&scheme.key);
            session.nt_session_key = hex::encode(&scheme.base);
            session.key_source = scheme.source.clone();
            session.preauth = hex::encode(&scheme.preauth);
            session.preauth_frames = scheme.frames.clone();
            session.session_id = format!("{:#x}", items[0].3.session_id);
            log.push(format!(
                "流 {stream_id} [{direction}]: 解密成功 cipher={} key={} 来源={}",
                scheme.cipher,
                hex::encode(&scheme.key),
                scheme.source
            ));
            for (_sort, frame, _direction, message) in items.iter().take(MAX_TRANSFORMS) {
                let (plain, ok) = decrypt_transform(&scheme.key, &scheme.cipher, message);
                if !ok {
                    continue;
                }
                session.decrypted += 1;
                flags.extend(flags_in(&plain));
                for mut parsed in parse_packet(&plain, 0) {
                    parsed.frame = frame.to_string();
                    decrypted_messages.push(DecryptedMessage {
                        frame: frame.to_string(),
                        stream: stream_id.clone(),
                        direction: direction.clone(),
                        cipher: scheme.cipher.clone(),
                        message: parsed.clone(),
                    });
                    files.feed(frame, &parsed);
                    if parsed.command == 1 && parsed.session_id != 0 {
                        session.session_id = format!("{:#x}", parsed.session_id);
                    }
                }
            }
        }
        if !session.cipher.is_empty() {
            sessions.push(session);
        }
    }

    let mut keys: Vec<KeyRecord> = Vec::new();
    for session in &sessions {
        if session.cipher.is_empty() {
            continue;
        }
        keys.push(KeyRecord {
            stream: session.stream.clone(),
            session_id: session.session_id.clone(),
            cipher: session.cipher.clone(),
            key_source: session.key_source.clone(),
            session_key: session.nt_session_key.clone(),
            cipher_key: session.session_key.clone(),
            user: session.user.clone(),
            domain: session.domain.clone(),
            decrypted: session.decrypted,
        });
    }
    keys.sort_by(|a, b| {
        (
            a.stream.chars().count(),
            a.stream.as_str(),
            a.session_id.as_str(),
        )
            .cmp(&(
                b.stream.chars().count(),
                b.stream.as_str(),
                b.session_id.as_str(),
            ))
    });

    let exported = files.export();
    let mut written: Vec<WrittenFile> = Vec::new();
    if let Some(output_dir) = output_dir {
        let _ = fs::create_dir_all(output_dir);
        let mut lines: Vec<String> = Vec::new();
        for message in &decrypted_messages {
            let item = &message.message;
            let name = if !item.file_name.is_empty() {
                format!(" {}", item.file_name)
            } else {
                String::new()
            };
            lines.push(format!(
                "frame={}\tstream={}\t{}\t{}{name}\tstatus={}",
                message.frame,
                message.stream,
                message.direction,
                item.command_name,
                item.status_text()
            ));
        }
        if !lines.is_empty() {
            let text = format!("{}\n", lines.join("\n"));
            let path = output_dir.join("smb3_decrypted.txt");
            let _ = fs::write(&path, text.as_bytes());
            written.push(WrittenFile {
                name: "smb3_decrypted.txt".into(),
                size: text.as_bytes().len(),
            });
        }
        let mut file_lines: Vec<String> = Vec::new();
        for entry in &exported {
            let name = format!("smb3_file_{}_{}.bin", entry.number, safe_name(&entry.name, "file"));
            let _ = fs::write(output_dir.join(&name), &entry.data);
            written.push(WrittenFile {
                name: name.clone(),
                size: entry.size,
            });
            file_lines.push(format!(
                "{}\t{} 字节\tmd5={}\tframe={}\t{name}",
                entry.path, entry.size, entry.md5, entry.frame
            ));
        }
        if !file_lines.is_empty() {
            let text = format!("{}\n", file_lines.join("\n"));
            let _ = fs::write(output_dir.join("smb3_files.txt"), text.as_bytes());
            written.push(WrittenFile {
                name: "smb3_files.txt".into(),
                size: text.as_bytes().len(),
            });
        }
        if !keys.is_empty() {
            let text = keys_file_text(&keys);
            let _ = fs::write(output_dir.join(KEYS_FILE_NAME), text.as_bytes());
            written.push(WrittenFile {
                name: KEYS_FILE_NAME.into(),
                size: text.as_bytes().len(),
            });
        }
    }

    let total = decrypted_messages.len();
    let mut text_lines: Vec<String> = Vec::new();
    if !sessions.is_empty() {
        for session in &sessions {
            let label = if !session.domain.is_empty() {
                format!("{}\\{}", session.domain, session.user)
            } else {
                session.user.clone()
            };
            let label = if label.is_empty() { "?" } else { &label };
            text_lines.push(format!(
                "流 {}: {} -> {} 账号={label} 方言={} 解密 {} 条",
                session.stream,
                session.client,
                session.server,
                if session.dialect.is_empty() {
                    "?"
                } else {
                    &session.dialect
                },
                session.decrypted
            ));
            if !session.cipher.is_empty() {
                text_lines.push(format!(
                    "  cipher={} key={}",
                    session.cipher, session.session_key
                ));
                if !session.preauth.is_empty() {
                    text_lines.push(format!("  preauth={}", session.preauth));
                    if !session.preauth_frames.is_empty() {
                        text_lines.push(format!(
                            "  preauth 帧={}",
                            session.preauth_frames.join(", ")
                        ));
                    }
                }
            }
        }
    } else {
        text_lines.push("没有解密任何 SMB3 加密消息".into());
    }
    if !exported.is_empty() {
        text_lines.push(String::new());
        for entry in &exported {
            text_lines.push(format!(
                "文件 {} {} 字节 md5={}",
                entry.path, entry.size, entry.md5
            ));
        }
    }
    let sorted_flags = unique_sorted(&flags);
    if !sorted_flags.is_empty() {
        text_lines.push(String::new());
        text_lines.push(format!("flag: {}", sorted_flags.join(", ")));
    }
    let text = text_lines.join("\n");
    log.extend(text_lines);
    DecryptResult {
        ok: total > 0,
        text,
        log,
        sessions,
        keys,
        files: written,
        flags: sorted_flags,
        decrypted: total,
        error: if total > 0 {
            String::new()
        } else {
            "没有解密任何消息（密钥不匹配或流量未加密）".into()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_matches_reference_vector() {
        let key = [0u8; 16];
        let out = kdf(&key, "SMBC2SCipherKey", &[0u8; 64], 16);
        assert_eq!(out.len(), 16);
        // Recompute with an independent HMAC call to ensure layout.
        let mut data = vec![0, 0, 0, 1];
        data.extend_from_slice(b"SMBC2SCipherKey");
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(&[0u8; 64]);
        data.extend_from_slice(&(16 * 8u32).to_be_bytes());
        assert_eq!(out, hmac_sha256(&key, &data)[..16].to_vec());
    }

    #[test]
    fn keys_file_text_sorts_and_cleans() {
        let keys = vec![KeyRecord {
            stream: "10".into(),
            session_id: "0x10".into(),
            cipher: "AES-GCM".into(),
            key_source: "src".into(),
            session_key: "aa".into(),
            cipher_key: "bb".into(),
            user: "alice\tx".into(),
            domain: "CORP".into(),
            decrypted: 2,
        }];
        let text = keys_file_text(&keys);
        assert!(text.starts_with("# stream\tsession_id\tcipher"));
        assert!(text.contains("10\t0x10\tAES-GCM\tsrc\taa\tbb\talice x\tCORP\n"));
    }

    #[test]
    fn nt_hash_from_hex_validates() {
        assert!(nt_hash_from_hex("00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff").is_some());
        assert!(nt_hash_from_hex("zz").is_none());
    }
}
