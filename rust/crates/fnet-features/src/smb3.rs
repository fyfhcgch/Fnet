//! SMB3 transform decryption (SMB 3.0 / 3.0.2 / 3.1.1).
//!
//! Port of ``fnet/smb3.py``.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use fnet_core::context::{CancelToken, FeatureContext};
use fnet_core::tshark::TShark;
use serde_json::{json, Value};

use crate::crypto_w1e::{
    aes_gcm_decrypt, ccm_decrypt, hmac_md5, hmac_sha256, md4, rc4, sha512, utf16le,
};
use crate::proto_smb::{
    dialect_name, file_id_key, is_pipe, parse_messages, parse_packet, safe_name, FileKey,
    Smb2Message,
};
use crate::streams::{reassemble_rows, STREAM_FIELDS};
use crate::tunnel::find_flags_bytes;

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

impl Smb3Session {
    pub fn to_json(&self) -> Value {
        json!({
            "stream": self.stream,
            "client": self.client,
            "server": self.server,
            "user": self.user,
            "domain": self.domain,
            "workstation": self.workstation,
            "session_id": self.session_id,
            "dialect": self.dialect,
            "cipher": self.cipher,
            "preauth": self.preauth,
            "preauth_frames": self.preauth_frames,
            "session_key": self.session_key,
            "nt_session_key": self.nt_session_key,
            "key_source": self.key_source,
            "decrypted": self.decrypted,
        })
    }
}

impl KeyRecord {
    pub fn to_json(&self) -> Value {
        json!({
            "stream": self.stream,
            "session_id": self.session_id,
            "cipher": self.cipher,
            "key_source": self.key_source,
            "session_key": self.session_key,
            "cipher_key": self.cipher_key,
            "user": self.user,
            "domain": self.domain,
            "decrypted": self.decrypted,
        })
    }
}

impl WrittenFile {
    pub fn to_json(&self) -> Value {
        json!({"name": self.name, "size": self.size})
    }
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

impl DecryptResult {
    pub fn to_json(&self) -> Value {
        json!({
            "ok": self.ok,
            "text": self.text,
            "log": self.log,
            "sessions": self.sessions.iter().map(Smb3Session::to_json).collect::<Vec<_>>(),
            "keys": self.keys.iter().map(KeyRecord::to_json).collect::<Vec<_>>(),
            "files": self.files.iter().map(WrittenFile::to_json).collect::<Vec<_>>(),
            "flags": self.flags,
            "decrypted": self.decrypted,
            "error": self.error,
        })
    }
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
    find_flags_bytes(data)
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

/// Read ``smb3_keys.txt`` back into key records; never fails.
///
/// Returns an empty list when the file is missing, unreadable or not valid
/// UTF-8, and skips blank, commented and unparsable lines.
pub fn read_keys_file(path: &Path) -> Vec<KeyRecord> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut rows: Vec<KeyRecord> = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 2 {
            continue;
        }
        let head = parts[0].trim();
        if head.is_empty() || head.starts_with('#') {
            continue;
        }
        if !head.chars().all(|ch| ch.is_ascii_digit()) {
            continue;
        }
        let cell = |index: usize| -> String {
            parts
                .get(index)
                .map(|value| value.trim().to_string())
                .unwrap_or_default()
        };
        rows.push(KeyRecord {
            stream: cell(0),
            session_id: cell(1),
            cipher: cell(2),
            key_source: cell(3),
            session_key: cell(4),
            cipher_key: cell(5),
            user: cell(6),
            domain: cell(7),
            decrypted: 0,
        });
    }
    rows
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

/// Abstraction over the tshark field query so tests can inject rows without
/// a real capture (mirrors Python's ``FakeTshark``).
pub trait FieldsSource {
    fn fields(
        &self,
        pcap: &str,
        fields: &[String],
        display_filter: &str,
        cancel: Option<&CancelToken>,
    ) -> Vec<Vec<String>>;
}

impl FieldsSource for TShark {
    fn fields(
        &self,
        pcap: &str,
        fields: &[String],
        display_filter: &str,
        cancel: Option<&CancelToken>,
    ) -> Vec<Vec<String>> {
        TShark::fields(self, pcap, fields, display_filter, None, cancel, false)
    }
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
    let source = ctx.tshark.as_ref().map(|tshark| tshark as &dyn FieldsSource);
    decrypt_capture_with(
        source,
        &ctx.pcap,
        Some(&ctx.cancel),
        password,
        nt_hash,
        session_key,
        user,
        domain,
        stream,
        output_dir,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn decrypt_capture_with(
    source: Option<&dyn FieldsSource>,
    pcap: &str,
    cancel: Option<&CancelToken>,
    password: &str,
    nt_hash: &str,
    session_key: &str,
    user: &str,
    domain: &str,
    stream: &str,
    output_dir: Option<&Path>,
) -> DecryptResult {
    let mut empty = DecryptResult::default();
    let Some(source) = source else {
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
    let rows = source.fields(pcap, &fields, &filter_text, cancel);
    decrypt_rows(
        &rows,
        password,
        nt_hash,
        session_key,
        user,
        domain,
        output_dir,
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn decrypt_rows(
    rows: &[Vec<String>],
    password: &str,
    nt_hash: &str,
    session_key: &str,
    user: &str,
    domain: &str,
    output_dir: Option<&Path>,
    cancel: Option<&CancelToken>,
) -> DecryptResult {
    let mut empty = DecryptResult::default();
    let streams = reassemble_rows(rows);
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
        if cancel.map(|token| token.is_set()).unwrap_or(false) {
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
    use crate::crypto_w1e::{aes_gcm_encrypt, ccm_encrypt};
    use crate::proto_smb::NtlmType3;

    const USER: &str = "alice";
    const DOMAIN: &str = "LAB";
    const PASSWORD: &str = "Password123";

    fn session_key() -> Vec<u8> {
        hex::decode("00112233445566778899aabbccddeeff").unwrap()
    }

    fn push_u16(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u64(out: &mut Vec<u8>, value: u64) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn smb2_header(
        command: u16,
        status: u32,
        flags: u32,
        message_id: u64,
        tree_id: u32,
        session_id: u64,
        next_command: u32,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(b"\xfeSMB");
        push_u16(&mut out, 64);
        push_u16(&mut out, 1);
        push_u32(&mut out, status);
        push_u16(&mut out, command);
        push_u16(&mut out, 1);
        push_u32(&mut out, flags);
        push_u32(&mut out, next_command);
        push_u64(&mut out, message_id);
        push_u32(&mut out, 0);
        push_u32(&mut out, tree_id);
        push_u64(&mut out, session_id);
        out.extend_from_slice(&[0u8; 16]);
        out
    }

    fn nbss(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![
            0u8,
            (payload.len() >> 16) as u8,
            (payload.len() >> 8) as u8,
            payload.len() as u8,
        ];
        out.extend_from_slice(payload);
        out
    }

    fn negotiate_request() -> Vec<u8> {
        let mut body = Vec::new();
        push_u16(&mut body, 36);
        push_u16(&mut body, 1);
        push_u16(&mut body, 0x03);
        push_u16(&mut body, 0);
        push_u32(&mut body, 0x40);
        body.extend_from_slice(&[0u8; 16]);
        push_u32(&mut body, 0);
        push_u32(&mut body, 0);
        push_u16(&mut body, 0x0311);
        let mut message = smb2_header(0, 0, 0, 1, 0, 1, 0);
        message.extend_from_slice(&body);
        message
    }

    fn negotiate_response() -> Vec<u8> {
        let mut body = Vec::new();
        push_u16(&mut body, 65);
        push_u16(&mut body, 0x03);
        push_u16(&mut body, 0x0311);
        push_u16(&mut body, 0);
        body.extend_from_slice(&[0u8; 16]);
        push_u32(&mut body, 0x40);
        push_u32(&mut body, 0);
        let mut message = smb2_header(0, 0, 0x1, 1, 0, 1, 0);
        message.extend_from_slice(&body);
        message
    }

    fn put_ntlm_field(
        blob: &mut [u8],
        payload: &mut Vec<u8>,
        offset: &mut usize,
        length_at: usize,
        offset_at: usize,
        value: &[u8],
    ) {
        let length = value.len() as u16;
        blob[length_at..length_at + 2].copy_from_slice(&length.to_le_bytes());
        blob[length_at + 2..length_at + 4].copy_from_slice(&length.to_le_bytes());
        blob[offset_at..offset_at + 4].copy_from_slice(&(*offset as u32).to_le_bytes());
        payload.extend_from_slice(value);
        *offset += value.len();
    }

    fn type3_blob(nt_response: &[u8], encrypted_key: &[u8]) -> Vec<u8> {
        let domain = utf16le(DOMAIN);
        let user = utf16le(USER);
        let workstation: Vec<u8> = Vec::new();
        let mut blob = vec![0u8; 64];
        blob[0..8].copy_from_slice(b"NTLMSSP\0");
        blob[8..12].copy_from_slice(&3u32.to_le_bytes());
        let mut offset = 64usize;
        let mut payload: Vec<u8> = Vec::new();
        put_ntlm_field(&mut blob, &mut payload, &mut offset, 28, 32, &domain);
        put_ntlm_field(&mut blob, &mut payload, &mut offset, 36, 40, &user);
        put_ntlm_field(&mut blob, &mut payload, &mut offset, 44, 48, &workstation);
        put_ntlm_field(&mut blob, &mut payload, &mut offset, 20, 24, nt_response);
        put_ntlm_field(&mut blob, &mut payload, &mut offset, 52, 56, encrypted_key);
        blob[60..64].copy_from_slice(&(0x00088235u32 | 0x40000000).to_le_bytes());
        let mut out = blob;
        out.extend_from_slice(&payload);
        out
    }

    fn session_setup_request(blob: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        push_u16(&mut body, 25);
        body.push(0);
        body.push(1);
        push_u32(&mut body, 0);
        push_u32(&mut body, 0);
        push_u16(&mut body, 64 + 24);
        push_u16(&mut body, blob.len() as u16);
        push_u64(&mut body, 0);
        body.extend_from_slice(blob);
        let mut message = smb2_header(1, 0, 0, 2, 0, 1, 0);
        message.extend_from_slice(&body);
        message
    }

    fn session_setup_response() -> Vec<u8> {
        let mut body = Vec::new();
        push_u16(&mut body, 9);
        body.push(0);
        body.push(0);
        push_u32(&mut body, 0);
        push_u32(&mut body, 0);
        push_u16(&mut body, 64);
        push_u16(&mut body, 0);
        push_u64(&mut body, 0);
        let mut message = smb2_header(1, 0, 0x1, 2, 0, 0x41, 0);
        message.extend_from_slice(&body);
        message
    }

    fn preauth_hash(messages: &[&[u8]]) -> Vec<u8> {
        let mut digest = vec![0u8; 64];
        for raw in messages {
            let mut raw = raw.to_vec();
            if raw.len() >= 64 {
                for byte in &mut raw[48..64] {
                    *byte = 0;
                }
            }
            let mut input = digest.clone();
            input.extend_from_slice(&raw);
            digest = sha512(&input).to_vec();
        }
        digest
    }

    fn transform(key: &[u8], cipher: &str, plaintext: &[u8], session_id: u64) -> Vec<u8> {
        let nonce: [u8; 16] = [
            1, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11, 0x11, 0x11, 0, 0, 0, 0,
        ];
        let mut header = Vec::with_capacity(52);
        header.extend_from_slice(b"\xfdSMB");
        header.extend_from_slice(&[0u8; 16]);
        header.extend_from_slice(&nonce);
        header.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        header.extend_from_slice(&[0u8, 0u8]);
        header.extend_from_slice(&1u16.to_le_bytes());
        header.extend_from_slice(&session_id.to_le_bytes());
        assert_eq!(header.len(), 52);
        let aad = header[20..52].to_vec();
        let sealed = if cipher == "AES-GCM" {
            aes_gcm_encrypt(plaintext, key, &nonce[..12], &aad, 16)
        } else {
            ccm_encrypt(key, &nonce[..11], &aad, plaintext, 16)
        };
        let split = sealed.len() - 16;
        header[4..20].copy_from_slice(&sealed[split..]);
        let mut out = header;
        out.extend_from_slice(&sealed[..split]);
        out
    }

    fn create_request(name: &str, message_id: u64) -> Vec<u8> {
        let raw = utf16le(name);
        let mut body = Vec::new();
        push_u16(&mut body, 57);
        body.push(0);
        body.push(0);
        push_u32(&mut body, 2);
        push_u64(&mut body, 0);
        push_u64(&mut body, 0);
        for _ in 0..5 {
            push_u32(&mut body, 0);
        }
        push_u16(&mut body, 64 + 56);
        push_u16(&mut body, raw.len() as u16);
        push_u32(&mut body, 0);
        push_u32(&mut body, 0);
        assert_eq!(body.len(), 56);
        body.extend_from_slice(&raw);
        let mut message = smb2_header(5, 0, 0, message_id, 0, 1, 0);
        message.extend_from_slice(&body);
        message
    }

    fn create_response(file_id: &[u8], message_id: u64) -> Vec<u8> {
        let mut body = Vec::new();
        push_u16(&mut body, 89);
        body.push(0);
        body.push(0);
        push_u32(&mut body, 1);
        for _ in 0..6 {
            push_u64(&mut body, 0);
        }
        push_u32(&mut body, 0x20);
        push_u32(&mut body, 0);
        body.extend_from_slice(file_id);
        push_u32(&mut body, 0);
        push_u32(&mut body, 0);
        assert_eq!(body.len(), 88);
        let mut message = smb2_header(5, 0, 0x1, message_id, 0, 1, 0);
        message.extend_from_slice(&body);
        message
    }

    fn read_request(file_id: &[u8], offset: u64, length: u32, message_id: u64) -> Vec<u8> {
        let mut body = Vec::new();
        push_u16(&mut body, 49);
        body.push(0);
        body.push(0);
        push_u32(&mut body, length);
        push_u64(&mut body, offset);
        body.extend_from_slice(file_id);
        push_u32(&mut body, 0);
        push_u32(&mut body, 0);
        push_u16(&mut body, 0);
        push_u16(&mut body, 0);
        push_u32(&mut body, 0);
        assert_eq!(body.len(), 48);
        let mut message = smb2_header(8, 0, 0, message_id, 0, 1, 0);
        message.extend_from_slice(&body);
        message
    }

    fn read_response(data: &[u8], message_id: u64) -> Vec<u8> {
        let mut body = Vec::new();
        push_u16(&mut body, 17);
        body.push(64 + 16);
        body.push(0);
        push_u32(&mut body, data.len() as u32);
        push_u32(&mut body, 0);
        push_u32(&mut body, 0);
        body.extend_from_slice(data);
        let mut message = smb2_header(8, 0, 0x1, message_id, 0, 1, 0);
        message.extend_from_slice(&body);
        message
    }

    fn build_capture_rows(cipher: &str) -> Vec<Vec<String>> {
        let nt_hash = nt_hash_from_password(PASSWORD);
        let response_key = hmac_md5(&nt_hash, &utf16le(&(USER.to_uppercase() + DOMAIN)));
        let challenge = hex::decode("1122334455667788").unwrap();
        let mut nt_blob = hex::decode("0101000000000000").unwrap();
        nt_blob.extend_from_slice(&[0x22u8; 8]);
        let mut challenge_blob = challenge;
        challenge_blob.extend_from_slice(&nt_blob);
        let proof = hmac_md5(&response_key, &challenge_blob);
        let mut nt_response = proof.clone();
        nt_response.extend_from_slice(&nt_blob);
        let session_base = hmac_md5(&response_key, &proof);
        let exchange = hmac_md5(&session_base, b"session key exchange");
        let encrypted_key = rc4(&exchange, &session_key());
        let blob = type3_blob(&nt_response, &encrypted_key);

        let neg_req = negotiate_request();
        let neg_resp = negotiate_response();
        let ses_req = session_setup_request(&blob);
        let ses_resp = session_setup_response();
        let preauth = preauth_hash(&[&neg_req, &neg_resp, &ses_req, &ses_resp]);
        let c2s_key = kdf(&session_key(), "SMBC2SCipherKey", &preauth, 16);
        let s2c_key = kdf(&session_key(), "SMBS2CCipherKey", &preauth, 16);

        let file_id: Vec<u8> = (0u8..16).collect();
        let payload = b"flag{smb3_decrypted}";
        let client_plain = [
            create_request("docs\\secret.txt", 3),
            read_request(&file_id, 0, payload.len() as u32, 4),
        ];
        let server_plain = [
            create_response(&file_id, 3),
            read_response(payload, 4),
        ];
        let mut client = vec![neg_req, ses_req];
        for plain in &client_plain {
            client.push(transform(&c2s_key, cipher, plain, 0x41));
        }
        let mut server = vec![neg_resp, ses_resp];
        for plain in &server_plain {
            server.push(transform(&s2c_key, cipher, plain, 0x41));
        }

        let mut rows: Vec<Vec<String>> = Vec::new();
        let mut seq = 0usize;
        for (index, payload) in client.iter().enumerate() {
            let framed = nbss(payload);
            rows.push(vec![
                (index * 2 + 1).to_string(),
                "0".into(),
                "10.0.0.1".into(),
                "50000".into(),
                "10.0.0.2".into(),
                "445".into(),
                seq.to_string(),
                hex::encode(&framed),
            ]);
            seq += framed.len();
        }
        let mut seq = 0usize;
        for (index, payload) in server.iter().enumerate() {
            let framed = nbss(payload);
            rows.push(vec![
                (index * 2 + 2).to_string(),
                "0".into(),
                "10.0.0.2".into(),
                "445".into(),
                "10.0.0.1".into(),
                "50000".into(),
                seq.to_string(),
                hex::encode(&framed),
            ]);
            seq += framed.len();
        }
        rows
    }

    struct FakeFields {
        rows: Vec<Vec<String>>,
    }

    impl FieldsSource for FakeFields {
        fn fields(
            &self,
            _pcap: &str,
            _fields: &[String],
            _display_filter: &str,
            _cancel: Option<&CancelToken>,
        ) -> Vec<Vec<String>> {
            self.rows.clone()
        }
    }

    #[test]
    fn flags_in_uses_tunnel_flag_policy() {
        let long_body = "a".repeat(150);
        let text = format!("x qwb{{{long_body}}} y");
        assert_eq!(flags_in(text.as_bytes()), vec![format!("qwb{{{long_body}}}")]);
        let mut binary = vec![0u8, 0xff, 0x01];
        binary.extend_from_slice(b"flag{bin}");
        assert_eq!(flags_in(&binary), vec!["flag{bin}".to_string()]);
        assert!(flags_in(b"no flag here").is_empty());
    }

    #[test]
    fn nt_hash_vectors() {
        assert_eq!(
            hex::encode(md4(&utf16le("password"))),
            "8846f7eaee8fb117ad06bdd830b7586c"
        );
        assert_eq!(
            hex::encode(nt_hash_from_password("password")),
            "8846f7eaee8fb117ad06bdd830b7586c"
        );
        assert_eq!(
            nt_hash_from_hex("8846F7EA-EE8F-B117-AD06-BDD830B7586C"),
            Some(hex::decode("8846f7eaee8fb117ad06bdd830b7586c").unwrap())
        );
        assert!(nt_hash_from_hex(
            "alice::LAB:1122334455667788:aabbccddeeff00112233445566778899:01010000"
        )
        .is_none());
    }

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

        // Microsoft SMB 3.1.1 test vector.
        let session_key = hex::decode("419FDDF34C1E001909D362AE7FB6AF79").unwrap();
        let context = hex::decode(
            "B23F3CBFD69487D9832B79B1594A367C\
             DD950909B774C3A4C412B4FCEA9EDDDB\
             A7DB256BA2EA30E977F11F9B11324757\
             8E0E915C6D2A513B8F2FCA5707DC8770",
        )
        .unwrap();
        assert_eq!(
            hex::encode(kdf(&session_key, "SMBC2SCipherKey", &context, 16)),
            "a2f5e80e5d59103034f32e52f698e5ec"
        );
    }

    #[test]
    fn session_key_candidates_recover_exported_key() {
        let nt_hash = nt_hash_from_password(PASSWORD);
        let response_key = hmac_md5(&nt_hash, &utf16le(&(USER.to_uppercase() + DOMAIN)));
        let challenge = hex::decode("1122334455667788").unwrap();
        let mut nt_blob = hex::decode("0101000000000000").unwrap();
        nt_blob.extend_from_slice(&[0x22u8; 8]);
        let mut challenge_blob = challenge;
        challenge_blob.extend_from_slice(&nt_blob);
        let proof = hmac_md5(&response_key, &challenge_blob);
        let session_base = hmac_md5(&response_key, &proof);
        let exchange = hmac_md5(&session_base, b"session key exchange");
        let encrypted = rc4(&exchange, &session_key());
        let auth = NtlmType3 {
            user: USER.into(),
            domain: DOMAIN.into(),
            nt_proof: proof,
            session_key: encrypted,
            ..Default::default()
        };
        let candidates = session_key_candidates(&auth, &nt_hash);
        let find = |name: &str| {
            candidates
                .iter()
                .find(|(source, _)| source == name)
                .map(|(_, key)| key.clone())
                .unwrap()
        };
        assert_eq!(find("ntlmv2+key-exchange"), session_key());
        assert_eq!(find("ntlmv2-base"), session_base);
    }

    #[test]
    fn preauth_candidates_include_every_prefix() {
        let request = negotiate_request();
        let response = negotiate_response();
        let request_message = parse_messages(&nbss(&request)).remove(0);
        let response_message = parse_messages(&nbss(&response)).remove(0);
        let messages = vec![
            (1i64, "1".to_string(), "a".to_string(), request_message),
            (2i64, "2".to_string(), "b".to_string(), response_message),
        ];
        let candidates = preauth_candidates(&messages);
        let frames: Vec<Vec<String>> = candidates
            .iter()
            .map(|(_, frames)| frames.clone())
            .collect();
        assert_eq!(
            frames,
            vec![
                vec!["1".to_string(), "2".to_string()],
                vec!["1".to_string()]
            ]
        );
        assert_eq!(candidates[0].0, preauth_hash(&[&request, &response]));
    }

    #[test]
    fn transform_roundtrip_gcm_and_ccm() {
        let key = hex::decode("0f0e0d0c0b0a09080706050403020100").unwrap();
        let mut plaintext = smb2_header(3, 0, 0, 1, 0, 1, 0);
        plaintext.extend_from_slice(&[0x09, 0, 0, 0, 0, 0, 0, 0]);
        for cipher in CIPHERS {
            let raw = transform(&key, cipher, &plaintext, 0x41);
            let message = parse_messages(&nbss(&raw)).remove(0);
            let (decrypted, ok) = decrypt_transform(&key, cipher, &message);
            assert!(ok, "{cipher}");
            assert_eq!(decrypted, plaintext, "{cipher}");
            let (_, ok) = decrypt_transform(&[0u8; 16], cipher, &message);
            assert!(!ok, "{cipher}");
        }
    }

    #[test]
    fn cipher_keys_yields_base_session_key() {
        let base = session_key();
        let preauth = (vec![0xabu8; 64], vec!["7".to_string(), "9".to_string()]);
        let schemes = cipher_keys(
            &[("ntlmv2-base".to_string(), base.clone())],
            &[preauth],
        );
        assert!(!schemes.is_empty());
        for scheme in &schemes {
            assert_eq!(scheme.base, base, "{}", scheme.source);
        }
        let direct: Vec<&Scheme> = schemes
            .iter()
            .filter(|scheme| scheme.source.ends_with(":direct"))
            .collect();
        assert!(!direct.is_empty());
        for scheme in direct {
            assert_eq!(scheme.key, base);
        }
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
    fn keys_file_text_orders_numerically() {
        let keys = vec![
            KeyRecord {
                stream: "10".into(),
                session_id: "0x2".into(),
                cipher: "AES-GCM".into(),
                key_source: "会话密钥:direct".into(),
                session_key: "bb".into(),
                cipher_key: "cc".into(),
                user: "bob".into(),
                domain: "LAB".into(),
                decrypted: 1,
            },
            KeyRecord {
                stream: "3".into(),
                session_id: "0x1".into(),
                cipher: "AES-CCM".into(),
                key_source: "ntlmv2-base:direct".into(),
                session_key: "aa".into(),
                cipher_key: "dd".into(),
                user: "alice".into(),
                domain: "CORP".into(),
                decrypted: 1,
            },
        ];
        let text = keys_file_text(&keys);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[0].starts_with("# stream\t"));
        assert!(lines[1].starts_with("3\t0x1\t"), "{lines:?}");
        assert!(lines[2].starts_with("10\t0x2\t"), "{lines:?}");
        assert_eq!(lines[1].split('\t').nth(6), Some("alice"));
    }

    #[test]
    fn nt_hash_from_hex_validates() {
        assert!(nt_hash_from_hex("00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff").is_some());
        assert!(nt_hash_from_hex("zz").is_none());
    }

    #[test]
    fn decrypt_rows_recovers_files_flags_and_keys() {
        for cipher in CIPHERS {
            let rows = build_capture_rows(cipher);
            let tmp = tempfile::tempdir().unwrap();
            let result = decrypt_rows(&rows, PASSWORD, "", "", "", "", Some(tmp.path()), None);
            assert!(result.ok, "{cipher}: {}", result.error);
            assert_eq!(result.decrypted, 4, "{cipher}");
            assert_eq!(result.flags, vec!["flag{smb3_decrypted}".to_string()]);
            assert_eq!(result.sessions.len(), 1, "{cipher}");
            let session = &result.sessions[0];
            assert_eq!(session.user, USER);
            assert_eq!(session.domain, DOMAIN);
            assert_eq!(session.dialect, "SMB 3.1.1");
            assert_eq!(session.cipher, *cipher);
            assert_eq!(session.nt_session_key, hex::encode(session_key()));
            assert_ne!(session.session_key, hex::encode(session_key()));
            let names: Vec<&str> = result.files.iter().map(|file| file.name.as_str()).collect();
            assert!(names.contains(&"smb3_files.txt"), "{names:?}");
            assert!(names.contains(&"smb3_keys.txt"), "{names:?}");
            let exported = tmp.path().join("smb3_file_1_secret.txt.bin");
            assert_eq!(fs::read(&exported).unwrap(), b"flag{smb3_decrypted}");
            let summary = fs::read_to_string(tmp.path().join("smb3_files.txt")).unwrap();
            assert!(summary.contains("secret.txt"));

            assert_eq!(result.keys.len(), 1, "{:?}", result.keys);
            let record = &result.keys[0];
            assert_eq!(record.session_key, hex::encode(session_key()));
            assert_eq!(record.cipher_key, session.session_key);
            assert_eq!(record.cipher, *cipher);
            assert_eq!(record.user, USER);
            assert_eq!(record.domain, DOMAIN);
            assert_eq!(record.stream, session.stream);
            assert!(
                record.key_source.starts_with("ntlmv2+key-exchange"),
                "{}",
                record.key_source
            );
            assert!(record.decrypted > 0);

            let key_path = tmp.path().join("smb3_keys.txt");
            assert!(key_path.is_file());
            let key_text = fs::read_to_string(&key_path).unwrap();
            assert!(key_text.starts_with(
                "# stream\tsession_id\tcipher\tkey_source\tsession_key\tcipher_key\tuser\tdomain\n"
            ));
            let reread = read_keys_file(&key_path);
            assert_eq!(reread.len(), 1, "{reread:?}");
            assert_eq!(reread[0].stream, record.stream);
            assert_eq!(reread[0].session_key, record.session_key);
            assert_eq!(reread[0].cipher_key, record.cipher_key);
            assert_eq!(reread[0].user, record.user);
            assert_eq!(reread[0].domain, record.domain);
            let key_entry = result
                .files
                .iter()
                .find(|file| file.name == "smb3_keys.txt")
                .unwrap();
            assert_eq!(key_entry.size, key_text.len());

            assert!(result.text.contains("流 0:"), "{}", result.text);
            assert!(result.text.contains("解密 4 条"), "{}", result.text);
            assert!(
                result.text.contains("flag: flag{smb3_decrypted}"),
                "{}",
                result.text
            );
            assert!(
                result.log.iter().any(|line| line.contains("解密成功")),
                "{:?}",
                result.log
            );

            let payload = result.to_json();
            assert_eq!(payload["ok"], true);
            assert_eq!(payload["decrypted"], 4);
            assert_eq!(payload["error"], "");
            assert_eq!(payload["keys"][0]["session_key"], hex::encode(session_key()));
            assert_eq!(payload["sessions"][0]["dialect"], "SMB 3.1.1");
            assert!(payload["files"][0]["name"].is_string());
            assert!(payload["sessions"][0]["preauth_frames"].is_array());
        }
    }

    #[test]
    fn decrypt_rows_accepts_nt_hash_and_session_key() {
        let rows = build_capture_rows("AES-GCM");
        let nt_hash = hex::encode(nt_hash_from_password(PASSWORD));
        let result = decrypt_rows(&rows, "", &nt_hash, "", "", "", None, None);
        assert!(result.ok, "{}", result.error);
        assert_eq!(result.decrypted, 4);

        let key = hex::encode(session_key());
        let formatted: String = key
            .as_bytes()
            .chunks(2)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        let result = decrypt_rows(&rows, "", "", &formatted.to_uppercase(), "", "", None, None);
        assert!(result.ok, "{}", result.error);
        assert_eq!(result.decrypted, 4);
        assert_eq!(result.keys.len(), 1);
        assert_eq!(result.keys[0].session_key, key);
    }

    #[test]
    fn wrong_password_reports_failure() {
        let rows = build_capture_rows("AES-GCM");
        let tmp = tempfile::tempdir().unwrap();
        let result = decrypt_rows(&rows, "wrong", "", "", "", "", Some(tmp.path()), None);
        assert!(!result.ok);
        assert_eq!(result.decrypted, 0);
        assert!(result.keys.is_empty());
        assert!(result.flags.is_empty());
        assert!(result.sessions.is_empty());
        assert!(!result.files.iter().any(|file| file.name == "smb3_keys.txt"));
        assert_eq!(
            result.error,
            "没有解密任何消息（密钥不匹配或流量未加密）"
        );
        assert_eq!(result.text, "没有解密任何 SMB3 加密消息");
        assert!(
            result.log.iter().any(|line| line.contains("未能解密")),
            "{:?}",
            result.log
        );
    }

    #[test]
    fn capture_entry_reports_tshark_and_stream_errors() {
        let missing = decrypt_capture_with(
            None,
            "fake.pcap",
            None,
            PASSWORD,
            "",
            "",
            "",
            "",
            "",
            None,
        );
        assert!(!missing.ok);
        assert_eq!(missing.error, "未找到 tshark，无法读取流量包");

        let fake = FakeFields {
            rows: build_capture_rows("AES-GCM"),
        };
        let bad_stream = decrypt_capture_with(
            Some(&fake),
            "fake.pcap",
            None,
            PASSWORD,
            "",
            "",
            "",
            "",
            "abc",
            None,
        );
        assert!(!bad_stream.ok);
        assert_eq!(bad_stream.error, "TCP 流编号必须是数字");

        let empty = FakeFields { rows: Vec::new() };
        let no_payload = decrypt_capture_with(
            Some(&empty),
            "fake.pcap",
            None,
            PASSWORD,
            "",
            "",
            "",
            "",
            "",
            None,
        );
        assert!(!no_payload.ok);
        assert_eq!(no_payload.error, "流量包中没有 TCP 载荷");

        let ok = decrypt_capture_with(
            Some(&fake),
            "fake.pcap",
            None,
            PASSWORD,
            "",
            "",
            "",
            "",
            "0",
            None,
        );
        assert!(ok.ok, "{}", ok.error);
        assert_eq!(ok.decrypted, 4);
    }

    #[test]
    fn read_keys_file_missing_and_garbage() {
        assert!(read_keys_file(Path::new("/nonexistent-job/smb3_keys.txt")).is_empty());
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("smb3_keys.txt");
        fs::write(&path, b"\xff\xfe\x00\x01 not utf-8 at all").unwrap();
        assert!(read_keys_file(&path).is_empty());
        let key_hex = hex::encode(session_key());
        fs::write(
            &path,
            format!(
                "# stream\tsession_id\tcipher\tkey_source\tsession_key\tcipher_key\tuser\tdomain\n\
                 \n\
                 # 注释行\t也跳过\n\
                 这不是表格\n\
                 3\t0x4000\tAES-GCM\t会话密钥:direct\t{key_hex}\t{key_hex}\talice\tCORP\n\
                 7\t0x41\tAES-CCM\n"
            ),
        )
        .unwrap();
        let rows = read_keys_file(&path);
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0].stream, "3");
        assert_eq!(rows[0].session_key, key_hex);
        assert_eq!(rows[0].user, "alice");
        assert_eq!(rows[0].domain, "CORP");
        assert_eq!(rows[1].cipher, "AES-CCM");
        assert_eq!(rows[1].session_key, "");
        assert_eq!(rows[1].domain, "");
    }

    #[test]
    fn decrypt_capture_wrapper_reports_missing_tshark() {
        let dir = tempfile::tempdir().unwrap();
        let config = std::sync::Arc::new(fnet_core::config::Config::new(Some(
            dir.path().join("config.ini"),
        )));
        let log = std::sync::Arc::new(fnet_core::logger::JobLog::new("t", 100));
        let ctx = FeatureContext::new(
            config,
            log,
            None,
            "fake.pcap".into(),
            serde_json::Map::new(),
            None,
            CancelToken::new(),
            dir.path().to_path_buf(),
            "pcap".into(),
        );
        let result = decrypt_capture(&ctx, PASSWORD, "", "", "", "", "", None);
        assert!(!result.ok);
        assert_eq!(result.error, "未找到 tshark，无法读取流量包");
    }
}
