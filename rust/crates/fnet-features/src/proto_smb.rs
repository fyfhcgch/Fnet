//! SMB2/SMB3 wire decoding and protocol analysis.
//!
//! Port of ``fnet/utils/smb.py``, ``fnet/features/smb.py``,
//! ``fnet/features/smb_intel.py`` and ``fnet/features/smb_password.py``.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::OnceLock;

use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use fnet_core::pcap::payload_text_bytes;
use regex::Regex;

use crate::crypto_w1e::{decode_utf16le_ignore, decode_utf16le_replace, md5_hex};
use crate::streams::{matched_streams, protocol_streams, report_non_default, StreamData};

pub const SMB2_MAGIC: &[u8] = b"\xfeSMB";
pub const SMB1_MAGIC: &[u8] = b"\xffSMB";
pub const SMB3_TRANSFORM: &[u8] = b"\xfdSMB";
pub const SMB3_COMPRESSED: &[u8] = b"\xfcSMB";
pub const NTLMSSP: &[u8] = b"NTLMSSP\0";
pub const MAX_MESSAGE: usize = 8 * 1024 * 1024;
pub const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;
pub const SHAREFLAG_ENCRYPT_DATA: u32 = 0x00000800;
pub const GLOBAL_CAP_ENCRYPTION: u32 = 0x00000040;

pub fn smb2_command_name(value: i32) -> Option<&'static str> {
    match value {
        0 => Some("NEGOTIATE"),
        1 => Some("SESSION_SETUP"),
        2 => Some("LOGOFF"),
        3 => Some("TREE_CONNECT"),
        4 => Some("TREE_DISCONNECT"),
        5 => Some("CREATE"),
        6 => Some("CLOSE"),
        7 => Some("FLUSH"),
        8 => Some("READ"),
        9 => Some("WRITE"),
        10 => Some("LOCK"),
        11 => Some("IOCTL"),
        12 => Some("CANCEL"),
        13 => Some("KEEPALIVE"),
        14 => Some("FIND"),
        15 => Some("NOTIFY"),
        16 => Some("GETINFO"),
        17 => Some("SETINFO"),
        18 => Some("BREAK"),
        19 => Some("SERVER_NOTIFY"),
        _ => None,
    }
}

pub fn command_name(value: i32) -> String {
    if value >= 0 {
        smb2_command_name(value)
            .map(str::to_string)
            .unwrap_or_else(|| format!("CMD_{value}"))
    } else {
        value.to_string()
    }
}

pub fn fsctl_name(code: u32) -> &'static str {
    match code {
        0x00060194 => "DFS_GET_REFERRALS",
        0x000601B0 => "DFS_GET_REFERRALS_EX",
        0x0011C017 => "PIPE_TRANSCEIVE",
        0x0011400C => "PIPE_PEEK",
        0x001401FC => "QUERY_NETWORK_INTERFACE_INFO",
        0x00140204 => "VALIDATE_NEGOTIATE_INFO",
        0x000900C0 => "SRV_COPYCHUNK",
        0x000900A4 => "SRV_ENUMERATE_SNAPSHOTS",
        _ => "",
    }
}

pub fn dialect_name(dialect: u16) -> Option<&'static str> {
    match dialect {
        0x0202 => Some("SMB 2.0.2"),
        0x0210 => Some("SMB 2.1"),
        0x0300 => Some("SMB 3.0"),
        0x0302 => Some("SMB 3.0.2"),
        0x0311 => Some("SMB 3.1.1"),
        _ => None,
    }
}

pub fn dialect_label(dialect: u16) -> String {
    dialect_name(dialect)
        .map(str::to_string)
        .unwrap_or_else(|| format!("0x{dialect:04x}"))
}

#[derive(Debug, Clone, Default)]
pub struct Smb2Message {
    pub protocol: String,
    pub command: i32,
    pub command_name: String,
    pub status: u32,
    pub flags: u32,
    pub message_id: u64,
    pub session_id: u64,
    pub tree_id: u32,
    pub credit: u16,
    pub offset: usize,
    pub frame: String,
    pub body: Vec<u8>,
    pub share: String,
    pub share_type: String,
    pub share_flags: u32,
    pub file_name: String,
    pub file_id: Vec<u8>,
    pub file_attributes: u32,
    pub create_options: u32,
    pub read_data: Vec<u8>,
    pub write_data: Vec<u8>,
    pub file_offset: u64,
    pub ctl_code: u32,
    pub ctl_name: String,
    pub ioctl_input: Vec<u8>,
    pub ioctl_output: Vec<u8>,
    pub dfs_paths: Vec<String>,
    pub security_blob: Vec<u8>,
    pub user: String,
    pub domain: String,
    pub workstation: String,
    pub auth_package: String,
    pub dialects: Vec<u16>,
    pub dialect: u16,
    pub capabilities: u32,
    pub security_mode: u16,
    pub encrypted: bool,
    pub compressed: bool,
    pub original_size: u32,
    pub raw: Vec<u8>,
    pub signature: Vec<u8>,
    pub nonce: Vec<u8>,
    pub transform_flags: u16,
    pub compression: String,
}

impl Smb2Message {
    pub fn success(&self) -> bool {
        self.status == 0
    }

    pub fn is_response(&self) -> bool {
        self.flags & 0x1 != 0
    }

    pub fn is_failure(&self) -> bool {
        self.status != 0 && self.status != 0x80000000
    }

    pub fn status_text(&self) -> String {
        if self.status != 0 {
            format!("{:#010x}", self.status)
        } else {
            "0".to_string()
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct NtlmType3 {
    pub user: String,
    pub domain: String,
    pub workstation: String,
    pub lm: Vec<u8>,
    pub nt: Vec<u8>,
    pub nt_proof: Vec<u8>,
    pub session_key: Vec<u8>,
    pub flags: u32,
}

pub fn utf16(data: &[u8]) -> String {
    let mut text = if data.len() % 2 == 1 {
        let mut decoded = decode_utf16le_replace(&data[..data.len() - 1]);
        decoded.push('\u{FFFD}');
        decoded
    } else {
        decode_utf16le_replace(data)
    };
    while text.ends_with('\0') {
        text.pop();
    }
    text
}

fn u16_le(data: &[u8], offset: usize) -> u16 {
    if offset + 2 > data.len() {
        return 0;
    }
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn u32_le(data: &[u8], offset: usize) -> u32 {
    if offset + 4 > data.len() {
        return 0;
    }
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn u64_le(data: &[u8], offset: usize) -> u64 {
    if offset + 8 > data.len() {
        return 0;
    }
    u64::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ])
}

fn safe_slice(data: &[u8], start: usize, end: usize) -> &[u8] {
    if start >= data.len() || end <= start {
        return &[];
    }
    &data[start..end.min(data.len())]
}

fn find_subslice(data: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start > data.len() {
        return None;
    }
    data[start..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|position| start + position)
}

pub fn iter_nbss(data: &[u8]) -> Vec<(&[u8], usize)> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    let length = data.len();
    while offset < length {
        if offset + 8 <= length
            && data[offset] == 0
            && matches!(data[offset + 4], 0xfe | 0xff | 0xfd | 0xfc)
        {
            let size = ((data[offset + 1] as usize) << 16)
                | ((data[offset + 2] as usize) << 8)
                | (data[offset + 3] as usize);
            if size >= 1 && size <= MAX_MESSAGE && offset + 4 + size <= length {
                out.push((&data[offset + 4..offset + 4 + size], offset + 4));
                offset += 4 + size;
                continue;
            }
        }
        if let Some(magic) = data.get(offset..offset + 4) {
            if magic == SMB2_MAGIC
                || magic == SMB1_MAGIC
                || magic == SMB3_TRANSFORM
                || magic == SMB3_COMPRESSED
            {
                out.push((&data[offset..], offset));
                return out;
            }
        }
        let Some(next_offset) = find_subslice(data, SMB2_MAGIC, offset + 1) else {
            return out;
        };
        offset = next_offset;
    }
    out
}

pub fn ntlm_type3(blob: &[u8]) -> Option<NtlmType3> {
    if blob.len() < 64 || !blob.starts_with(NTLMSSP) {
        return None;
    }
    if u32_le(blob, 8) != 3 {
        return None;
    }
    let read = |length_at: usize, offset_at: usize| -> Vec<u8> {
        let length = u16_le(blob, length_at) as usize;
        let offset = u32_le(blob, offset_at) as usize;
        if length == 0 || offset == 0 || offset + length > blob.len() {
            return Vec::new();
        }
        blob[offset..offset + length].to_vec()
    };
    let nt = read(20, 24);
    let nt_proof = if nt.len() > 24 {
        nt[..16].to_vec()
    } else {
        Vec::new()
    };
    Some(NtlmType3 {
        user: utf16(&read(36, 40)),
        domain: utf16(&read(28, 32)),
        workstation: utf16(&read(44, 48)),
        lm: read(12, 16),
        nt,
        nt_proof,
        session_key: read(52, 56),
        flags: u32_le(blob, 60),
    })
}

pub fn find_ntlm_type3(blob: &[u8]) -> Option<NtlmType3> {
    let mut pos = find_subslice(blob, NTLMSSP, 0);
    while let Some(index) = pos {
        if let Some(found) = ntlm_type3(&blob[index..]) {
            return Some(found);
        }
        pos = find_subslice(blob, NTLMSSP, index + NTLMSSP.len());
    }
    None
}

fn parse_transform(payload: &[u8], offset: usize) -> Smb2Message {
    let original_size = u32_le(payload, 36);
    let session_id = if payload.len() >= 52 {
        u64_le(payload, 44)
    } else {
        0
    };
    Smb2Message {
        protocol: "SMB3-Transform".into(),
        command: -1,
        command_name: "ENCRYPTED".into(),
        encrypted: true,
        original_size,
        session_id,
        offset,
        raw: payload.to_vec(),
        signature: payload.get(4..20).unwrap_or(&[]).to_vec(),
        nonce: payload.get(20..36).unwrap_or(&[]).to_vec(),
        transform_flags: u16_le(payload, 42),
        ..Default::default()
    }
}

fn parse_compressed(payload: &[u8], offset: usize) -> Smb2Message {
    let algorithm = u16_le(payload, 8);
    let compression = match algorithm {
        0 => "NONE",
        1 => "LZNT1",
        2 => "LZ77",
        3 => "LZ77+Huffman",
        _ => "",
    };
    let compression = if compression.is_empty() {
        format!("0x{algorithm:04x}")
    } else {
        compression.to_string()
    };
    Smb2Message {
        protocol: "SMB3-Compressed".into(),
        command: -1,
        command_name: "COMPRESSED".into(),
        compressed: true,
        original_size: u32_le(payload, 4),
        offset,
        raw: payload.to_vec(),
        session_id: if payload.len() >= 20 {
            u64_le(payload, 12)
        } else {
            0
        },
        compression,
        ..Default::default()
    }
}

pub fn parse_packet(payload: &[u8], offset: usize) -> Vec<Smb2Message> {
    if payload.starts_with(SMB3_TRANSFORM) {
        return vec![parse_transform(payload, offset)];
    }
    if payload.starts_with(SMB3_COMPRESSED) {
        return vec![parse_compressed(payload, offset)];
    }
    if payload.starts_with(SMB1_MAGIC) {
        let command = payload.get(4).copied().unwrap_or(0) as i32;
        return vec![Smb2Message {
            protocol: "SMB1".into(),
            command,
            command_name: format!("SMB1_CMD_{command}"),
            status: u32_le(payload, 5),
            offset,
            ..Default::default()
        }];
    }
    if !payload.starts_with(SMB2_MAGIC) {
        return Vec::new();
    }
    let mut messages = Vec::new();
    let mut base = 0usize;
    while base + 64 <= payload.len() {
        let header = &payload[base..base + 64];
        let next_command = u32_le(header, 20) as usize;
        let mut body_end = if next_command != 0 {
            base + next_command
        } else {
            payload.len()
        };
        if body_end <= base || body_end > payload.len() {
            body_end = payload.len();
        }
        let command = u16_le(header, 12) as i32;
        let mut message = Smb2Message {
            protocol: "SMB2".into(),
            command,
            command_name: command_name(command),
            status: u32_le(header, 8),
            flags: u32_le(header, 16),
            message_id: u64_le(header, 24),
            session_id: u64_le(header, 40),
            tree_id: u32_le(header, 36),
            credit: u16_le(header, 14),
            offset: offset + base,
            body: payload[base + 64..body_end].to_vec(),
            raw: payload[base..body_end].to_vec(),
            ..Default::default()
        };
        parse_body(&mut message);
        messages.push(message);
        if next_command == 0 {
            break;
        }
        base += next_command;
    }
    messages
}

fn parse_body(message: &mut Smb2Message) {
    let body = message.body.clone();
    match message.command {
        0 => {
            if message.is_response() {
                message.security_mode = u16_le(&body, 2);
                message.dialect = u16_le(&body, 4);
                message.capabilities = u32_le(&body, 24);
            } else {
                let count = u16_le(&body, 2) as usize;
                message.dialects = (0..count.min(64))
                    .map(|index| u16_le(&body, 36 + index * 2))
                    .collect();
            }
        }
        1 => {
            let security_offset = u16_le(&body, 12) as usize;
            let security_length = u16_le(&body, 14) as usize;
            if security_offset >= 64 && security_length != 0 {
                let index = security_offset - 64;
                message.security_blob = safe_slice(&body, index, index + security_length).to_vec();
                if message.security_blob.starts_with(NTLMSSP) {
                    message.auth_package = "NTLMSSP".into();
                    if let Some(found) = ntlm_type3(&message.security_blob) {
                        message.user = found.user;
                        message.domain = found.domain;
                        message.workstation = found.workstation;
                    }
                } else if find_subslice(
                    &message.security_blob,
                    &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02],
                    0,
                )
                .is_some()
                {
                    message.auth_package = "Kerberos".into();
                }
            }
        }
        3 => {
            if message.is_response() {
                message.share_type = if body.get(2..4) == Some(b"\x02\x00") {
                    "pipe".into()
                } else {
                    "disk".into()
                };
                message.share_flags = u32_le(&body, 4);
            } else {
                let path_offset = u16_le(&body, 4) as usize;
                let path_length = u16_le(&body, 6) as usize;
                if path_offset >= 64 && path_length != 0 {
                    let index = path_offset - 64;
                    message.share = utf16(safe_slice(&body, index, index + path_length));
                }
            }
        }
        5 => {
            if message.is_response() {
                message.file_id = body.get(64..80).unwrap_or(&[]).to_vec();
                message.file_attributes = u32_le(&body, 56);
            } else {
                message.file_attributes = u32_le(&body, 28);
                message.create_options = u32_le(&body, 40);
                let name_offset = u16_le(&body, 44) as usize;
                let name_length = u16_le(&body, 46) as usize;
                if name_offset >= 64 && name_length != 0 {
                    let index = name_offset - 64;
                    message.file_name = utf16(safe_slice(&body, index, index + name_length));
                }
            }
        }
        8 => {
            if message.is_response() {
                let data_offset = body.get(2).copied().unwrap_or(0) as usize;
                let data_length = u32_le(&body, 4) as usize;
                if data_offset >= 64 && data_length != 0 {
                    let index = data_offset - 64;
                    message.read_data =
                        safe_slice(&body, index, index + data_length).to_vec();
                }
            } else {
                message.file_offset = u64_le(&body, 8);
                message.file_id = body.get(16..32).unwrap_or(&[]).to_vec();
            }
        }
        9 => {
            if !message.is_response() {
                let data_offset = u16_le(&body, 2) as usize;
                let length = u32_le(&body, 4) as usize;
                message.file_offset = u64_le(&body, 8);
                message.file_id = body.get(16..32).unwrap_or(&[]).to_vec();
                if data_offset >= 64 && length != 0 {
                    let index = data_offset - 64;
                    message.write_data = safe_slice(&body, index, index + length).to_vec();
                }
            } else {
                message.file_offset = u64_le(&body, 8);
            }
        }
        11 => {
            message.ctl_code = u32_le(&body, 4);
            message.ctl_name = fsctl_name(message.ctl_code).to_string();
            message.file_id = body.get(8..24).unwrap_or(&[]).to_vec();
            if !message.is_response() {
                let input_offset = u32_le(&body, 24) as usize;
                let input_count = u32_le(&body, 28) as usize;
                if input_offset >= 64 && input_count != 0 {
                    let index = input_offset - 64;
                    message.ioctl_input =
                        safe_slice(&body, index, index + input_count).to_vec();
                }
            } else {
                let output_offset = u32_le(&body, 36) as usize;
                let output_count = u32_le(&body, 40) as usize;
                if output_offset >= 64 && output_count != 0 {
                    let index = output_offset - 64;
                    message.ioctl_output =
                        safe_slice(&body, index, index + output_count).to_vec();
                    if message.ctl_code == 0x00060194 || message.ctl_code == 0x000601B0 {
                        message.dfs_paths = dfs_paths(&message.ioctl_output);
                    }
                }
            }
        }
        _ => {}
    }
}

fn dfs_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\\\\(?:[A-Za-z0-9._$-]+)\\[A-Za-z0-9._$-]+").unwrap())
}

fn utf8_ignore(data: &[u8]) -> String {
    let mut out = String::new();
    let mut slice = data;
    loop {
        match std::str::from_utf8(slice) {
            Ok(text) => {
                out.push_str(text);
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                if valid > 0 {
                    if let Ok(text) = std::str::from_utf8(&slice[..valid]) {
                        out.push_str(text);
                    }
                }
                let skip = error.error_len().unwrap_or(slice.len() - valid);
                let next = valid + skip;
                if next >= slice.len() {
                    break;
                }
                slice = &slice[next..];
            }
        }
    }
    out
}

pub fn dfs_paths(data: &[u8]) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    if data.is_empty() {
        return paths;
    }
    let text = decode_utf16le_ignore(data);
    for found in dfs_re().find_iter(&text) {
        let value = found.as_str().to_string();
        if !paths.contains(&value) {
            paths.push(value);
        }
    }
    if paths.is_empty() {
        let decoded = utf8_ignore(data);
        for found in dfs_re().find_iter(&decoded) {
            let value = found.as_str().to_string();
            if !paths.contains(&value) {
                paths.push(value);
            }
        }
    }
    paths
}

pub fn parse_messages(data: &[u8]) -> Vec<Smb2Message> {
    let mut messages = Vec::new();
    for (payload, offset) in iter_nbss(data) {
        messages.extend(parse_packet(payload, offset));
    }
    messages
}

pub fn is_pipe(message: &Smb2Message) -> bool {
    let name = if !message.file_name.is_empty() {
        message.file_name.clone()
    } else {
        message.share.clone()
    };
    let upper = name.to_uppercase();
    upper.starts_with("IPC$") || upper.contains("\\PIPE\\")
}

fn pipe_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)pipe\\(.+)$").unwrap())
}

pub fn normalize_pipe(name: &str) -> String {
    let text = name.trim_matches('\\');
    if let Some(captures) = pipe_re().captures(text) {
        if let Some(group) = captures.get(1) {
            return group.as_str().to_string();
        }
    }
    text.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileKey {
    pub session_id: u64,
    pub tree_id: u32,
    pub file_id: Vec<u8>,
}

pub fn file_id_key(message: &Smb2Message) -> FileKey {
    FileKey {
        session_id: message.session_id,
        tree_id: message.tree_id,
        file_id: message.file_id.clone(),
    }
}

pub fn decode_status(status: u32) -> String {
    match status {
        0x00000000 => "STATUS_SUCCESS".into(),
        0xC0000022 => "STATUS_ACCESS_DENIED".into(),
        0xC0000034 => "STATUS_OBJECT_NAME_NOT_FOUND".into(),
        0xC0000035 => "STATUS_OBJECT_NAME_COLLISION".into(),
        0xC00000CC => "STATUS_BAD_NETWORK_NAME".into(),
        0xC0000120 => "STATUS_CANCELLED".into(),
        0xC0000205 => "STATUS_INSUFF_SERVER_RESOURCES".into(),
        0xC00000AC => "STATUS_PIPE_NOT_AVAILABLE".into(),
        other => format!("{other:#010x}"),
    }
}

fn safe_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[^A-Za-z0-9._-]+").unwrap())
}

pub fn safe_name(value: &str, fallback: &str) -> String {
    let replaced = value.replace('\\', "/");
    let base = replaced.rsplit('/').next().unwrap_or("");
    let sanitized = safe_name_re().replace_all(base, "_");
    let trimmed = sanitized.trim_matches(|ch| ch == '.' || ch == '_');
    let chosen = if trimmed.is_empty() { fallback } else { trimmed };
    chosen.chars().take(80).collect()
}

fn frame_number(frame: &str) -> i64 {
    frame.trim().parse::<i64>().unwrap_or(1_000_000_000)
}

#[derive(Debug, Clone, Default)]
pub struct FileEntry {
    pub name: String,
    pub share: String,
    pub write: Vec<(u64, Vec<u8>)>,
    pub read: Vec<(u64, Vec<u8>)>,
    pub frame: String,
    pub pipe: bool,
    pub stream: String,
}

fn file_entry<'a>(
    files: &'a mut Vec<(FileKey, FileEntry)>,
    key: &FileKey,
) -> &'a mut FileEntry {
    if let Some(position) = files.iter().position(|(item, _)| item == key) {
        return &mut files[position].1;
    }
    files.push((key.clone(), FileEntry::default()));
    let position = files.len() - 1;
    &mut files[position].1
}

fn store_offset(store: &mut Vec<(u64, Vec<u8>)>, offset: u64, data: Vec<u8>) {
    if let Some(entry) = store.iter_mut().find(|(item, _)| *item == offset) {
        entry.1 = data;
    } else {
        store.push((offset, data));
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

#[derive(Debug, Clone, Default)]
struct StreamMeta {
    stream: String,
    client: String,
    server: String,
    dialects: Vec<String>,
    security_mode: u16,
    capabilities: u32,
}

struct EncryptedInfo {
    stream: String,
    client: String,
    server: String,
    count: usize,
    bytes: usize,
    first_frame: String,
    session_id: String,
    nonce: String,
    flags: Vec<u16>,
}

struct CompressedInfo {
    stream: String,
    #[allow(dead_code)]
    client: String,
    server: String,
    count: usize,
    bytes: usize,
    first_frame: String,
    algorithm: String,
    original_size: u32,
}

#[derive(Debug, Clone, Default)]
pub struct Identity {
    pub stream: String,
    pub account: String,
    pub user: String,
    pub domain: String,
    pub frame: String,
    pub auth: String,
    pub hash: String,
}

fn ntlmv2_hash_line(blob: &[u8], challenge: &[u8]) -> String {
    if challenge.len() != 8 {
        return String::new();
    }
    let auth = ntlm_type3(blob).unwrap_or_default();
    let nt = auth.nt;
    if nt.len() <= 24 {
        return String::new();
    }
    format!(
        "{}::{}:{}:{}:{}",
        auth.user,
        auth.domain,
        hex::encode(challenge),
        hex::encode(&nt[..16]),
        hex::encode(&nt[16..])
    )
}

fn scan_flags(
    ctx: &mut FeatureContext,
    seen: &mut HashSet<(String, String)>,
    data: &[u8],
    frame: &str,
    detail: &str,
) {
    for flag in find_flags(&payload_text_bytes(data)) {
        let key = (frame.to_string(), flag.clone());
        if !seen.insert(key) {
            continue;
        }
        ctx.report(&format!("发现 flag: {flag}"), "good");
        ctx.add_finding("flag", &flag, frame, detail, "good", None);
    }
}

pub fn analyze_smb(ctx: &mut FeatureContext) {
    let streams = matched_streams(ctx, "smb2");
    if streams.is_empty() {
        ctx.report("没有发现 SMB 流量", "warn");
        return;
    }
    report_non_default(ctx, &streams, "SMB2", "smb2");

    let mut shares: HashMap<u32, String> = HashMap::new();
    let mut share_types: HashMap<u32, String> = HashMap::new();
    let mut encrypted_shares: HashSet<String> = HashSet::new();
    let mut users: Vec<String> = Vec::new();
    let mut dialects: Vec<String> = Vec::new();
    let mut files: Vec<(FileKey, FileEntry)> = Vec::new();
    let mut pipes: Vec<String> = Vec::new();
    let mut dfs_all: Vec<String> = Vec::new();
    let mut encrypted_streams: Vec<(String, EncryptedInfo)> = Vec::new();
    let mut compressed_streams: Vec<(String, CompressedInfo)> = Vec::new();
    let mut stream_meta: Vec<StreamMeta> = Vec::new();
    let mut challenges: HashMap<String, Vec<u8>> = HashMap::new();
    let mut identities: HashMap<String, Identity> = HashMap::new();
    let mut seen_flags: HashSet<(String, String)> = HashSet::new();

    let mut groups: Vec<(String, Vec<&StreamData>)> = Vec::new();
    for stream in &streams {
        if let Some((_, group)) = groups.iter_mut().find(|(sid, _)| *sid == stream.stream) {
            group.push(stream);
        } else {
            groups.push((stream.stream.clone(), vec![stream]));
        }
    }

    for (index, (_sid, group)) in groups.iter().enumerate() {
        if ctx.check_cancel().is_err() {
            return;
        }
        ctx.set_progress((index as f64 / groups.len() as f64 * 90.0) as i32);
        for stream in group {
            if stream.gaps > 0 {
                ctx.report(
                    &format!(
                        "SMB 流 {} 存在 {} 处序列空洞，文件还原可能不完整",
                        stream.stream, stream.gaps
                    ),
                    "warn",
                );
            }
        }
        let mut combined: Vec<(i64, String, String, Smb2Message)> = Vec::new();
        for stream in group {
            let direction = stream.direction();
            for message in parse_messages(&stream.data) {
                let frame = stream.frame_at(message.offset);
                combined.push((frame_number(&frame), frame, direction.clone(), message));
            }
        }
        combined.sort_by_key(|item| item.0);

        let mut create_names: HashMap<u64, String> = HashMap::new();
        let mut pending_shares: HashMap<u64, String> = HashMap::new();
        let mut read_ranges: HashMap<u64, (FileKey, u64)> = HashMap::new();
        let mut endpoints: HashMap<String, String> = HashMap::new();
        for stream in group {
            endpoints.insert(stream.direction(), format!("{}:{}", stream.src, stream.sport));
        }
        let stream_id = group[0].stream.clone();
        let meta_idx = if let Some(position) = stream_meta
            .iter()
            .position(|item| item.stream == stream_id)
        {
            position
        } else {
            stream_meta.push(StreamMeta {
                stream: stream_id.clone(),
                ..Default::default()
            });
            stream_meta.len() - 1
        };
        let mut meta = stream_meta[meta_idx].clone();

        for (_sort, _frame, direction, message) in &combined {
            if message.command == 0 && !message.is_response() && meta.client.is_empty() {
                meta.client = endpoints
                    .get(direction)
                    .cloned()
                    .unwrap_or_else(|| direction.clone());
            } else if message.command == 0 && message.is_response() {
                if meta.server.is_empty() {
                    meta.server = endpoints
                        .get(direction)
                        .cloned()
                        .unwrap_or_else(|| direction.clone());
                }
                if meta.security_mode == 0 {
                    meta.security_mode = message.security_mode;
                }
                if meta.capabilities == 0 {
                    meta.capabilities = message.capabilities;
                }
            }
        }

        for (_sort, frame, direction, message) in combined {
            if ctx.check_cancel().is_err() {
                return;
            }
            if message.encrypted {
                let nonce = hex::encode(&message.nonce[..message.nonce.len().min(12)]);
                let session_id = format!("{:#x}", message.session_id);
                if let Some((_, info)) = encrypted_streams
                    .iter_mut()
                    .find(|(sid, _)| *sid == stream_id)
                {
                    info.count += 1;
                    info.bytes += message.raw.len();
                    if !info.flags.contains(&message.transform_flags) {
                        info.flags.push(message.transform_flags);
                    }
                } else {
                    encrypted_streams.push((
                        stream_id.clone(),
                        EncryptedInfo {
                            stream: stream_id.clone(),
                            client: meta.client.clone(),
                            server: meta.server.clone(),
                            count: 1,
                            bytes: message.raw.len(),
                            first_frame: frame.clone(),
                            session_id,
                            nonce,
                            flags: vec![message.transform_flags],
                        },
                    ));
                }
                continue;
            }
            if message.compressed {
                let algorithm = if message.compression.is_empty() {
                    "?".to_string()
                } else {
                    message.compression.clone()
                };
                if let Some((_, info)) = compressed_streams
                    .iter_mut()
                    .find(|(sid, _)| *sid == stream_id)
                {
                    info.count += 1;
                    info.bytes += message.raw.len();
                } else {
                    compressed_streams.push((
                        stream_id.clone(),
                        CompressedInfo {
                            stream: stream_id.clone(),
                            client: meta.client.clone(),
                            server: meta.server.clone(),
                            count: 1,
                            bytes: message.raw.len(),
                            first_frame: frame.clone(),
                            algorithm,
                            original_size: message.original_size,
                        },
                    ));
                }
                continue;
            }

            let command = message.command_name.clone();
            if command == "NEGOTIATE" {
                if message.is_response() && message.dialect != 0 {
                    let name = dialect_label(message.dialect);
                    if !dialects.contains(&name) {
                        dialects.push(name.clone());
                    }
                    if !meta.dialects.contains(&name) {
                        meta.dialects.push(name);
                    }
                }
                for dialect in &message.dialects {
                    let name = dialect_label(*dialect);
                    if !dialects.contains(&name) {
                        dialects.push(name.clone());
                    }
                    if !meta.dialects.contains(&name) {
                        meta.dialects.push(name);
                    }
                }
            } else if command == "SESSION_SETUP" {
                if message.is_response() && message.security_blob.starts_with(NTLMSSP) {
                    if let Some(challenge) = message.security_blob.get(24..32) {
                        if challenge.len() == 8 {
                            challenges.insert(stream_id.clone(), challenge.to_vec());
                        }
                    }
                }
                if !message.user.is_empty() || !message.domain.is_empty() {
                    let account = if !message.domain.is_empty() {
                        format!("{}\\{}", message.domain, message.user)
                    } else {
                        message.user.clone()
                    };
                    let challenge = challenges
                        .get(&stream_id)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let hash_line = ntlmv2_hash_line(&message.security_blob, challenge);
                    let identity = identities
                        .entry(stream_id.clone())
                        .or_insert_with(|| Identity {
                            stream: stream_id.clone(),
                            ..Default::default()
                        });
                    identity.account = account.clone();
                    identity.user = message.user.clone();
                    identity.domain = message.domain.clone();
                    identity.frame = frame.clone();
                    if !message.auth_package.is_empty() {
                        identity.auth = message.auth_package.clone();
                    }
                    if !hash_line.is_empty() {
                        identity.hash = hash_line.clone();
                    }
                    let auth_value = identity.auth.clone();
                    let server_value = meta.server.clone();
                    if !users.contains(&account) {
                        users.push(account.clone());
                        ctx.report(
                            &format!(
                                "帧 {frame} SMB 会话认证 [{direction}] 账号={account} 包={}",
                                if message.auth_package.is_empty() {
                                    "?"
                                } else {
                                    &message.auth_package
                                }
                            ),
                            "good",
                        );
                        let mut extra = std::collections::BTreeMap::new();
                        extra.insert("protocol".into(), "smb2".into());
                        extra.insert("account".into(), account.clone());
                        extra.insert("user".into(), message.user.clone());
                        extra.insert("domain".into(), message.domain.clone());
                        extra.insert("workstation".into(), message.workstation.clone());
                        extra.insert("auth".into(), message.auth_package.clone());
                        extra.insert("stream".into(), stream_id.clone());
                        extra.insert("server".into(), server_value);
                        if !hash_line.is_empty() {
                            extra.insert("hash".into(), hash_line.clone());
                            extra.insert("mode".into(), "5600".into());
                        }
                        ctx.add_finding(
                            "credential",
                            &format!("SMB 账号 {account}"),
                            &frame,
                            &format!(
                                "user={} domain={} workstation={} stream={stream_id}",
                                message.user, message.domain, message.workstation
                            ),
                            "good",
                            Some(extra),
                        );
                        if !hash_line.is_empty() {
                            let mut extra = std::collections::BTreeMap::new();
                            extra.insert("protocol".into(), "smb2".into());
                            extra.insert("account".into(), account.clone());
                            extra.insert("user".into(), message.user.clone());
                            extra.insert("domain".into(), message.domain.clone());
                            extra.insert("stream".into(), stream_id.clone());
                            extra.insert("hash".into(), hash_line.clone());
                            extra.insert("mode".into(), "5600".into());
                            ctx.add_finding(
                                "hash",
                                &format!("SMB NetNTLMv2 {account}"),
                                &frame,
                                &hash_line,
                                "good",
                                Some(extra),
                            );
                        }
                    }
                    let _ = auth_value;
                }
            } else if command == "TREE_CONNECT" {
                if !message.is_response() && !message.share.is_empty() {
                    pending_shares.insert(message.message_id, message.share.clone());
                    if !shares.contains_key(&message.tree_id) {
                        shares.insert(message.tree_id, message.share.clone());
                    }
                    ctx.report(
                        &format!("帧 {frame} 连接共享 {} [{direction}]", message.share),
                        "info",
                    );
                    let mut extra = std::collections::BTreeMap::new();
                    extra.insert("protocol".into(), "smb2".into());
                    extra.insert("share".into(), message.share.clone());
                    extra.insert("stream".into(), stream_id.clone());
                    extra.insert("server".into(), meta.server.clone());
                    extra.insert("client".into(), meta.client.clone());
                    extra.insert("dialect".into(), meta.dialects.join(", "));
                    ctx.add_finding(
                        "protocol",
                        &format!("SMB 共享 {}", message.share),
                        &frame,
                        "",
                        "info",
                        Some(extra),
                    );
                } else if message.is_response() {
                    let share = pending_shares
                        .get(&message.message_id)
                        .cloned()
                        .unwrap_or_else(|| {
                            shares.get(&message.tree_id).cloned().unwrap_or_default()
                        });
                    if message.share_type == "pipe" {
                        share_types.insert(message.tree_id, "pipe".into());
                    }
                    if !share.is_empty() && !shares.contains_key(&message.tree_id) {
                        shares.insert(message.tree_id, share.clone());
                    }
                    if message.share_flags & SHAREFLAG_ENCRYPT_DATA != 0 && !share.is_empty() {
                        encrypted_shares.insert(share.clone());
                        ctx.report(
                            &format!("共享 {share} 要求加密 (SHARE FLAG ENCRYPT_DATA)"),
                            "warn",
                        );
                        let mut extra = std::collections::BTreeMap::new();
                        extra.insert("protocol".into(), "smb2".into());
                        extra.insert("share".into(), share.clone());
                        extra.insert("stream".into(), stream_id.clone());
                        extra.insert("server".into(), meta.server.clone());
                        extra.insert("encrypted".into(), "True".into());
                        extra.insert(
                            "share_flags".into(),
                            format!("0x{:08x}", message.share_flags),
                        );
                        ctx.add_finding(
                            "protocol",
                            &format!("SMB 共享要求加密 {share}"),
                            &frame,
                            "",
                            "warn",
                            Some(extra),
                        );
                    }
                }
            } else if command == "CREATE" {
                if !message.is_response() && !message.file_name.is_empty() {
                    create_names.insert(message.message_id, message.file_name.clone());
                    let share = shares
                        .get(&message.tree_id)
                        .cloned()
                        .unwrap_or_default();
                    let pipe = is_pipe(&message)
                        || share_types.get(&message.tree_id).map(String::as_str) == Some("pipe");
                    if pipe {
                        let pipe_name = normalize_pipe(&message.file_name);
                        let label = if !share.is_empty() {
                            format!("{share}\\{}", message.file_name)
                        } else {
                            message.file_name.clone()
                        };
                        if !pipes.contains(&label) {
                            pipes.push(label.clone());
                        }
                        ctx.report(&format!("帧 {frame} 打开命名管道 {label}"), "info");
                        let mut extra = std::collections::BTreeMap::new();
                        extra.insert("protocol".into(), "smb2".into());
                        extra.insert("pipe".into(), pipe_name.clone());
                        extra.insert("share".into(), share.clone());
                        extra.insert("stream".into(), stream_id.clone());
                        extra.insert("server".into(), meta.server.clone());
                        ctx.add_finding(
                            "protocol",
                            &format!("SMB 命名管道 {pipe_name}"),
                            &frame,
                            "",
                            "info",
                            Some(extra),
                        );
                    } else {
                        let key = file_id_key(&message);
                        let entry = file_entry(&mut files, &key);
                        entry.name = message.file_name.clone();
                        entry.share = share.clone();
                        entry.pipe = false;
                        entry.stream = stream_id.clone();
                        if entry.frame.is_empty() {
                            entry.frame = frame.clone();
                        }
                        ctx.report(
                            &format!(
                                "帧 {frame} 打开文件 {share}\\{}",
                                message.file_name
                            ),
                            "info",
                        );
                    }
                } else if message.is_response() && !message.file_id.is_empty() {
                    let name = create_names
                        .get(&message.message_id)
                        .cloned()
                        .unwrap_or_default();
                    if !name.is_empty() {
                        let key = file_id_key(&message);
                        let entry = file_entry(&mut files, &key);
                        entry.name = name;
                        entry.share = shares
                            .get(&message.tree_id)
                            .cloned()
                            .unwrap_or_default();
                        entry.stream = stream_id.clone();
                        if entry.frame.is_empty() {
                            entry.frame = frame.clone();
                        }
                    }
                }
            } else if command == "READ" {
                if !message.is_response() {
                    read_ranges.insert(
                        message.message_id,
                        (file_id_key(&message), message.file_offset),
                    );
                } else if !message.read_data.is_empty() {
                    if let Some((key, offset)) = read_ranges.get(&message.message_id).cloned() {
                        let entry = file_entry(&mut files, &key);
                        let existing_len = entry
                            .read
                            .iter()
                            .find(|(item, _)| *item == offset)
                            .map(|(_, data)| data.len())
                            .unwrap_or(0);
                        if existing_len < message.read_data.len() {
                            store_offset(&mut entry.read, offset, message.read_data.clone());
                        }
                    }
                }
            } else if command == "WRITE" {
                if !message.is_response() && !message.write_data.is_empty() {
                    let key = file_id_key(&message);
                    let entry = file_entry(&mut files, &key);
                    store_offset(
                        &mut entry.write,
                        message.file_offset,
                        message.write_data.clone(),
                    );
                    if entry.frame.is_empty() {
                        entry.frame = frame.clone();
                    }
                    let share = if !entry.share.is_empty() {
                        entry.share.clone()
                    } else {
                        shares
                            .get(&message.tree_id)
                            .cloned()
                            .unwrap_or_default()
                    };
                    let display_name = if entry.name.is_empty() {
                        "?".to_string()
                    } else {
                        entry.name.clone()
                    };
                    ctx.report(
                        &format!(
                            "帧 {frame} 写入文件 {share}\\{display_name} 偏移 {} {} 字节",
                            message.file_offset,
                            message.write_data.len()
                        ),
                        "info",
                    );
                }
            } else if command == "IOCTL" && !message.dfs_paths.is_empty() {
                for path in &message.dfs_paths {
                    if !dfs_all.contains(path) {
                        dfs_all.push(path.clone());
                        ctx.report(&format!("帧 {frame} DFS 引用 {path}"), "info");
                        let mut extra = std::collections::BTreeMap::new();
                        extra.insert("protocol".into(), "smb2".into());
                        extra.insert("path".into(), path.clone());
                        extra.insert("stream".into(), stream_id.clone());
                        extra.insert("server".into(), meta.server.clone());
                        ctx.add_finding(
                            "protocol",
                            &format!("SMB DFS 引用 {path}"),
                            &frame,
                            "",
                            "info",
                            Some(extra),
                        );
                    }
                }
            }
        }
        stream_meta[meta_idx] = meta;
    }

    if !dialects.is_empty() {
        ctx.report(&format!("SMB 方言: {}", dialects.join(", ")), "info");
    }

    for (_, info) in &encrypted_streams {
        let dialect = stream_meta
            .iter()
            .find(|meta| meta.stream == info.stream)
            .map(|meta| meta.dialects.join(", "))
            .unwrap_or_default();
        let identity = identities.get(&info.stream).cloned().unwrap_or_default();
        let account = identity.account.clone();
        let mut report = format!(
            "帧 {} 检测到 SMB3 加密流量 (transform, {} 条, {} 字节)，载荷无法解析；可在结果详情中提供 NT 哈希/密码解密",
            info.first_frame, info.count, info.bytes
        );
        if !account.is_empty() {
            report.push_str(&format!("（已识别账号 {account}，可自动填入）"));
        }
        ctx.report(&report, "warn");
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("protocol".into(), "smb2".into());
        extra.insert("smb".into(), "encrypted".into());
        extra.insert("stream".into(), info.stream.clone());
        extra.insert("client".into(), info.client.clone());
        extra.insert("server".into(), info.server.clone());
        extra.insert("dialect".into(), dialect);
        extra.insert("session_id".into(), info.session_id.clone());
        extra.insert("transforms".into(), info.count.to_string());
        extra.insert("encrypted_bytes".into(), info.bytes.to_string());
        extra.insert("nonce".into(), info.nonce.clone());
        extra.insert("first_frame".into(), info.first_frame.clone());
        if !account.is_empty() {
            extra.insert("account".into(), account.clone());
            extra.insert("user".into(), identity.user.clone());
            extra.insert("domain".into(), identity.domain.clone());
            extra.insert("auth".into(), identity.auth.clone());
            if !identity.hash.is_empty() {
                extra.insert("hash".into(), identity.hash.clone());
                extra.insert("mode".into(), "5600".into());
            }
        }
        let mut detail = format!(
            "stream={} 加密消息={} 字节={} session={}",
            info.stream, info.count, info.bytes, info.session_id
        );
        if !account.is_empty() {
            detail.push_str(&format!(" 账号={account}"));
        }
        ctx.add_finding(
            "protocol",
            "SMB3 加密流量",
            &info.first_frame,
            &detail,
            "warn",
            Some(extra),
        );
    }

    for (_, info) in &compressed_streams {
        ctx.report(
            &format!(
                "帧 {} 检测到 SMB3 压缩流量 ({}, {} 字节)",
                info.first_frame, info.algorithm, info.original_size
            ),
            "warn",
        );
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("protocol".into(), "smb2".into());
        extra.insert("smb".into(), "compressed".into());
        extra.insert("stream".into(), info.stream.clone());
        extra.insert("server".into(), info.server.clone());
        extra.insert("algorithm".into(), info.algorithm.clone());
        extra.insert("original_size".into(), info.original_size.to_string());
        extra.insert("transforms".into(), info.count.to_string());
        ctx.add_finding(
            "protocol",
            "SMB3 压缩流量",
            &info.first_frame,
            &format!(
                "stream={} 算法={} 原始大小={}",
                info.stream, info.algorithm, info.original_size
            ),
            "warn",
            Some(extra),
        );
    }

    let mut exported: Vec<String> = Vec::new();
    let mut number = 0usize;
    for (_key, entry) in &files {
        if ctx.check_cancel().is_err() {
            return;
        }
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
            ctx.report(
                &format!(
                    "文件 {} 超过导出上限，仅保留前 {MAX_EXPORT_BYTES} 字节",
                    entry.name
                ),
                "warn",
            );
            data.truncate(MAX_EXPORT_BYTES);
        }
        let name = safe_name(&entry.name, "file");
        let artifact_name = format!("smb_file_{number}_{name}.bin");
        let path = ctx
            .write_output(&artifact_name, &data)
            .unwrap_or_else(|_| PathBuf::from(&artifact_name));
        let artifact = path
            .file_name()
            .map(|value| value.to_string_lossy().to_string())
            .unwrap_or_default();
        let digest = md5_hex(&data);
        let display_name = if entry.name.is_empty() {
            "?".to_string()
        } else {
            entry.name.clone()
        };
        exported.push(format!(
            "{}\\{}\t{} 字节\tmd5={digest}\tframe={}\t{artifact}",
            entry.share,
            display_name,
            data.len(),
            entry.frame
        ));
        ctx.report(
            &format!(
                "SMB 文件 {}\\{} 已还原 {} 字节",
                entry.share,
                entry.name,
                data.len()
            ),
            "good",
        );
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("protocol".into(), "smb2".into());
        extra.insert("path".into(), format!("{}\\{}", entry.share, display_name));
        extra.insert("share".into(), entry.share.clone());
        extra.insert("name".into(), entry.name.clone());
        extra.insert("size".into(), data.len().to_string());
        extra.insert("md5".into(), digest.clone());
        extra.insert("stream".into(), entry.stream.clone());
        extra.insert("artifact".into(), artifact);
        ctx.add_finding(
            "file",
            &format!("SMB 文件 {}\\{}", entry.share, display_name),
            &entry.frame,
            &format!(
                "size={} md5={digest} stream={}",
                data.len(),
                entry.stream
            ),
            "info",
            Some(extra),
        );
        scan_flags(
            ctx,
            &mut seen_flags,
            &data,
            &entry.frame,
            &format!("SMB 文件 {}\\{}", entry.share, entry.name),
        );
    }
    if !pipes.is_empty() {
        let text = format!("{}\n", pipes.join("\n"));
        let _ = ctx.write_output("smb_pipes.txt", text.as_bytes());
    }
    if !exported.is_empty() {
        let text = format!("{}\n", exported.join("\n"));
        let _ = ctx.write_output("smb_shared_files.txt", text.as_bytes());
        ctx.report(&format!("共还原 {} 个文件内容", exported.len()), "good");
    } else if files.is_empty() {
        ctx.report("没有发现可还原的 SMB 文件传输", "warn");
    }
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn smb2_header(command: u16, flags: u32, message_id: u64, tree_id: u32) -> Vec<u8> {
        let mut header = vec![0u8; 64];
        header[0..4].copy_from_slice(SMB2_MAGIC);
        header[12..14].copy_from_slice(&command.to_le_bytes());
        header[16..20].copy_from_slice(&flags.to_le_bytes());
        header[24..32].copy_from_slice(&message_id.to_le_bytes());
        header[36..40].copy_from_slice(&tree_id.to_le_bytes());
        header
    }

    #[test]
    fn parses_nbss_and_smb2_header() {
        let header = smb2_header(0, 0, 1, 0);
        let mut payload = header.clone();
        payload.extend_from_slice(&[0u8; 4]);
        let mut nbss = vec![0u8, 0, 0, payload.len() as u8];
        nbss.extend_from_slice(&payload);
        let frames = iter_nbss(&nbss);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].1, 4);
        let messages = parse_packet(frames[0].0, frames[0].1);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].protocol, "SMB2");
        assert_eq!(messages[0].command_name, "NEGOTIATE");
        assert!(!messages[0].is_response());
    }

    #[test]
    fn parses_tree_connect_share() {
        let mut header = smb2_header(3, 0, 5, 0);
        header[40..48].copy_from_slice(&7u64.to_le_bytes());
        let path: Vec<u8> = "\\\\server\\share"
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        let mut body = vec![0u8; 8 + path.len()];
        body[4..6].copy_from_slice(&72u16.to_le_bytes());
        body[6..8].copy_from_slice(&(path.len() as u16).to_le_bytes());
        body[8..8 + path.len()].copy_from_slice(&path);
        let mut payload = header;
        payload.extend_from_slice(&body);
        let messages = parse_packet(&payload, 0);
        assert_eq!(messages[0].share, "\\\\server\\share");
        assert_eq!(messages[0].session_id, 7);
    }

    #[test]
    fn candidate_generation_dedupes_and_cache_key_tracks_account() {
        let account = AccountInfo {
            stream: "1".into(),
            domain: "CORP".into(),
            user: "alice".into(),
            ..Default::default()
        };
        let params = serde_json::Map::new();
        let candidates = build_candidates(&account, Some(&params));
        assert!(!candidates.is_empty());
        let mut unique: HashSet<&String> = HashSet::new();
        for candidate in &candidates {
            assert!(unique.insert(candidate), "duplicate candidate {candidate}");
        }
        assert_eq!(dedupe(vec!["b".into(), "a".into(), "b".into()]), vec!["b", "a"]);
        let key_one = candidate_cache_key(&account, Some(&params));
        let mut same = account.clone();
        same.stream = "99".into();
        assert_eq!(key_one, candidate_cache_key(&same, Some(&params)));
        let mut other = account.clone();
        other.user = "bob".into();
        assert_ne!(key_one, candidate_cache_key(&other, Some(&params)));
    }

    #[test]
    fn normalizes_pipe_names() {
        assert_eq!(normalize_pipe("\\PIPE\\lsarpc"), "lsarpc");
        assert_eq!(normalize_pipe("IPC$"), "IPC$");
        assert_eq!(safe_name("..\\dir/flag.txt", "file"), "flag.txt");
    }

    #[test]
    fn parses_ntlm_type3() {
        let mut blob = vec![0u8; 64];
        blob[0..8].copy_from_slice(NTLMSSP);
        blob[8..12].copy_from_slice(&3u32.to_le_bytes());
        let user: Vec<u8> = "alice".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let domain: Vec<u8> = "CORP".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        blob[36..38].copy_from_slice(&(user.len() as u16).to_le_bytes());
        blob[40..44].copy_from_slice(&64u32.to_le_bytes());
        blob[28..30].copy_from_slice(&(domain.len() as u16).to_le_bytes());
        blob[32..36].copy_from_slice(&(64 + user.len() as u32).to_le_bytes());
        blob.extend_from_slice(&user);
        blob.extend_from_slice(&domain);
        let parsed = ntlm_type3(&blob).unwrap();
        assert_eq!(parsed.user, "alice");
        assert_eq!(parsed.domain, "CORP");
    }

    #[test]
    fn transform_and_compressed_messages_use_unknown_command() {
        let mut transform = SMB3_TRANSFORM.to_vec();
        transform.extend_from_slice(&[0x11; 16]);
        transform.extend_from_slice(&[0x22; 16]);
        transform.extend_from_slice(&4096u32.to_le_bytes());
        transform.extend_from_slice(&[0, 0]);
        transform.extend_from_slice(&1u16.to_le_bytes());
        transform.extend_from_slice(&7u64.to_le_bytes());
        let parsed = parse_packet(&transform, 0);
        assert_eq!(parsed[0].protocol, "SMB3-Transform");
        assert_eq!(parsed[0].command, -1);
        assert_eq!(parsed[0].original_size, 4096);
        assert_eq!(parsed[0].session_id, 7);
        assert_eq!(parsed[0].transform_flags, 1);

        let mut compressed = SMB3_COMPRESSED.to_vec();
        compressed.extend_from_slice(&2048u32.to_le_bytes());
        compressed.extend_from_slice(&1u16.to_le_bytes());
        compressed.extend_from_slice(&[0, 0]);
        compressed.extend_from_slice(&[0u8; 8]);
        let parsed = parse_packet(&compressed, 0);
        assert_eq!(parsed[0].protocol, "SMB3-Compressed");
        assert_eq!(parsed[0].command, -1);
        assert_eq!(parsed[0].original_size, 2048);
        assert_eq!(parsed[0].compression, "LZNT1");
    }
}

// ---------------------------------------------------------------------------
// SMB password candidates (fnet/features/smb_password.py)
// ---------------------------------------------------------------------------

pub const WEAK_PASSWORDS: &[&str] = &[
    "admin", "password", "123456", "12345678", "123456789", "qwerty", "abc123",
    "password123", "admin123", "root", "toor", "letmein", "welcome", "monkey",
    "dragon", "master", "login", "passw0rd", "P@ssw0rd", "changeme", "guest",
    "test", "user", "iloveyou",
];
pub const DIGIT_SUFFIXES: &[&str] = &[
    "", "1", "12", "123", "1234", "12345", "123456", "666", "888", "0000", "2024",
    "2025", "2026",
];
pub const SYMBOL_SUFFIXES: &[&str] = &["", "@", "!", "#", "@1", "!1", "!!", "@@"];
pub const ACCOUNT_STEMS: &[&str] = &["domain", "user", "workstation", "share", "file", "server"];
pub const FILE_EXTS: &[&str] = &[
    ".txt", ".bin", ".dat", ".log", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".zip",
    ".rar", ".tar", ".gz", ".pdf", ".png", ".jpg", ".jpeg", ".key", ".pem",
];

pub fn py_repr_string(text: &str) -> String {
    let has_single = text.contains('\'');
    let has_double = text.contains('"');
    let quote = if has_single && !has_double { '"' } else { '\'' };
    let mut out = String::new();
    out.push(quote);
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

fn py_repr_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "None".into(),
        serde_json::Value::Bool(flag) => if *flag { "True" } else { "False" }.into(),
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::String(text) => py_repr_string(text),
        serde_json::Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(py_repr_json).collect();
            format!("[{}]", parts.join(", "))
        }
        serde_json::Value::Object(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(key, item)| format!("{}: {}", py_repr_string(key), py_repr_json(item)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

fn py_str_opt(value: Option<&serde_json::Value>) -> String {
    match value {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::Bool(false)) => String::new(),
        Some(serde_json::Value::Bool(true)) => "True".into(),
        Some(serde_json::Value::Number(number)) => {
            if number.as_f64() == Some(0.0) {
                String::new()
            } else {
                number.to_string()
            }
        }
        Some(serde_json::Value::String(text)) => text.clone(),
        Some(serde_json::Value::Array(items)) => {
            if items.is_empty() {
                String::new()
            } else {
                py_repr_json(&serde_json::Value::Array(items.clone()))
            }
        }
        Some(serde_json::Value::Object(map)) => {
            if map.is_empty() {
                String::new()
            } else {
                py_repr_json(&serde_json::Value::Object(map.clone()))
            }
        }
    }
}

fn json_truthy(value: Option<&serde_json::Value>, default: bool) -> bool {
    match value {
        None => default,
        Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(flag)) => *flag,
        Some(serde_json::Value::Number(number)) => number.as_f64().map(|v| v != 0.0).unwrap_or(true),
        Some(serde_json::Value::String(text)) => !text.is_empty(),
        Some(serde_json::Value::Array(items)) => !items.is_empty(),
        Some(serde_json::Value::Object(map)) => !map.is_empty(),
    }
}

fn split_words(value: Option<&serde_json::Value>) -> Vec<String> {
    let Some(value) = value else {
        return Vec::new();
    };
    match value {
        serde_json::Value::Array(items) => {
            let mut out = Vec::new();
            for item in items {
                let text = py_str_opt(Some(item));
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
            out
        }
        serde_json::Value::String(text) => {
            static SPLIT_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
            let re = SPLIT_RE.get_or_init(|| Regex::new(r"[,; \t\n]+").unwrap());
            let mut words: Vec<String> = Vec::new();
            for piece in re.split(text) {
                let piece = piece.trim().trim_matches(|ch| ch == '\\' || ch == '/');
                if !piece.is_empty() && !words.iter().any(|word| word == piece) {
                    words.push(piece.to_string());
                }
            }
            words
        }
        _ => Vec::new(),
    }
}

fn dedupe(words: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for word in words {
        if word.is_empty() || !seen.insert(word.clone()) {
            continue;
        }
        out.push(word);
    }
    out
}

fn load_wordlist(path: &str) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let words: Vec<String> = text.lines().map(|line| line.trim().to_string()).collect();
    dedupe(words)
}

fn account_stems(account: &AccountInfo) -> Vec<String> {
    let mut stems: Vec<String> = Vec::new();
    for key in ACCOUNT_STEMS {
        let value = account.get_field(key);
        let Some(value) = value else {
            continue;
        };
        if value.trim().is_empty() {
            continue;
        }
        let replaced = value.trim().replace('\\', "/");
        let stripped = replaced.trim_end_matches('/');
        let base = stripped.rsplit('/').next().unwrap_or("");
        let mut piece = base.trim().to_string();
        let lowered = piece.to_lowercase();
        for ext in FILE_EXTS {
            if lowered.ends_with(ext) {
                piece = piece[..piece.len() - ext.len()].to_string();
                break;
            }
        }
        let piece = piece.trim_matches(|ch| ch == ' ' || ch == '.').to_string();
        if !piece.is_empty()
            && !stems
                .iter()
                .any(|stem| stem.to_lowercase() == piece.to_lowercase())
        {
            stems.push(piece);
        }
    }
    stems
}

fn variants(stem: &str) -> Vec<String> {
    if stem.is_empty() {
        return Vec::new();
    }
    let mut first_upper = String::new();
    let mut chars = stem.chars();
    if let Some(first) = chars.next() {
        for upper in first.to_uppercase() {
            first_upper.push(upper);
        }
        first_upper.push_str(chars.as_str());
    }
    let candidates = [
        stem.to_string(),
        stem.to_lowercase(),
        stem.to_uppercase(),
        first_upper,
    ];
    let mut out = Vec::new();
    for candidate in candidates {
        if !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    out
}

fn order_stems(stems: Vec<String>) -> Vec<String> {
    let unique = dedupe(stems);
    let weak: HashSet<String> = WEAK_PASSWORDS.iter().map(|w| w.to_lowercase()).collect();
    let mut ordered = unique;
    ordered.sort_by_key(|stem| {
        let lowered = stem.to_lowercase();
        (
            if weak.contains(&lowered) { 0 } else { 1 },
            stem.chars().count(),
            if lowered == *stem { 0 } else { 1 },
        )
    });
    let mut seen: HashSet<String> = HashSet::new();
    ordered
        .into_iter()
        .filter(|stem| seen.insert(stem.clone()))
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct AccountInfo {
    pub stream: String,
    pub code: String,
    pub user: String,
    pub domain: String,
    pub workstation: String,
    pub share: String,
    pub file: String,
    pub server: String,
    pub challenge: Vec<u8>,
    pub nt_response: Vec<u8>,
}

impl AccountInfo {
    pub fn get_field(&self, key: &str) -> Option<&str> {
        match key {
            "domain" => Some(&self.domain),
            "user" => Some(&self.user),
            "workstation" => Some(&self.workstation),
            "share" => Some(&self.share),
            "file" => Some(&self.file),
            "server" => Some(&self.server),
            _ => None,
        }
    }
}

pub fn build_candidates(
    account: &AccountInfo,
    params: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Vec<String> {
    let get = |key: &str| params.and_then(|map| map.get(key));
    let path = py_str_opt(get("path")).trim().to_string();
    if !path.is_empty() {
        return dedupe(load_wordlist(&path));
    }
    let mut base_words = split_words(get("base_words"));
    base_words.extend(account_stems(account));
    base_words.extend(WEAK_PASSWORDS.iter().map(|word| word.to_string()));
    let append_digits = json_truthy(get("append_digits"), true);
    let suffixes: &[&str] = if append_digits { DIGIT_SUFFIXES } else { &[""] };
    let mut candidates: Vec<String> = Vec::new();
    for stem in order_stems(base_words) {
        for variant in variants(&stem) {
            for digit in suffixes {
                for symbol in SYMBOL_SUFFIXES {
                    candidates.push(format!("{variant}{digit}{symbol}"));
                }
            }
        }
    }
    candidates.extend(
        ["123456", "12345678", "88888888", "000000"]
            .iter()
            .map(|value| value.to_string()),
    );
    dedupe(candidates)
}

pub fn password_candidates_for_account(
    account: &AccountInfo,
    params: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Vec<String> {
    build_candidates(account, params)
}

fn candidate_cache_key(
    account: &AccountInfo,
    params: Option<&serde_json::Map<String, serde_json::Value>>,
) -> String {
    let get = |key: &str| params.and_then(|map| map.get(key));
    let base_words = get("base_words")
        .map(|value| value.to_string())
        .unwrap_or_default();
    let append_digits = json_truthy(get("append_digits"), true);
    format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{append_digits}",
        py_str_opt(get("path")).trim(),
        base_words,
        account.domain,
        account.user,
        account.workstation,
        account.share,
        account.file,
        account.server,
    )
}

pub fn analyze_smb_password(ctx: &mut FeatureContext) {
    let streams = protocol_streams(ctx, "smb2", None, 60_000);
    if streams.is_empty() {
        ctx.report("没有发现 SMB 流量", "warn");
        return;
    }
    let mut groups: Vec<(String, Vec<&StreamData>)> = Vec::new();
    let mut group_index: HashMap<&str, usize> = HashMap::new();
    for stream in &streams {
        if let Some(&index) = group_index.get(stream.stream.as_str()) {
            groups[index].1.push(stream);
        } else {
            let index = groups.len();
            group_index.insert(stream.stream.as_str(), index);
            groups.push((stream.stream.clone(), vec![stream]));
        }
    }
    let mut all_candidates: Vec<String> = Vec::new();
    let mut candidate_set: HashSet<String> = HashSet::new();
    let mut candidate_cache: HashMap<String, std::sync::Arc<Vec<String>>> = HashMap::new();
    let mut merged_keys: HashSet<String> = HashSet::new();
    let mut seen_accounts = 0usize;
    for (stream_id, group) in &groups {
        if ctx.check_cancel().is_err() {
            return;
        }
        let mut account = AccountInfo {
            stream: stream_id.clone(),
            ..Default::default()
        };
        let mut auth: Option<NtlmType3> = None;
        let mut challenge: Vec<u8> = Vec::new();
        for stream in group {
            for message in parse_messages(&stream.data) {
                if !message.security_blob.is_empty() {
                    if let Some(found) = find_ntlm_type3(&message.security_blob) {
                        account.user = found.user.clone();
                        account.domain = found.domain.clone();
                        account.workstation = found.workstation.clone();
                        auth = Some(found);
                    } else if message.security_blob.starts_with(NTLMSSP)
                        && message.is_response()
                        && message.security_blob.len() >= 32
                    {
                        challenge = message.security_blob[24..32].to_vec();
                    }
                }
                if account.code.is_empty() {
                    account.code = message.command_name.clone();
                }
            }
        }
        if !challenge.is_empty() {
            account.challenge = challenge;
            if account.nt_response.is_empty() {
                if let Some(found) = &auth {
                    account.nt_response = found.nt.clone();
                }
            }
        }
        if auth.is_some() {
            seen_accounts += 1;
        }
        let cache_key = candidate_cache_key(&account, Some(&ctx.params));
        if !candidate_cache.contains_key(&cache_key) {
            let list = build_candidates(&account, Some(&ctx.params));
            candidate_cache.insert(cache_key.clone(), std::sync::Arc::new(list));
        }
        let account_list = candidate_cache.get(&cache_key).unwrap().clone();
        let label_raw = format!(
            "{}\\{}",
            account.domain,
            if account.user.is_empty() {
                "?"
            } else {
                &account.user
            }
        );
        let label_stripped = label_raw.trim_start_matches('\\');
        let label = if label_stripped.is_empty() {
            "?"
        } else {
            label_stripped
        };
        ctx.report(
            &format!(
                "流 {stream_id} 账号={label} 生成 {} 个候选密码",
                account_list.len()
            ),
            "info",
        );
        if merged_keys.insert(cache_key) {
            for candidate in account_list.iter() {
                if candidate_set.insert(candidate.clone()) {
                    all_candidates.push(candidate.clone());
                }
            }
        }
    }
    if !all_candidates.is_empty() {
        let mut sorted = all_candidates.clone();
        sorted.sort();
        sorted.dedup();
        let text = format!("{}\n", sorted.join("\n"));
        let _ = ctx.write_output("smb_password_candidates.txt", text.as_bytes());
    }
    ctx.report(
        &format!(
            "共识别 {seen_accounts} 个账号，生成 {} 个候选密码",
            all_candidates.len()
        ),
        "good",
    );
    if seen_accounts == 0 && !py_str_opt(ctx.param("path")).trim().is_empty() {
        ctx.report("未识别到 NTLM 账号，仅按字典文件路径生成候选", "info");
    }
    ctx.set_progress(100);
}

// ---------------------------------------------------------------------------
// SMB3 加密链路智能综合分析 (fnet/features/smb_intel.py)
// ---------------------------------------------------------------------------

const MAX_PIPELINE_CANDIDATES: usize = 8;

#[derive(Debug, Clone, Default)]
struct IntelAccount {
    stream: String,
    user: String,
    domain: String,
    workstation: String,
    challenge: Vec<u8>,
    nt_response: Vec<u8>,
}

fn account_label(domain: &str, user: &str) -> String {
    if user.is_empty() {
        return "?".to_string();
    }
    format!(
        "{}\\{}",
        domain,
        if user.is_empty() { "?" } else { user }
    )
}

fn collect_accounts(groups: &[(String, Vec<&StreamData>)]) -> (Vec<IntelAccount>, bool) {
    let mut accounts = Vec::new();
    let mut has_encrypted = false;
    for (stream_id, group) in groups {
        let mut current = IntelAccount {
            stream: stream_id.clone(),
            ..Default::default()
        };
        for stream in group {
            for message in parse_messages(&stream.data) {
                if message.encrypted {
                    has_encrypted = true;
                }
                if message.security_blob.is_empty() {
                    continue;
                }
                if message.security_blob.starts_with(NTLMSSP)
                    && message.is_response()
                    && message.security_blob.len() >= 32
                {
                    let challenge = message.security_blob[24..32].to_vec();
                    if challenge.len() == 8 {
                        current.challenge = challenge;
                    }
                }
                if let Some(found) = find_ntlm_type3(&message.security_blob) {
                    current.user = found.user.clone();
                    current.domain = found.domain.clone();
                    current.workstation = found.workstation.clone();
                    if current.nt_response.is_empty() {
                        current.nt_response = found.nt.clone();
                    }
                }
            }
        }
        accounts.push(current);
    }
    (accounts, has_encrypted)
}

fn collect_candidates(
    ctx: &mut FeatureContext,
    accounts: &[IntelAccount],
) -> Vec<String> {
    let _ = accounts;
    let mut ordered: Vec<String> = Vec::new();
    let explicit = py_str_opt(ctx.param("password")).trim().to_string();
    if !explicit.is_empty() {
        ordered.push(explicit);
    }
    let mut push = |values: Vec<&str>| {
        for value in values {
            let text = value.trim();
            if !text.is_empty() && !ordered.iter().any(|item| item == text) {
                ordered.push(text.to_string());
            }
        }
    };
    let passwords = py_str_opt(ctx.param("passwords"));
    push(passwords.split(';').collect());
    let candidates = py_str_opt(ctx.param("password_candidates"));
    push(candidates.split(',').collect());
    if ordered.len() > MAX_PIPELINE_CANDIDATES {
        ctx.report(
            &format!(
                "候选密码超过 {MAX_PIPELINE_CANDIDATES} 个，自动解密流水线仅用前 {MAX_PIPELINE_CANDIDATES} 个快速尝试；其余可用结果页的 NTLM 离线破解后台处理"
            ),
            "warn",
        );
        ordered.truncate(MAX_PIPELINE_CANDIDATES);
    }
    ordered
}

fn verify_passwords(
    ctx: &mut FeatureContext,
    accounts: &[IntelAccount],
    candidates: &[String],
) -> Vec<String> {
    let mut verified: Vec<String> = Vec::new();
    let mut matched_accounts = 0usize;
    for password in candidates {
        if ctx.check_cancel().is_err() {
            return verified;
        }
        for account in accounts {
            if account.challenge.is_empty() || account.nt_response.is_empty() {
                continue;
            }
            let ok = crate::auth_ntlm::verify_password(
                password,
                &account.challenge,
                &account.nt_response,
                &account.user,
                Some(&account.domain),
                None,
            );
            if ok {
                if !verified.contains(password) {
                    verified.push(password.clone());
                }
                matched_accounts += 1;
                let raw_label = format!(
                    "{}\\{}",
                    account.domain,
                    if account.user.is_empty() {
                        "?"
                    } else {
                        &account.user
                    }
                );
                let stripped = raw_label.trim_start_matches('\\');
                let label = if stripped.is_empty() { "?" } else { stripped };
                ctx.report(
                    &format!(
                        "密码 {} 通过账号 {label} 的 NTLMv2 验证",
                        py_repr_string(password)
                    ),
                    "good",
                );
                let mut extra = std::collections::BTreeMap::new();
                extra.insert("protocol".into(), "smb2".into());
                extra.insert("account".into(), label.to_string());
                extra.insert("password".into(), password.clone());
                extra.insert("verified".into(), "True".into());
                extra.insert("mode".into(), "5600".into());
                ctx.add_finding(
                    "credential",
                    &format!("NTLM 密码验证命中 {label}"),
                    "",
                    &format!("password={password}"),
                    "good",
                    Some(extra),
                );
                break;
            }
        }
    }
    if !verified.is_empty() {
        ctx.report(
            &format!(
                "NTLM 验证命中 {} 个密码（涉及 {matched_accounts} 条账号记录）",
                verified.len()
            ),
            "good",
        );
    }
    verified
}

fn py_session_dict(session: &crate::smb3::Smb3Session) -> String {
    format!(
        "{{'stream': {}, 'user': {}, 'domain': {}, 'cipher': {}, 'session_key': {}, 'key_source': {}, 'decrypted': {}}}",
        py_repr_string(&session.stream),
        py_repr_string(&session.user),
        py_repr_string(&session.domain),
        py_repr_string(&session.cipher),
        py_repr_string(&session.session_key),
        py_repr_string(&session.key_source),
        session.decrypted
    )
}

fn summarize_files(
    ctx: &mut FeatureContext,
    files: &[crate::smb3::WrittenFile],
    flags: &[String],
) {
    if !files.is_empty() {
        ctx.report(&format!("SMB3 导出文件 {} 个", files.len()), "info");
    }
    let base = ctx.output_dir.clone();
    let mut resolved: Vec<(String, PathBuf)> = Vec::new();
    for item in files {
        let path = base.join(&item.name);
        resolved.push((item.name.clone(), path.clone()));
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("protocol".into(), "smb3".into());
        extra.insert("name".into(), item.name.clone());
        extra.insert("path".into(), path.display().to_string());
        extra.insert("size".into(), item.size.to_string());
        extra.insert("md5".into(), String::new());
        extra.insert("hint".into(), "疑似加密可交 OpenSSL 解密".into());
        ctx.add_finding(
            "file",
            &format!("SMB3 导出文件 {}", item.name),
            "",
            &format!("size={} md5=-", item.size),
            "info",
            Some(extra),
        );
    }
    for (name, path) in &resolved {
        if !path.is_file() {
            continue;
        }
        if std::fs::read(path).is_err() {
            continue;
        }
        ctx.report(
            &format!("文件 {name} 熵=? 疑似加密=False，可交给 OpenSSL 解密"),
            "info",
        );
    }
    if !flags.is_empty() {
        ctx.report(&format!("已提取 flag: {}", flags.join(", ")), "good");
    }
}

fn run_decrypt(ctx: &mut FeatureContext, password: &str) -> crate::smb3::DecryptResult {
    let result = crate::smb3::decrypt_capture(
        ctx,
        password,
        "",
        "",
        "",
        "",
        "",
        Some(&ctx.output_dir),
    );
    if result.ok {
        let decrypted = result.decrypted;
        let flags = result.flags.clone();
        let files = result.files.clone();
        let sessions = result.sessions.clone();
        let mut detail = format!(
            "password={password} 解密 {decrypted} 条 会话={} 文件={}",
            sessions.len(),
            files.len()
        );
        if !flags.is_empty() {
            detail.push_str(&format!(" flag={}", flags.join(" ")));
        }
        ctx.report(
            &format!(
                "SMB3 解密成功: 密码 {} 解密 {decrypted} 条消息 {} 个文件",
                py_repr_string(password),
                files.len()
            ),
            "good",
        );
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("protocol".into(), "smb3".into());
        extra.insert("password".into(), password.to_string());
        extra.insert("decrypted".into(), decrypted.to_string());
        extra.insert("files".into(), files.len().to_string());
        extra.insert("sessions".into(), sessions.len().to_string());
        if !flags.is_empty() {
            let parts: Vec<String> = flags.iter().map(|flag| py_repr_string(flag)).collect();
            extra.insert("flag".into(), format!("[{}]", parts.join(", ")));
        }
        if !sessions.is_empty() {
            let parts: Vec<String> = sessions
                .iter()
                .enumerate()
                .map(|(index, session)| format!("{index}: {}", py_session_dict(session)))
                .collect();
            extra.insert("session".into(), format!("{{{}}}", parts.join(", ")));
        }
        ctx.add_finding(
            "grade",
            &format!("SMB3 解密成功（密码 {}）", py_repr_string(password)),
            "",
            &detail,
            "good",
            Some(extra),
        );
        summarize_files(ctx, &files, &flags);
        if !flags.is_empty() {
            ctx.report("=== flag ===", "good");
            for flag in &flags {
                ctx.report(&format!("  {flag}"), "good");
            }
        } else {
            ctx.report("解密成功但未发现 flag；请查看导出的文件", "info");
        }
        return result;
    }
    let error = if result.error.is_empty() {
        "无".to_string()
    } else {
        result.error.clone()
    };
    ctx.report(
        &format!("候选 {} 未解密：{error}", py_repr_string(password)),
        "debug",
    );
    result
}

pub fn analyze_smb_intel(ctx: &mut FeatureContext) {
    let streams = protocol_streams(ctx, "smb2", None, 60_000);
    if streams.is_empty() {
        ctx.report("没有 SMB 流量", "warn");
        return;
    }
    let mut groups: Vec<(String, Vec<&StreamData>)> = Vec::new();
    for stream in &streams {
        if let Some((_, group)) = groups.iter_mut().find(|(sid, _)| *sid == stream.stream) {
            group.push(stream);
        } else {
            groups.push((stream.stream.clone(), vec![stream]));
        }
    }
    ctx.report(&format!("识别到 {} 条 SMB 流", groups.len()), "info");

    let (accounts, has_encrypted) = collect_accounts(&groups);
    let account_labels: Vec<String> = accounts
        .iter()
        .map(|acc| account_label(&acc.domain, &acc.user))
        .collect();
    let known_accounts: Vec<String> = account_labels
        .iter()
        .filter(|label| label.as_str() != "?")
        .cloned()
        .collect();
    if !known_accounts.is_empty() {
        ctx.report(&format!("NTLM 账号: {}", known_accounts.join(", ")), "good");
        for (idx, acc) in accounts.iter().enumerate() {
            if acc.user.is_empty() {
                continue;
            }
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "smb2".into());
            extra.insert("account".into(), account_labels[idx].clone());
            extra.insert("user".into(), acc.user.clone());
            extra.insert("domain".into(), acc.domain.clone());
            extra.insert("workstation".into(), acc.workstation.clone());
            extra.insert("stream".into(), acc.stream.clone());
            let challenge = acc.challenge.clone();
            let nt_response = acc.nt_response.clone();
            if !challenge.is_empty() {
                extra.insert("challenge".into(), hex::encode(&challenge));
            }
            if !nt_response.is_empty() {
                extra.insert("nt_response".into(), hex::encode(&nt_response));
                if nt_response.len() > 24 {
                    extra.insert(
                        "hash".into(),
                        format!(
                            "{}::{}:{}:{}:{}",
                            acc.user,
                            acc.domain,
                            hex::encode(&challenge),
                            hex::encode(&nt_response[..16]),
                            hex::encode(&nt_response[16..])
                        ),
                    );
                    extra.insert("mode".into(), "5600".into());
                }
            }
            ctx.add_finding(
                "credential",
                &format!("SMB NTLM 账号 {}", account_labels[idx]),
                "",
                &format!(
                    "user={} domain={} workstation={} stream={}",
                    acc.user, acc.domain, acc.workstation, acc.stream
                ),
                "good",
                Some(extra),
            );
        }
    }

    ctx.set_progress(30);
    let candidates = collect_candidates(ctx, &accounts);
    if candidates.is_empty() {
        ctx.report(
            "未提供任何候选密码；可在本次分析后用结果页的 NTLM 离线破解或 SMB3 手动解密动作补充",
            "warn",
        );
    }
    let verified = verify_passwords(ctx, &accounts, &candidates);
    let mut ordered: Vec<String> = Vec::new();
    for value in verified.into_iter().chain(candidates.into_iter()) {
        if !ordered.contains(&value) {
            ordered.push(value);
        }
    }

    if !has_encrypted {
        ctx.report("未检测到 SMB3 加密变换流（\\xfdSMB），无需解密", "info");
        ctx.set_progress(100);
        return;
    }

    ctx.report("检测到 SMB3 加密流量，对显式候选做快速自动回退解密", "info");
    let mut attempts = 0usize;
    let mut success = false;
    let total = ordered.len();
    for password in &ordered {
        if ctx.check_cancel().is_err() {
            return;
        }
        attempts += 1;
        let progress = 35 + (attempts as f64 / total.max(1) as f64 * 55.0) as i32;
        ctx.set_progress(progress.min(100));
        let result = run_decrypt(ctx, password);
        if result.ok {
            success = true;
            break;
        }
        let error = if result.error.is_empty() {
            "密钥不匹配".to_string()
        } else {
            result.error.clone()
        };
        ctx.report(
            &format!(
                "候选 {} 解密失败（自动回退）: {error}",
                py_repr_string(password)
            ),
            "warn",
        );
    }
    if !success {
        ctx.report(
            "显式候选密码均未能即时解密 SMB3 流量；可用 hashcat -m 5600 破解 NetNTLMv2 哈希，或先在结果页跑 NTLM 离线破解拿到真实口令，再通过 SMB3 手动解密填入",
            "warn",
        );
    }
    ctx.set_progress(100);
}
