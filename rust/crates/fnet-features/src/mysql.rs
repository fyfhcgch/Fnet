//! Pure-Rust MySQL client/server protocol parsing over reassembled streams.
//!
//! Port of ``fnet/utils/mysql.py``.  Everything is a pure function on bytes
//! with hard caps so malformed input yields ``None`` / partial data instead
//! of errors.

use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::stream::StreamData;

pub const MAX_DATA_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_QUERIES: usize = 200;
pub const MAX_ROWS: usize = 2000;

pub const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
pub const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
pub const CLIENT_COMPRESS: u32 = 0x0000_0020;
pub const CLIENT_LOCAL_FILES: u32 = 0x0000_0080;
pub const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
pub const CLIENT_SSL: u32 = 0x0000_0800;
pub const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
pub const CLIENT_MULTI_STATEMENTS: u32 = 0x0001_0000;
pub const CLIENT_MULTI_RESULTS: u32 = 0x0002_0000;
pub const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
pub const CLIENT_CONNECT_ATTRS: u32 = 0x0010_0000;
pub const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 0x0020_0000;
pub const CLIENT_SESSION_TRACK: u32 = 0x0080_0000;
pub const CLIENT_DEPRECATE_EOF: u32 = 0x0100_0000;

pub const COM_QUIT: u8 = 0x01;
pub const COM_INIT_DB: u8 = 0x02;
pub const COM_QUERY: u8 = 0x03;
pub const COM_FIELD_LIST: u8 = 0x04;
pub const COM_PING: u8 = 0x0E;

const OK_HEADER: u8 = 0x00;
const ERR_HEADER: u8 = 0xFF;
const EOF_HEADER: u8 = 0xFE;
const LOCAL_INFILE_HEADER: u8 = 0xFB;

pub fn column_type_name(code: u8) -> String {
    match code {
        0 => "decimal".into(),
        1 => "tiny".into(),
        2 => "short".into(),
        3 => "long".into(),
        4 => "float".into(),
        5 => "double".into(),
        6 => "null".into(),
        7 => "timestamp".into(),
        8 => "longlong".into(),
        9 => "int24".into(),
        10 => "date".into(),
        11 => "time".into(),
        12 => "datetime".into(),
        13 => "year".into(),
        14 => "newdate".into(),
        15 => "varchar".into(),
        16 => "bit".into(),
        245 => "json".into(),
        246 => "newdecimal".into(),
        247 => "enum".into(),
        248 => "set".into(),
        249 => "tinyblob".into(),
        250 => "mediumblob".into(),
        251 => "longblob".into(),
        252 => "blob".into(),
        253 => "varstring".into(),
        254 => "string".into(),
        255 => "geometry".into(),
        other => format!("type{other}"),
    }
}

pub fn iter_packets(data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let total = data.len();
    while pos + 4 <= total {
        let length = (data[pos] as usize)
            | ((data[pos + 1] as usize) << 8)
            | ((data[pos + 2] as usize) << 16);
        let seq = data[pos + 3];
        if pos + 4 + length > total {
            return out;
        }
        out.push((seq, data[pos + 4..pos + 4 + length].to_vec()));
        pos += 4 + length;
    }
    out
}

pub fn read_lenenc_int(data: &[u8], pos: usize) -> (Option<u64>, usize) {
    if pos >= data.len() {
        return (None, pos);
    }
    let first = data[pos];
    if first < 0xFB {
        return (Some(first as u64), pos + 1);
    }
    if first == 0xFB {
        return (None, pos + 1);
    }
    let size = match first {
        0xFC => 2usize,
        0xFD => 3usize,
        0xFE => 8usize,
        _ => return (None, pos),
    };
    if pos + 1 + size > data.len() {
        return (None, pos);
    }
    let mut value: u64 = 0;
    for (shift, byte) in data[pos + 1..pos + 1 + size].iter().enumerate() {
        value |= (*byte as u64) << (8 * shift);
    }
    (Some(value), pos + 1 + size)
}

fn read_lenenc_str(data: &[u8], pos: usize) -> (Option<String>, usize) {
    let (length, pos) = read_lenenc_int(data, pos);
    let Some(length) = length else {
        return (None, pos);
    };
    let length = length as usize;
    if pos.saturating_add(length) > data.len() {
        return (None, pos);
    }
    let text = String::from_utf8_lossy(&data[pos..pos + length]).to_string();
    (Some(text), pos + length)
}

fn read_u16_le(data: &[u8], pos: usize) -> u16 {
    u16::from_le_bytes([data[pos], data[pos + 1]])
}

fn read_u32_le(data: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Handshake {
    pub protocol: u8,
    pub server_version: String,
    pub connection_id: u32,
    pub salt: Vec<u8>,
    pub capabilities: u32,
    pub charset: u8,
    pub status: u16,
    pub auth_plugin: String,
}

pub fn parse_handshake(payload: &[u8]) -> Option<Handshake> {
    if payload.is_empty() || payload[0] != 10 {
        return None;
    }
    let end = payload[1..].iter().position(|b| *b == 0)? + 1;
    let server_version = String::from_utf8_lossy(&payload[1..end]).to_string();
    let mut pos = end + 1;
    if pos + 20 > payload.len() {
        return None;
    }
    let connection_id = read_u32_le(payload, pos);
    let salt_part1 = payload[pos + 4..pos + 12].to_vec();
    pos += 13;
    let mut capabilities = read_u16_le(payload, pos) as u32;
    pos += 2;
    let charset = payload[pos];
    pos += 1;
    let status = read_u16_le(payload, pos);
    pos += 2;
    capabilities |= (read_u16_le(payload, pos) as u32) << 16;
    pos += 2;
    let auth_data_len = if pos < payload.len() { payload[pos] } else { 0 };
    pos += 1;
    pos += 10;
    if pos > payload.len() {
        return None;
    }
    let mut salt = salt_part1;
    let mut auth_plugin = String::new();
    if capabilities & (CLIENT_PLUGIN_AUTH | CLIENT_SECURE_CONNECTION) != 0 {
        let part2_len = if auth_data_len != 0 {
            (auth_data_len as i64 - 8).max(13) as usize
        } else {
            13
        };
        let part2_end = pos.saturating_add(part2_len).min(payload.len());
        let part2 = &payload[pos..part2_end];
        if part2.is_empty() {
            return None;
        }
        pos += part2.len();
        salt.extend_from_slice(&part2[..part2.len().min(12)]);
        if pos < payload.len() {
            let stop = payload[pos..]
                .iter()
                .position(|b| *b == 0)
                .map(|i| pos + i)
                .unwrap_or(payload.len());
            auth_plugin = String::from_utf8_lossy(&payload[pos..stop]).to_string();
        }
    } else if let Some(rel) = payload[pos..].iter().position(|b| *b == 0) {
        let stop = pos + rel;
        if stop > pos + salt.len() {
            salt.extend_from_slice(&payload[pos..stop]);
        }
    }
    if salt.len() < 20 {
        let mut padded = salt;
        padded.resize(20, 0);
        salt = padded;
    }
    salt.truncate(20);
    Some(Handshake {
        protocol: 10,
        server_version,
        connection_id,
        salt,
        capabilities,
        charset,
        status,
        auth_plugin,
    })
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct HandshakeResponse {
    pub capabilities: u32,
    pub max_packet: u32,
    pub charset: u8,
    pub username: String,
    pub auth_response: Vec<u8>,
    pub database: String,
    pub auth_plugin: String,
}

pub fn parse_handshake_response(payload: &[u8]) -> Option<HandshakeResponse> {
    if payload.len() < 32 {
        return None;
    }
    let capabilities = read_u32_le(payload, 0);
    let max_packet = read_u32_le(payload, 4);
    let charset = payload[8];
    let mut pos = 32usize;
    let end = payload[pos..].iter().position(|b| *b == 0)? + pos;
    let username = String::from_utf8_lossy(&payload[pos..end]).to_string();
    pos = end + 1;

    let mut auth_response: Vec<u8> = Vec::new();
    if capabilities & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA != 0 {
        let (length, next) = read_lenenc_int(payload, pos);
        pos = next;
        let length = length? as usize;
        if pos.saturating_add(length) > payload.len() {
            return None;
        }
        auth_response = payload[pos..pos + length].to_vec();
        pos += length;
    } else if capabilities & CLIENT_SECURE_CONNECTION != 0 {
        if pos >= payload.len() {
            return None;
        }
        let length = payload[pos] as usize;
        pos += 1;
        if pos.saturating_add(length) > payload.len() {
            return None;
        }
        auth_response = payload[pos..pos + length].to_vec();
        pos += length;
    } else if let Some(rel) = payload[pos..].iter().position(|b| *b == 0) {
        let end = pos + rel;
        auth_response = payload[pos..end].to_vec();
        pos = end + 1;
    }

    let mut database = String::new();
    if capabilities & CLIENT_CONNECT_WITH_DB != 0 && pos < payload.len() {
        if let Some(rel) = payload[pos..].iter().position(|b| *b == 0) {
            let end = pos + rel;
            database = String::from_utf8_lossy(&payload[pos..end]).to_string();
            pos = end + 1;
        }
    }
    let mut auth_plugin = String::new();
    if capabilities & CLIENT_PLUGIN_AUTH != 0 && pos < payload.len() {
        let end = payload[pos..]
            .iter()
            .position(|b| *b == 0)
            .map(|i| pos + i)
            .unwrap_or(payload.len());
        auth_plugin = String::from_utf8_lossy(&payload[pos..end]).to_string();
    }
    Some(HandshakeResponse {
        capabilities,
        max_packet,
        charset,
        username,
        auth_response,
        database,
        auth_plugin,
    })
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct OkPacket {
    pub affected_rows: u64,
    pub last_insert_id: u64,
    pub status: u16,
    pub warnings: u16,
    pub info: String,
}

pub fn parse_ok(payload: &[u8]) -> Option<OkPacket> {
    if payload.is_empty() || payload[0] != OK_HEADER {
        return None;
    }
    let mut pos = 1usize;
    let (affected, next) = read_lenenc_int(payload, pos);
    pos = next;
    let (insert_id, next) = read_lenenc_int(payload, pos);
    pos = next;
    let affected_rows = affected.unwrap_or(0);
    let last_insert_id = insert_id.unwrap_or(0);
    let mut status = 0u16;
    let mut warnings = 0u16;
    if pos + 4 <= payload.len() {
        status = read_u16_le(payload, pos);
        warnings = read_u16_le(payload, pos + 2);
        pos += 4;
    } else if pos + 2 <= payload.len() {
        status = read_u16_le(payload, pos);
        pos += 2;
    }
    let info = String::from_utf8_lossy(&payload[pos.min(payload.len())..]).to_string();
    Some(OkPacket {
        affected_rows,
        last_insert_id,
        status,
        warnings,
        info,
    })
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct MysqlErr {
    pub code: u16,
    pub sql_state: String,
    pub message: String,
}

pub fn parse_err(payload: &[u8]) -> Option<MysqlErr> {
    if payload.is_empty() || payload[0] != ERR_HEADER || payload.len() < 3 {
        return None;
    }
    let code = read_u16_le(payload, 1);
    let mut pos = 3usize;
    let mut sql_state = String::new();
    if payload.len() > pos && payload[pos] == b'#' {
        let end = (pos + 6).min(payload.len());
        sql_state = String::from_utf8_lossy(&payload[pos + 1..end]).to_string();
        pos += 6;
    }
    let message = String::from_utf8_lossy(&payload[pos.min(payload.len())..]).to_string();
    Some(MysqlErr {
        code,
        sql_state,
        message,
    })
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct EofPacket {
    pub warnings: u16,
    pub status: u16,
}

pub fn parse_eof(payload: &[u8]) -> Option<EofPacket> {
    if payload.is_empty() || payload[0] != EOF_HEADER || payload.len() > 5 {
        return None;
    }
    let mut warnings = 0u16;
    let mut status = 0u16;
    if payload.len() >= 3 {
        warnings = read_u16_le(payload, 1);
    }
    if payload.len() >= 5 {
        status = read_u16_le(payload, 3);
    }
    Some(EofPacket { warnings, status })
}

fn is_eof(payload: &[u8]) -> bool {
    payload.first() == Some(&EOF_HEADER) && payload.len() < 9
}

pub fn native_password_scramble(pw: &[u8], salt: &[u8]) -> Vec<u8> {
    let stage1 = Sha1::digest(pw);
    let stage2 = Sha1::digest(stage1);
    let mut input = Vec::with_capacity(salt.len() + stage2.len());
    input.extend_from_slice(salt);
    input.extend_from_slice(&stage2);
    let stage3 = Sha1::digest(&input);
    stage1
        .iter()
        .zip(stage3.iter())
        .map(|(a, b)| a ^ b)
        .collect()
}

pub fn caching_sha2_scramble(pw: &[u8], salt: &[u8]) -> Vec<u8> {
    let digest1 = Sha256::digest(pw);
    let digest2 = Sha256::digest(digest1);
    let mut input = Vec::with_capacity(digest2.len() + salt.len());
    input.extend_from_slice(&digest2);
    input.extend_from_slice(salt);
    let digest3 = Sha256::digest(&input);
    digest1
        .iter()
        .zip(digest3.iter())
        .map(|(a, b)| a ^ b)
        .collect()
}

pub fn verify_native_password(pw: &[u8], salt: &[u8], response: &[u8]) -> bool {
    native_password_scramble(pw, salt) == response
}

pub fn verify_caching_sha2(pw: &[u8], salt: &[u8], response: &[u8]) -> bool {
    caching_sha2_scramble(pw, salt) == response
}

pub fn crack_response(
    salt: &[u8],
    response: &[u8],
    candidates: &[String],
    plugin: &str,
) -> Option<String> {
    let sha2 = plugin.to_lowercase().contains("sha2");
    for candidate in candidates {
        let ok = if sha2 {
            verify_caching_sha2(candidate.as_bytes(), salt, response)
        } else {
            verify_native_password(candidate.as_bytes(), salt, response)
        };
        if ok {
            return Some(candidate.clone());
        }
    }
    None
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ColumnDefinition {
    pub catalog: String,
    pub schema: String,
    pub table: String,
    pub org_table: String,
    pub name: String,
    pub org_name: String,
    pub charset: u16,
    pub column_length: u32,
    pub type_code: u8,
    pub type_name: String,
    pub flags: u16,
    pub decimals: u8,
}

pub fn parse_column_definition(payload: &[u8]) -> Option<ColumnDefinition> {
    let mut pos = 0usize;
    let mut values: Vec<String> = Vec::new();
    for _ in 0..6 {
        let (value, next) = read_lenenc_str(payload, pos);
        let value = value?;
        values.push(value);
        pos = next;
    }
    let (fixed_len, next) = read_lenenc_int(payload, pos);
    pos = next;
    let fixed_len = fixed_len? as usize;
    if pos.saturating_add(fixed_len) > payload.len() {
        return None;
    }
    let fixed = &payload[pos..pos + fixed_len];
    if fixed.len() < 10 {
        return None;
    }
    let type_code = fixed[6];
    Some(ColumnDefinition {
        catalog: values[0].clone(),
        schema: values[1].clone(),
        table: values[2].clone(),
        org_table: values[3].clone(),
        name: values[4].clone(),
        org_name: values[5].clone(),
        charset: read_u16_le(fixed, 0),
        column_length: read_u32_le(fixed, 2),
        type_code,
        type_name: column_type_name(type_code),
        flags: read_u16_le(fixed, 7),
        decimals: fixed[9],
    })
}

pub fn decode_text_row(payload: &[u8], columns: Option<usize>) -> Vec<Option<String>> {
    let mut values: Vec<Option<String>> = Vec::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        if let Some(target) = columns {
            if values.len() >= target {
                break;
            }
        }
        if payload[pos] == 0xFB {
            values.push(None);
            pos += 1;
            continue;
        }
        let (length, next) = read_lenenc_int(payload, pos);
        pos = next;
        let Some(length) = length else {
            break;
        };
        let length = length as usize;
        if pos.saturating_add(length) > payload.len() {
            break;
        }
        values.push(Some(
            String::from_utf8_lossy(&payload[pos..pos + length]).to_string(),
        ));
        pos += length;
    }
    values
}

fn decode_row_exact(payload: &[u8], count: usize) -> Option<Vec<Option<String>>> {
    let mut values: Vec<Option<String>> = Vec::new();
    let mut pos = 0usize;
    while values.len() < count {
        if pos >= payload.len() {
            return None;
        }
        if payload[pos] == 0xFB {
            values.push(None);
            pos += 1;
            continue;
        }
        let (length, next) = read_lenenc_int(payload, pos);
        pos = next;
        let length = length? as usize;
        if pos.saturating_add(length) > payload.len() {
            return None;
        }
        values.push(Some(
            String::from_utf8_lossy(&payload[pos..pos + length]).to_string(),
        ));
        pos += length;
    }
    if pos != payload.len() {
        return None;
    }
    Some(values)
}

#[derive(Debug, Clone, Default)]
pub struct ResultSet {
    pub columns: Vec<ColumnDefinition>,
    pub column_names: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    pub error: Option<MysqlErr>,
    pub ok: Option<ResultOk>,
    pub column_count: usize,
    pub consumed: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ResultOk {
    Ok(OkPacket),
    Eof(EofPacket),
}

impl ResultSet {
    pub fn new(packets: &[Vec<u8>]) -> Self {
        let mut result = ResultSet::default();
        result.parse(packets);
        result
    }

    fn next_packet<'a>(&mut self, packets: &'a [Vec<u8>], idx: &mut usize) -> Option<&'a [u8]> {
        if *idx >= packets.len() {
            return None;
        }
        let packet = &packets[*idx];
        *idx += 1;
        self.consumed += 1;
        Some(packet.as_slice())
    }

    fn parse(&mut self, packets: &[Vec<u8>]) {
        let mut idx = 0usize;
        let Some(first) = self.next_packet(packets, &mut idx) else {
            return;
        };
        if first.first() == Some(&ERR_HEADER) {
            self.error = parse_err(first);
            return;
        }
        if first.first() == Some(&OK_HEADER) {
            self.ok = parse_ok(first).map(ResultOk::Ok);
            return;
        }
        let (count, _) = read_lenenc_int(first, 0);
        self.column_count = count.unwrap_or(0) as usize;

        while self.columns.len() < self.column_count {
            let Some(packet) = self.next_packet(packets, &mut idx) else {
                return;
            };
            if packet.first() == Some(&ERR_HEADER) {
                self.error = parse_err(packet);
                return;
            }
            if is_eof(packet) {
                return;
            }
            let Some(column) = parse_column_definition(packet) else {
                break;
            };
            self.column_names.push(column.name.clone());
            self.columns.push(column);
        }

        let mut current = self.next_packet(packets, &mut idx).map(|p| p.to_vec());
        if let Some(packet) = &current {
            if is_eof(packet) {
                current = self.next_packet(packets, &mut idx).map(|p| p.to_vec());
            }
        }
        while let Some(packet) = current {
            if packet.first() == Some(&ERR_HEADER) {
                self.error = parse_err(&packet);
                return;
            }
            if is_eof(&packet) {
                self.ok = parse_eof(&packet).map(ResultOk::Eof);
                return;
            }
            if packet.first() == Some(&OK_HEADER) && self.column_count > 0 {
                if let Some(row) = decode_row_exact(&packet, self.column_count) {
                    if self.rows.len() < MAX_ROWS {
                        self.rows.push(row);
                    }
                    current = self.next_packet(packets, &mut idx).map(|p| p.to_vec());
                    continue;
                }
                self.ok = parse_ok(&packet).map(ResultOk::Ok);
                return;
            }
            if self.rows.len() < MAX_ROWS {
                self.rows
                    .push(decode_text_row(&packet, Some(self.column_count)));
            }
            current = self.next_packet(packets, &mut idx).map(|p| p.to_vec());
        }
    }

    pub fn succeeded(&self) -> bool {
        self.error.is_none()
            && (!self.rows.is_empty() || self.ok.is_some() || !self.columns.is_empty())
    }
}

pub fn parse_local_infile_request(payload: &[u8]) -> Option<String> {
    if payload.first() != Some(&LOCAL_INFILE_HEADER) {
        return None;
    }
    let mut name = &payload[1..];
    while name.last() == Some(&0) {
        name = &name[..name.len() - 1];
    }
    if name.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(name).to_string())
}

pub fn load_data_chunks(payloads: &[Vec<u8>]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for item in payloads {
        let mut data: &[u8] = item;
        if data.len() >= 4 {
            let declared = (data[0] as usize)
                | ((data[1] as usize) << 8)
                | ((data[2] as usize) << 16);
            if declared == data.len() - 4 {
                data = &data[4..];
            }
        }
        if data.is_empty() {
            continue;
        }
        let room = MAX_DATA_BYTES.saturating_sub(out.len());
        let take = data.len().min(room);
        out.extend_from_slice(&data[..take]);
        if out.len() >= MAX_DATA_BYTES {
            break;
        }
    }
    out.truncate(MAX_DATA_BYTES);
    out
}

#[derive(Debug, Clone, Default)]
pub struct MysqlResultSet {
    pub query: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    pub error: Option<MysqlErr>,
}

#[derive(Debug, Clone, Default)]
pub struct LocalInfile {
    pub query: String,
    pub filename: String,
    pub size: usize,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct LoadFileResult {
    pub query: String,
    pub values: Vec<Option<String>>,
}

#[derive(Debug, Clone, Default)]
pub struct MysqlSummary {
    pub host: String,
    pub port: i64,
    pub server_version: String,
    pub auth_plugin: String,
    pub users: Vec<String>,
    pub databases: Vec<String>,
    pub queries: Vec<String>,
    pub result_sets: Vec<MysqlResultSet>,
    pub local_infiles: Vec<LocalInfile>,
    pub load_file_results: Vec<LoadFileResult>,
}

fn push_unique(items: &mut Vec<String>, value: &str) {
    if !value.is_empty() && !items.iter().any(|item| item == value) {
        items.push(value.to_string());
    }
}

pub fn summarise_stream(streams: &[StreamData]) -> MysqlSummary {
    let mut summary = MysqlSummary::default();
    let mut server_idx: Option<usize> = None;
    let mut server_packets: Vec<Vec<u8>> = Vec::new();
    let mut handshake: Option<Handshake> = None;
    for (index, stream) in streams.iter().enumerate() {
        let packets: Vec<Vec<u8>> = iter_packets(&stream.data)
            .into_iter()
            .map(|(_, payload)| payload)
            .collect();
        if packets.first().map(|p| p.first() == Some(&0x0a)).unwrap_or(false) {
            if let Some(parsed) = parse_handshake(&packets[0]) {
                server_idx = Some(index);
                server_packets = packets;
                handshake = Some(parsed);
                break;
            }
        }
    }
    let (Some(server_idx), Some(handshake)) = (server_idx, handshake) else {
        return summary;
    };
    let server = &streams[server_idx];
    summary.host = server.src.clone();
    summary.port = server.sport.trim().parse::<i64>().unwrap_or(0);
    summary.server_version = handshake.server_version.clone();
    summary.auth_plugin = handshake.auth_plugin.clone();

    let client = streams
        .iter()
        .enumerate()
        .find(|(index, _)| *index != server_idx)
        .map(|(_, stream)| stream);
    let client_packets: Vec<Vec<u8>> = client
        .map(|stream| {
            iter_packets(&stream.data)
                .into_iter()
                .map(|(_, payload)| payload)
                .collect()
        })
        .unwrap_or_default();

    let mut si = 1usize;
    let mut ci = 0usize;
    if !client_packets.is_empty() {
        if let Some(response) = parse_handshake_response(&client_packets[0]) {
            push_unique(&mut summary.users, &response.username);
            push_unique(&mut summary.databases, &response.database);
        }
        ci = 1;
    }

    let mut pending_query = String::new();
    let mut total_rows = 0usize;

    while si < server_packets.len() && ci < client_packets.len() {
        let current = server_packets[si].clone();
        si += 1;

        if current.first() == Some(&LOCAL_INFILE_HEADER) {
            let filename = parse_local_infile_request(&current).unwrap_or_default();
            let mut blob: Vec<u8> = Vec::new();
            while ci < client_packets.len() {
                let chunk = &client_packets[ci];
                ci += 1;
                if chunk.is_empty() {
                    break;
                }
                if blob.len() >= MAX_DATA_BYTES {
                    continue;
                }
                blob.extend_from_slice(chunk);
            }
            let entry = LocalInfile {
                query: pending_query.clone(),
                filename,
                size: blob.len(),
                data: blob[..blob.len().min(MAX_DATA_BYTES)].to_vec(),
            };
            if summary.local_infiles.len() < MAX_QUERIES {
                summary.local_infiles.push(entry);
            }
            pending_query.clear();
            continue;
        }

        if current.first() == Some(&ERR_HEADER) {
            if !pending_query.is_empty() && summary.result_sets.len() < MAX_QUERIES {
                summary.result_sets.push(MysqlResultSet {
                    query: pending_query.clone(),
                    columns: Vec::new(),
                    rows: Vec::new(),
                    error: parse_err(&current),
                });
            }
            pending_query.clear();
        } else if current.first() == Some(&OK_HEADER) || is_eof(&current) {
            pending_query.clear();
        } else {
            let slice: Vec<Vec<u8>> = server_packets[si - 1..].to_vec();
            let result = ResultSet::new(&slice);
            si += result.consumed.saturating_sub(1);
            let remaining_rows = MAX_ROWS.saturating_sub(total_rows);
            let rows: Vec<Vec<Option<String>>> = if remaining_rows > 0 {
                result.rows.iter().take(remaining_rows).cloned().collect()
            } else {
                Vec::new()
            };
            total_rows += rows.len();
            if !pending_query.is_empty() && summary.result_sets.len() < MAX_QUERIES {
                summary.result_sets.push(MysqlResultSet {
                    query: pending_query.clone(),
                    columns: result.column_names.clone(),
                    rows: rows.clone(),
                    error: result.error.clone(),
                });
                if pending_query.to_uppercase().contains("LOAD_FILE") && !result.rows.is_empty() {
                    let values: Vec<Option<String>> = result
                        .rows
                        .iter()
                        .flat_map(|row| row.iter().cloned())
                        .collect();
                    if summary.load_file_results.len() < MAX_QUERIES {
                        summary.load_file_results.push(LoadFileResult {
                            query: pending_query.clone(),
                            values,
                        });
                    }
                }
            }
            pending_query.clear();
        }

        while ci < client_packets.len() {
            let command = client_packets[ci].clone();
            ci += 1;
            if command.is_empty() {
                continue;
            }
            if command[0] >= 0x20 {
                continue;
            }
            if command[0] == COM_QUERY {
                let text = String::from_utf8_lossy(&command[1..]).to_string();
                pending_query = text.clone();
                if summary.queries.len() < MAX_QUERIES {
                    summary.queries.push(text);
                }
            } else if command[0] == COM_INIT_DB {
                let mut name = &command[1..];
                while name.last() == Some(&0) {
                    name = &name[..name.len() - 1];
                }
                push_unique(&mut summary.databases, &String::from_utf8_lossy(name));
            } else if command[0] == COM_QUIT {
                ci = client_packets.len();
            }
            break;
        }
    }

    while si < server_packets.len() && pending_query.is_empty() {
        let current = server_packets[si].clone();
        si += 1;
        if matches!(
            current.first().copied(),
            Some(OK_HEADER) | Some(ERR_HEADER) | Some(EOF_HEADER) | Some(LOCAL_INFILE_HEADER)
        ) {
            continue;
        }
        let slice: Vec<Vec<u8>> = server_packets[si - 1..].to_vec();
        let result = ResultSet::new(&slice);
        si += result.consumed.saturating_sub(1);
        if !result.rows.is_empty() && total_rows < MAX_ROWS {
            let take: Vec<Vec<Option<String>>> = result
                .rows
                .iter()
                .take(MAX_ROWS - total_rows)
                .cloned()
                .collect();
            total_rows += take.len();
            summary.result_sets.push(MysqlResultSet {
                query: String::new(),
                columns: result.column_names.clone(),
                rows: take,
                error: result.error.clone(),
            });
        }
    }

    while ci < client_packets.len() {
        let command = client_packets[ci].clone();
        ci += 1;
        if command.is_empty() || command[0] >= 0x20 {
            continue;
        }
        if command[0] == COM_QUERY {
            let text = String::from_utf8_lossy(&command[1..]).to_string();
            if summary.queries.len() < MAX_QUERIES
                && !summary.queries.iter().any(|item| item == &text)
            {
                summary.queries.push(text);
            }
        } else if command[0] == COM_INIT_DB {
            let mut name = &command[1..];
            while name.last() == Some(&0) {
                name = &name[..name.len() - 1];
            }
            push_unique(&mut summary.databases, &String::from_utf8_lossy(name));
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(payload: &[u8], seq: u8) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
        out.push(seq);
        out.extend_from_slice(payload);
        out
    }

    fn lenenc(value: usize) -> Vec<u8> {
        if value < 0xFB {
            vec![value as u8]
        } else if value < 0x10000 {
            let mut out = vec![0xFC];
            out.extend_from_slice(&(value as u16).to_le_bytes());
            out
        } else {
            let mut out = vec![0xFE];
            out.extend_from_slice(&(value as u64).to_le_bytes());
            out
        }
    }

    fn lstr(value: &str) -> Vec<u8> {
        let mut out = lenenc(value.len());
        out.extend_from_slice(value.as_bytes());
        out
    }

    fn handshake() -> Vec<u8> {
        let caps = CLIENT_LONG_PASSWORD
            | CLIENT_PROTOCOL_41
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_DEPRECATE_EOF;
        let salt: Vec<u8> = (1u8..=20).collect();
        let mut out = vec![10u8];
        out.extend_from_slice(b"8.0.36\0");
        out.extend_from_slice(&42u32.to_le_bytes());
        out.extend_from_slice(&salt[..8]);
        out.push(0);
        out.extend_from_slice(&((caps & 0xFFFF) as u16).to_le_bytes());
        out.push(33);
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&((caps >> 16) as u16).to_le_bytes());
        out.push((salt.len() + 1) as u8);
        out.extend_from_slice(&[0u8; 10]);
        out.extend_from_slice(&salt[8..]);
        out.push(0);
        out.extend_from_slice(b"caching_sha2_password\0");
        out
    }

    #[test]
    fn framing_and_handshake_roundtrip() {
        let data = [packet(b"hello", 3), packet(b"world", 4)].concat();
        let packets = iter_packets(&data);
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0], (3, b"hello".to_vec()));
        let greeting = parse_handshake(&handshake()).unwrap();
        assert_eq!(greeting.server_version, "8.0.36");
        assert_eq!(greeting.connection_id, 42);
        assert_eq!(greeting.auth_plugin, "caching_sha2_password");
        assert_eq!(greeting.salt, (1u8..=20).collect::<Vec<u8>>());
        assert!(parse_handshake(b"").is_none());
        assert!(parse_handshake(b"\x0a5.7-log").is_none());
    }

    #[test]
    fn result_set_classic_and_deprecate_eof() {
        let mut col = Vec::new();
        for value in ["def", "ctf", "users", "users", "name", "name"] {
            col.extend(lstr(value));
        }
        col.push(0x0c);
        col.extend_from_slice(&33u16.to_le_bytes());
        col.extend_from_slice(&255u32.to_le_bytes());
        col.push(253);
        col.extend_from_slice(&0u16.to_le_bytes());
        col.push(0);
        col.extend_from_slice(&[0, 0]);

        let eof = vec![0xFE, 0, 0, 2, 0];
        let row = {
            let mut out = lstr("alice");
            out.push(0xFB);
            out.extend(lstr("42"));
            out
        };
        let packets = vec![
            lenenc(2),
            col.clone(),
            col.clone(),
            eof.clone(),
            row.clone(),
            eof.clone(),
        ];
        let result = ResultSet::new(&packets);
        assert_eq!(result.column_names, vec!["name", "name"]);
        assert_eq!(result.rows, vec![vec![Some("alice".into()), None]]);
        assert_eq!(result.consumed, packets.len());
        assert!(result.succeeded());

        let dep = vec![lenenc(1), col, row, vec![0, 0, 0, 2, 0, 0, 0]];
        let result = ResultSet::new(&dep);
        assert_eq!(result.rows.len(), 1);
        assert!(result.ok.is_some());
    }

    #[test]
    fn local_infile_request_and_chunks() {
        assert_eq!(
            parse_local_infile_request(b"\xfb/etc/passwd").as_deref(),
            Some("/etc/passwd")
        );
        assert_eq!(
            parse_local_infile_request(b"\xfbflag.txt\0").as_deref(),
            Some("flag.txt")
        );
        assert!(parse_local_infile_request(b"\x00").is_none());
        let chunks = vec![
            packet(b"root:x:0:0\n", 1),
            packet(b"daemon:x:1:0\n", 2),
            packet(b"", 3),
        ];
        assert_eq!(load_data_chunks(&chunks), b"root:x:0:0\ndaemon:x:1:0\n");
        assert_eq!(load_data_chunks(&[b"abc".to_vec(), b"def".to_vec()]), b"abcdef");
    }

    #[test]
    fn handshake_response_and_error_packets() {
        let caps = CLIENT_LONG_PASSWORD
            | CLIENT_PROTOCOL_41
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_DEPRECATE_EOF;
        let salt: Vec<u8> = (1u8..=20).collect();
        let auth = caching_sha2_scramble(b"s3cret", &salt);
        let mut payload = Vec::new();
        payload.extend_from_slice(&caps.to_le_bytes());
        payload.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
        payload.push(33);
        payload.extend_from_slice(&[0u8; 23]);
        payload.extend_from_slice(b"root\0");
        payload.push(auth.len() as u8);
        payload.extend_from_slice(&auth);
        payload.extend_from_slice(b"ctf\0caching_sha2_password\0");
        let response = parse_handshake_response(&payload).unwrap();
        assert_eq!(response.username, "root");
        assert_eq!(response.database, "ctf");
        assert_eq!(response.auth_plugin, "caching_sha2_password");
        assert!(verify_caching_sha2(b"s3cret", &salt, &response.auth_response));
        assert!(parse_handshake_response(b"").is_none());
        assert!(parse_handshake_response(&[0u8; 32]).is_none());

        let mut err = vec![0xFF, 0x7A, 0x04, b'#'];
        err.extend_from_slice(b"42S02denied");
        let parsed = parse_err(&err).unwrap();
        assert_eq!(parsed.code, 1146);
        assert_eq!(parsed.sql_state, "42S02");
        assert_eq!(parsed.message, "denied");
        assert!(parse_err(b"\xff").is_none());
        assert!(parse_ok(b"\x00\x03\x07\x02\x00\x00\x00Rows").is_some());
    }

    #[test]
    fn scrambles_match_known_vectors() {
        let salt: Vec<u8> = (1u8..=20).collect();
        let native = native_password_scramble(b"pw", &salt);
        assert!(verify_native_password(b"pw", &salt, &native));
        assert!(!verify_native_password(b"wrong", &salt, &native));
        let sha2 = caching_sha2_scramble(b"p@ss", &salt);
        assert!(verify_caching_sha2(b"p@ss", &salt, &sha2));
        assert!(!verify_caching_sha2(b"p@ss", &salt, &native));
    }

    fn fake_stream(src: &str, sport: &str, dst: &str, dport: &str, data: Vec<u8>) -> StreamData {
        StreamData {
            src: src.into(),
            sport: sport.into(),
            dst: dst.into(),
            dport: dport.into(),
            data,
            ..Default::default()
        }
    }

    #[test]
    fn summarise_stream_extracts_query_and_local_infile() {
        let file_data = b"root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1\n";
        let mut server_payloads: Vec<Vec<u8>> = vec![handshake(), vec![0, 0, 0, 2, 0, 0, 0]];
        // Result set: column count, column definition, row, EOF.
        server_payloads.push(lenenc(1));
        let mut col = Vec::new();
        for value in ["def", "ctf", "users", "users", "name", "name"] {
            col.extend(lstr(value));
        }
        col.push(0x0c);
        col.extend_from_slice(&33u16.to_le_bytes());
        col.extend_from_slice(&255u32.to_le_bytes());
        col.push(253);
        col.extend_from_slice(&0u16.to_le_bytes());
        col.push(0);
        col.extend_from_slice(&[0, 0]);
        server_payloads.push(col);
        server_payloads.push(lstr("alice"));
        server_payloads.push(vec![0xFE, 0, 0, 2, 0]);
        server_payloads.push(b"\xfb/etc/passwd".to_vec());
        server_payloads.push(vec![0, 2, 0, 2, 0, 0, 0]);

        let server_data: Vec<u8> = server_payloads
            .iter()
            .enumerate()
            .flat_map(|(i, p)| packet(p, i as u8))
            .collect();
        let client_payloads: Vec<Vec<u8>> = vec![
            vec![0u8; 32],
            b"\x03SELECT name FROM users".to_vec(),
            b"\x03LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE dump".to_vec(),
            file_data.to_vec(),
            Vec::new(),
        ];
        let client_data: Vec<u8> = client_payloads
            .iter()
            .enumerate()
            .flat_map(|(i, p)| packet(p, i as u8))
            .collect();
        let streams = vec![
            fake_stream("10.0.0.2", "50000", "10.0.0.1", "3306", client_data),
            fake_stream("10.0.0.1", "3306", "10.0.0.2", "50000", server_data),
        ];
        let summary = summarise_stream(&streams);
        assert_eq!(summary.host, "10.0.0.1");
        assert_eq!(summary.port, 3306);
        assert_eq!(summary.queries.len(), 2);
        assert_eq!(summary.result_sets.len(), 1);
        assert_eq!(summary.result_sets[0].columns, vec!["name"]);
        assert_eq!(
            summary.result_sets[0].rows,
            vec![vec![Some("alice".into())]]
        );
        assert_eq!(summary.local_infiles.len(), 1);
        assert_eq!(summary.local_infiles[0].filename, "/etc/passwd");
        assert_eq!(summary.local_infiles[0].size, file_data.len());
        assert_eq!(summary.local_infiles[0].data, file_data);
    }
}
