//! PostgreSQL frontend/backend protocol parsing and analysis.
//!
//! Port of ``fnet/utils/postgres.py`` and ``fnet/features/postgres.py``.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;

use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use fnet_core::pcap::payload_text_bytes;
use regex::Regex;

use crate::common::clean_cell;
use crate::crypto_w1e::md5_hex;
use crate::streams::{default_ports, matched_streams, report_non_default, StreamData};

pub const PROTOCOL_V3: i32 = 196608;
pub const SSL_REQUEST: i32 = 80877103;
pub const CANCEL_REQUEST: i32 = 80877102;
pub const GSSENC_REQUEST: i32 = 80877104;
pub const MAX_MESSAGE: usize = 64 * 1024 * 1024;
const MAX_LISTED_ROWS: usize = 20;

pub fn frontend_type(kind: &str) -> Option<&'static str> {
    match kind {
        "Q" => Some("Query"),
        "P" => Some("Parse"),
        "B" => Some("Bind"),
        "E" => Some("Execute"),
        "D" => Some("Describe"),
        "C" => Some("Close"),
        "S" => Some("Sync"),
        "H" => Some("Flush"),
        "X" => Some("Terminate"),
        "F" => Some("FunctionCall"),
        "d" => Some("CopyData"),
        "c" => Some("CopyDone"),
        "f" => Some("CopyFail"),
        "p" => Some("PasswordMessage"),
        _ => None,
    }
}

pub fn backend_type(kind: &str) -> Option<&'static str> {
    match kind {
        "R" => Some("Authentication"),
        "E" => Some("ErrorResponse"),
        "N" => Some("NoticeResponse"),
        "S" => Some("ParameterStatus"),
        "K" => Some("BackendKeyData"),
        "Z" => Some("ReadyForQuery"),
        "T" => Some("RowDescription"),
        "D" => Some("DataRow"),
        "C" => Some("CommandComplete"),
        "1" => Some("ParseComplete"),
        "2" => Some("BindComplete"),
        "3" => Some("CloseComplete"),
        "n" => Some("NoData"),
        "s" => Some("PortalSuspended"),
        "I" => Some("EmptyQueryResponse"),
        "G" => Some("CopyInResponse"),
        "H" => Some("CopyOutResponse"),
        "W" => Some("CopyBothResponse"),
        "d" => Some("CopyData"),
        "c" => Some("CopyDone"),
        "V" => Some("FunctionCallResponse"),
        "t" => Some("ParameterDescription"),
        "A" => Some("NotificationResponse"),
        _ => None,
    }
}

pub fn type_name(oid: i32) -> &'static str {
    match oid {
        16 => "bool",
        17 => "bytea",
        18 => "char",
        19 => "name",
        20 => "int8",
        21 => "int2",
        23 => "int4",
        25 => "text",
        26 => "oid",
        114 => "json",
        700 => "float4",
        701 => "float8",
        1043 => "varchar",
        1082 => "date",
        1114 => "timestamp",
        1184 => "timestamptz",
        1700 => "numeric",
        2950 => "uuid",
        3802 => "jsonb",
        _ => "",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgError(pub String);

fn err<T>(message: &str) -> Result<T, PgError> {
    Err(PgError(message.to_string()))
}

fn read_i16_be(data: &[u8], index: usize) -> Result<i16, PgError> {
    if index + 2 > data.len() {
        return err("truncated int16");
    }
    Ok(i16::from_be_bytes([data[index], data[index + 1]]))
}

fn read_i32_be(data: &[u8], index: usize) -> Result<i32, PgError> {
    if index + 4 > data.len() {
        return err("truncated int32");
    }
    Ok(i32::from_be_bytes([
        data[index],
        data[index + 1],
        data[index + 2],
        data[index + 3],
    ]))
}

fn cstring(data: &[u8], index: usize) -> Result<(String, usize), PgError> {
    if index > data.len() {
        return err("unterminated cstring");
    }
    let Some(pos) = data[index..].iter().position(|&byte| byte == 0) else {
        return err("unterminated cstring");
    };
    let end = index + pos;
    Ok((
        String::from_utf8_lossy(&data[index..end]).to_string(),
        end + 1,
    ))
}

fn latin1(data: &[u8]) -> String {
    data.iter().map(|&byte| byte as char).collect()
}

pub fn decode_text(value: &[u8]) -> String {
    match std::str::from_utf8(value) {
        Ok(text) => text.to_string(),
        Err(_) => latin1(value),
    }
}

fn python_float_str(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 { "inf" } else { "-inf" }.to_string();
    }
    if value.fract() == 0.0 && value.abs() < 1e16 {
        format!("{value:.1}")
    } else {
        value.to_string()
    }
}

fn signed_big_int(value: &[u8]) -> i128 {
    let mut number: i128 = if value.first().map(|byte| byte & 0x80 != 0).unwrap_or(false) {
        -1
    } else {
        0
    };
    for byte in value {
        number = (number << 8) | (*byte as i128);
    }
    number
}

pub fn decode_binary(value: &[u8], oid: Option<i32>) -> String {
    let oid_value = oid.unwrap_or(0);
    if oid_value == 16 && value.len() == 1 {
        return if value[0] != 0 { "true" } else { "false" }.to_string();
    }
    if matches!(oid_value, 20 | 21 | 23 | 26) && matches!(value.len(), 2 | 4 | 8) {
        return signed_big_int(value).to_string();
    }
    if oid_value == 700 && value.len() == 4 {
        let number = f32::from_be_bytes([value[0], value[1], value[2], value[3]]);
        return python_float_str(number as f64);
    }
    if oid_value == 701 && value.len() == 8 {
        let number = f64::from_be_bytes([
            value[0], value[1], value[2], value[3], value[4], value[5], value[6], value[7],
        ]);
        return python_float_str(number);
    }
    if oid_value == 17 && !value.is_empty() {
        return format!("\\x{}", hex::encode(value));
    }
    if matches!(value.len(), 2 | 4 | 8) {
        let number = signed_big_int(value);
        if number.abs() < 10i128.pow(15) {
            return number.to_string();
        }
    }
    if value
        .iter()
        .all(|&byte| (32..127).contains(&byte) || byte == 9 || byte == 10 || byte == 13)
    {
        return String::from_utf8_lossy(value).to_string();
    }
    format!("\\x{}", hex::encode(value))
}

#[derive(Debug, Clone, Default)]
pub struct BoundParam {
    pub index: usize,
    pub oid: Option<i32>,
    pub type_name: String,
    pub format: String,
    pub is_null: bool,
    pub value: String,
    pub raw_len: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ColumnDesc {
    pub name: String,
    pub oid: i32,
    pub type_name: String,
    pub format: String,
}

#[derive(Debug, Clone, Default)]
pub struct PgFields {
    pub version: Option<i32>,
    pub kind: Option<String>,
    pub pid: Option<i32>,
    pub secret: Option<i32>,
    pub params: Vec<(String, String)>,
    pub statement: Option<String>,
    pub query: Option<String>,
    pub param_oids: Vec<i32>,
    pub portal: Option<String>,
    pub bound_params: Vec<BoundParam>,
    pub result_formats: Vec<i16>,
    pub target: Option<String>,
    pub name: Option<String>,
    pub max_rows: Option<i32>,
    pub error_fields: Vec<(String, String)>,
    pub parameter_status: Option<(String, String)>,
    pub auth_type: Option<i32>,
    pub salt: Option<String>,
    pub mechanisms: Vec<String>,
    pub data: Option<Vec<u8>>,
    pub columns: Vec<ColumnDesc>,
    pub values: Vec<String>,
    pub status: Option<String>,
    pub tag: Option<String>,
    pub count: Option<i32>,
    pub format: Option<u8>,
    pub copy_columns: Vec<u8>,
    pub password: Option<String>,
    pub body_len: Option<usize>,
    pub size: Option<usize>,
    pub truncated: bool,
}

impl PgFields {
    pub fn param(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    pub fn error_field(&self, key: &str) -> String {
        self.error_fields
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
            .unwrap_or_default()
    }

    pub fn query_text(&self) -> String {
        self.query.clone().unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
pub struct PgMessage {
    pub frame: String,
    pub offset: usize,
    pub direction: String,
    pub type_: String,
    pub name: String,
    pub fields: PgFields,
    pub raw: Vec<u8>,
}

fn insert_pair(pairs: &mut Vec<(String, String)>, key: String, value: String) {
    if let Some(entry) = pairs.iter_mut().find(|(name, _)| *name == key) {
        entry.1 = value;
    } else {
        pairs.push((key, value));
    }
}

fn parse_startup(body: &[u8]) -> Result<PgFields, PgError> {
    if body.len() < 4 {
        return err("short startup packet");
    }
    let code = read_i32_be(body, 0)?;
    if code == SSL_REQUEST {
        return Ok(PgFields {
            version: Some(code),
            kind: Some("SSLRequest".into()),
            ..Default::default()
        });
    }
    if code == CANCEL_REQUEST {
        let mut fields = PgFields {
            version: Some(code),
            kind: Some("CancelRequest".into()),
            ..Default::default()
        };
        if body.len() >= 12 {
            fields.pid = Some(read_i32_be(body, 4)?);
            fields.secret = Some(read_i32_be(body, 8)?);
        }
        return Ok(fields);
    }
    if code == GSSENC_REQUEST {
        return Ok(PgFields {
            version: Some(code),
            kind: Some("GSSENCRequest".into()),
            ..Default::default()
        });
    }
    let mut params: Vec<(String, String)> = Vec::new();
    let mut index = 4usize;
    while index < body.len() {
        if body[index] == 0 {
            break;
        }
        let Some(rel) = body[index..].iter().position(|&byte| byte == 0) else {
            break;
        };
        let end = index + rel;
        let key = String::from_utf8_lossy(&body[index..end]).to_string();
        index = end + 1;
        let Some(rel) = body[index..].iter().position(|&byte| byte == 0) else {
            break;
        };
        let end = index + rel;
        let value = String::from_utf8_lossy(&body[index..end]).to_string();
        index = end + 1;
        insert_pair(&mut params, key, value);
    }
    Ok(PgFields {
        version: Some(code),
        kind: Some("StartupMessage".into()),
        params,
        ..Default::default()
    })
}

fn parse_parse(body: &[u8]) -> Result<PgFields, PgError> {
    let (statement, mut index) = cstring(body, 0)?;
    let (query, next) = cstring(body, index)?;
    index = next;
    let (count, next) = read_i16_be(body, index).map(|v| (v, index + 2))?;
    index = next;
    let mut oids = Vec::new();
    for _ in 0..count.max(0) {
        let (oid, next) = read_i32_be(body, index).map(|v| (v, index + 4))?;
        index = next;
        oids.push(oid);
    }
    Ok(PgFields {
        statement: Some(statement),
        query: Some(query),
        param_oids: oids,
        ..Default::default()
    })
}

fn parse_bind(body: &[u8], statements: &HashMap<String, PgFields>) -> Result<PgFields, PgError> {
    let (portal, mut index) = cstring(body, 0)?;
    let (statement, next) = cstring(body, index)?;
    index = next;
    let (format_count, next) = read_i16_be(body, index).map(|v| (v, index + 2))?;
    index = next;
    let mut formats = Vec::new();
    for _ in 0..format_count.max(0) {
        let (fmt, next) = read_i16_be(body, index).map(|v| (v, index + 2))?;
        index = next;
        formats.push(fmt);
    }
    let (param_count, next) = read_i16_be(body, index).map(|v| (v, index + 2))?;
    index = next;
    let oids: Vec<i32> = statements
        .get(&statement)
        .map(|fields| fields.param_oids.clone())
        .unwrap_or_default();
    let mut params = Vec::new();
    for position in 0..param_count.max(0) as usize {
        let (length, next) = read_i32_be(body, index).map(|v| (v, index + 4))?;
        index = next;
        let value: Vec<u8>;
        let is_null: bool;
        if length < 0 {
            value = Vec::new();
            is_null = true;
        } else {
            let length_usize = length as usize;
            if index + length_usize > body.len() {
                return err("truncated Bind parameter");
            }
            value = body[index..index + length_usize].to_vec();
            index += length_usize;
            is_null = false;
        }
        let fmt = if position < formats.len() {
            formats[position]
        } else if !formats.is_empty() {
            formats[0]
        } else {
            0
        };
        let oid = if position < oids.len() {
            Some(oids[position])
        } else {
            None
        };
        let rendered = if is_null {
            String::new()
        } else if fmt == 1 {
            decode_binary(&value, oid)
        } else {
            decode_text(&value)
        };
        let type_name = type_name(oid.unwrap_or(0)).to_string();
        params.push(BoundParam {
            index: position,
            oid,
            type_name,
            format: if fmt == 1 { "binary" } else { "text" }.to_string(),
            is_null,
            value: rendered,
            raw_len: value.len(),
        });
    }
    let (result_count, next) = read_i16_be(body, index).map(|v| (v, index + 2))?;
    index = next;
    let mut result_formats = Vec::new();
    for _ in 0..result_count.max(0) {
        let (fmt, next) = read_i16_be(body, index).map(|v| (v, index + 2))?;
        index = next;
        result_formats.push(fmt);
    }
    Ok(PgFields {
        portal: Some(portal),
        statement: Some(statement),
        bound_params: params,
        result_formats,
        ..Default::default()
    })
}

fn parse_describe(body: &[u8]) -> Result<PgFields, PgError> {
    if body.is_empty() {
        return Ok(PgFields::default());
    }
    let target = (body[0] as char).to_string();
    let (name, _) = cstring(body, 1)?;
    Ok(PgFields {
        target: Some(target),
        name: Some(name),
        ..Default::default()
    })
}

fn parse_execute(body: &[u8]) -> Result<PgFields, PgError> {
    let (portal, index) = cstring(body, 0)?;
    let (max_rows, _) = read_i32_be(body, index).map(|v| (v, index + 4))?;
    Ok(PgFields {
        portal: Some(portal),
        max_rows: Some(max_rows),
        ..Default::default()
    })
}

fn parse_error(body: &[u8]) -> Result<PgFields, PgError> {
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut index = 0usize;
    while index < body.len() && body[index] != 0 {
        let code = (body[index] as char).to_string();
        index += 1;
        let Some(rel) = body[index..].iter().position(|&byte| byte == 0) else {
            break;
        };
        let end = index + rel;
        let value = String::from_utf8_lossy(&body[index..end]).to_string();
        insert_pair(&mut fields, code, value);
        index = end + 1;
    }
    Ok(PgFields {
        error_fields: fields,
        ..Default::default()
    })
}

fn parse_auth(body: &[u8]) -> Result<PgFields, PgError> {
    if body.len() < 4 {
        return Ok(PgFields::default());
    }
    let kind = read_i32_be(body, 0)?;
    let mut fields = PgFields {
        auth_type: Some(kind),
        ..Default::default()
    };
    let extra = &body[4..];
    if kind == 5 && extra.len() >= 4 {
        fields.kind = Some("md5".into());
        fields.salt = Some(hex::encode(&extra[..4]));
    } else if kind == 3 {
        fields.kind = Some("cleartext".into());
    } else if kind == 10 {
        fields.kind = Some("sasl".into());
        fields.mechanisms = extra
            .split(|&byte| byte == 0)
            .filter(|item| !item.is_empty())
            .map(|item| {
                item.iter()
                    .map(|&byte| if byte < 0x80 { byte as char } else { '\u{FFFD}' })
                    .collect::<String>()
            })
            .collect();
    } else if kind == 11 || kind == 12 {
        fields.kind = Some(if kind == 11 {
            "sasl-continue".into()
        } else {
            "sasl-final".into()
        });
        fields.data = Some(decode_text(extra).into_bytes());
    } else if kind == 0 {
        fields.kind = Some("ok".into());
    }
    Ok(fields)
}

fn parse_row_description(body: &[u8]) -> Result<PgFields, PgError> {
    let (count, mut index) = read_i16_be(body, 0).map(|v| (v, 0 + 2))?;
    let mut columns = Vec::new();
    for _ in 0..count.max(0) {
        let (name, next) = cstring(body, index)?;
        index = next;
        let (_table, next) = read_i32_be(body, index).map(|v| (v, index + 4))?;
        index = next;
        let (_attnum, next) = read_i16_be(body, index).map(|v| (v, index + 2))?;
        index = next;
        let (oid, next) = read_i32_be(body, index).map(|v| (v, index + 4))?;
        index = next;
        let (_typlen, next) = read_i16_be(body, index).map(|v| (v, index + 2))?;
        index = next;
        let (_typmod, next) = read_i32_be(body, index).map(|v| (v, index + 4))?;
        index = next;
        let (fmt, next) = read_i16_be(body, index).map(|v| (v, index + 2))?;
        index = next;
        columns.push(ColumnDesc {
            name,
            oid,
            type_name: type_name(oid).to_string(),
            format: if fmt != 0 { "binary" } else { "text" }.to_string(),
        });
    }
    Ok(PgFields {
        columns,
        ..Default::default()
    })
}

fn parse_data_row(body: &[u8]) -> Result<PgFields, PgError> {
    let (count, mut index) = read_i16_be(body, 0).map(|v| (v, 0 + 2))?;
    let mut values = Vec::new();
    for _ in 0..count.max(0) {
        let (length, next) = read_i32_be(body, index).map(|v| (v, index + 4))?;
        index = next;
        if length < 0 {
            values.push(String::new());
            continue;
        }
        let length_usize = length as usize;
        if index + length_usize > body.len() {
            return err("truncated DataRow");
        }
        values.push(decode_text(&body[index..index + length_usize]));
        index += length_usize;
    }
    Ok(PgFields {
        values,
        ..Default::default()
    })
}

fn parse_parameter_status(body: &[u8]) -> Result<PgFields, PgError> {
    let (name, index) = cstring(body, 0)?;
    let (value, _) = cstring(body, index)?;
    Ok(PgFields {
        parameter_status: Some((name, value)),
        ..Default::default()
    })
}

fn side_for(kind: &str, direction: &str) -> String {
    if direction == "frontend" || direction == "backend" {
        return direction.to_string();
    }
    if "QPBFXp".contains(kind) {
        return "frontend".to_string();
    }
    if "RNKZT123nsIGWVtA".contains(kind) {
        return "backend".to_string();
    }
    "backend".to_string()
}

fn strip_trailing_nul(body: &[u8]) -> &[u8] {
    if body.ends_with(b"\x00") {
        &body[..body.len() - 1]
    } else {
        body
    }
}

fn parse_message(
    kind: &str,
    body: &[u8],
    side: &str,
    statements: &HashMap<String, PgFields>,
) -> Result<PgFields, PgError> {
    if side == "frontend" {
        match kind {
            "Q" => {
                return Ok(PgFields {
                    query: Some(decode_text(strip_trailing_nul(body))),
                    ..Default::default()
                });
            }
            "P" => return parse_parse(body),
            "B" => return parse_bind(body, statements),
            "D" => return parse_describe(body),
            "E" => return parse_execute(body),
            "C" => return parse_describe(body),
            "F" => {
                return Ok(PgFields {
                    body_len: Some(body.len()),
                    ..Default::default()
                });
            }
            "p" => {
                return Ok(PgFields {
                    password: Some(decode_text(strip_trailing_nul(body))),
                    ..Default::default()
                });
            }
            "d" | "c" | "f" => {
                return Ok(PgFields {
                    data: Some(body.to_vec()),
                    size: Some(body.len()),
                    ..Default::default()
                });
            }
            _ => return Ok(PgFields::default()),
        }
    }
    match kind {
        "R" => parse_auth(body),
        "E" | "N" => parse_error(body),
        "S" => parse_parameter_status(body),
        "Z" => Ok(PgFields {
            status: Some(if body.is_empty() {
                String::new()
            } else {
                (body[0] as char).to_string()
            }),
            ..Default::default()
        }),
        "T" => parse_row_description(body),
        "D" => parse_data_row(body),
        "C" => Ok(PgFields {
            tag: Some(decode_text(strip_trailing_nul(body))),
            ..Default::default()
        }),
        "t" => {
            let (count, _) = read_i16_be(body, 0).map(|v| (v, 2))?;
            Ok(PgFields {
                count: Some(count as i32),
                ..Default::default()
            })
        }
        "G" | "H" | "W" => Ok(PgFields {
            format: Some(if body.is_empty() { 0 } else { body[0] }),
            copy_columns: body.get(1..).unwrap_or(&[]).to_vec(),
            ..Default::default()
        }),
        "K" => {
            if body.len() >= 8 {
                let pid = read_i32_be(body, 0)?;
                let secret = read_i32_be(body, 4)?;
                Ok(PgFields {
                    pid: Some(pid),
                    secret: Some(secret),
                    ..Default::default()
                })
            } else {
                Ok(PgFields::default())
            }
        }
        "d" | "c" => Ok(PgFields {
            data: Some(body.to_vec()),
            size: Some(body.len()),
            ..Default::default()
        }),
        _ => Ok(PgFields::default()),
    }
}

pub fn parse_stream<F: Fn(usize) -> String>(
    data: &[u8],
    frame_lookup: Option<&F>,
    direction: &str,
) -> Vec<PgMessage> {
    let mut messages = Vec::new();
    let mut statements: HashMap<String, PgFields> = HashMap::new();
    let mut index = 0usize;
    let size = data.len();
    let mut first = true;
    while index < size {
        if first && data.get(index) == Some(&0) {
            if index + 4 > size {
                break;
            }
            let length = read_i32_be(data, index).unwrap_or(0);
            if length < 8 || index + length as usize > size {
                break;
            }
            let length = length as usize;
            let body = &data[index + 4..index + length];
            let fields = match parse_startup(body) {
                Ok(fields) => fields,
                Err(_) => PgFields::default(),
            };
            let frame = frame_lookup.map(|lookup| lookup(index)).unwrap_or_default();
            let name = fields
                .kind
                .clone()
                .unwrap_or_else(|| "StartupMessage".to_string());
            messages.push(PgMessage {
                frame,
                offset: index,
                direction: "startup".into(),
                type_: "startup".into(),
                name,
                fields,
                raw: data[index..index + length].to_vec(),
            });
            index += length;
            first = false;
            continue;
        }
        first = false;
        if index + 5 > size {
            break;
        }
        let kind = (data[index] as char).to_string();
        let length = read_i32_be(data, index + 1).unwrap_or(0);
        if length < 4 || index + 1 + length as usize > size {
            break;
        }
        let length = length as usize;
        let body = &data[index + 5..index + 1 + length];
        let side = side_for(&kind, direction);
        let frame = frame_lookup.map(|lookup| lookup(index)).unwrap_or_default();
        let fields = match parse_message(&kind, body, &side, &statements) {
            Ok(fields) => {
                if side == "frontend" && kind == "P" {
                    let key = fields.statement.clone().unwrap_or_default();
                    statements.insert(key, fields.clone());
                }
                fields
            }
            Err(_) => PgFields {
                truncated: true,
                ..Default::default()
            },
        };
        let name = if side == "frontend" {
            frontend_type(&kind)
        } else {
            backend_type(&kind)
        }
        .map(str::to_string)
        .unwrap_or_else(|| kind.clone());
        messages.push(PgMessage {
            frame,
            offset: index,
            direction: side,
            type_: kind,
            name,
            fields,
            raw: data[index..index + 1 + length].to_vec(),
        });
        index += 1 + length;
    }
    messages
}

#[derive(Debug, Clone, Default)]
pub struct QueryRecord {
    pub frame: String,
    pub statement: String,
    pub portal: String,
    pub query: String,
    pub params: Vec<BoundParam>,
    pub execute_frames: Vec<String>,
}

pub fn queries(messages: &[PgMessage]) -> Vec<QueryRecord> {
    let mut pending: HashMap<String, PgFields> = HashMap::new();
    let mut results: Vec<QueryRecord> = Vec::new();
    let mut by_portal: HashMap<String, usize> = HashMap::new();
    for message in messages {
        if message.type_ == "P" && message.direction == "frontend" {
            pending.insert(
                message.fields.statement.clone().unwrap_or_default(),
                message.fields.clone(),
            );
        } else if message.type_ == "B" && message.direction == "frontend" {
            let statement = message.fields.statement.clone().unwrap_or_default();
            let query = pending
                .get(&statement)
                .and_then(|fields| fields.query.clone())
                .unwrap_or_default();
            let portal = message.fields.portal.clone().unwrap_or_default();
            results.push(QueryRecord {
                frame: message.frame.clone(),
                statement,
                portal: portal.clone(),
                query,
                params: message.fields.bound_params.clone(),
                execute_frames: Vec::new(),
            });
            by_portal.insert(portal, results.len() - 1);
        } else if message.type_ == "Q" && message.direction == "frontend" {
            results.push(QueryRecord {
                frame: message.frame.clone(),
                statement: String::new(),
                portal: String::new(),
                query: message.fields.query.clone().unwrap_or_default(),
                params: Vec::new(),
                execute_frames: Vec::new(),
            });
        } else if message.type_ == "E" && message.direction == "frontend" {
            let portal = message.fields.portal.clone().unwrap_or_default();
            if let Some(&idx) = by_portal.get(&portal) {
                results[idx].execute_frames.push(message.frame.clone());
            }
        }
    }
    results
}

#[derive(Debug, Clone)]
pub struct AuthEvent {
    pub frame: String,
    pub password: Option<String>,
    pub request: Option<String>,
    pub fields: Option<PgFields>,
}

pub fn auth_events(messages: &[PgMessage]) -> Vec<AuthEvent> {
    let mut events = Vec::new();
    for message in messages {
        if message.type_ == "R" && message.direction == "backend" {
            if let Some(kind) = message.fields.kind.clone() {
                if matches!(
                    kind.as_str(),
                    "cleartext" | "md5" | "sasl" | "sasl-continue" | "sasl-final"
                ) {
                    events.push(AuthEvent {
                        frame: message.frame.clone(),
                        password: None,
                        request: Some(kind),
                        fields: Some(message.fields.clone()),
                    });
                }
            }
        } else if message.type_ == "p" {
            if let Some(password) = message.fields.password.clone() {
                if !password.is_empty() {
                    events.push(AuthEvent {
                        frame: message.frame.clone(),
                        password: Some(password),
                        request: None,
                        fields: None,
                    });
                }
            }
        }
    }
    events
}

#[derive(Debug, Clone)]
pub struct CopyData {
    pub frame: String,
    pub direction: String,
    pub data: Vec<u8>,
}

pub fn copy_data(messages: &[PgMessage]) -> Vec<CopyData> {
    struct Pending {
        frame: String,
        direction: String,
        chunks: Vec<Vec<u8>>,
    }
    let mut copies: Vec<Pending> = Vec::new();
    let mut current: Option<usize> = None;
    for message in messages {
        if matches!(message.type_.as_str(), "G" | "H" | "W")
            && message.direction == "backend"
        {
            let direction = match message.type_.as_str() {
                "G" => "in",
                "H" => "out",
                _ => "both",
            };
            copies.push(Pending {
                frame: message.frame.clone(),
                direction: direction.to_string(),
                chunks: Vec::new(),
            });
            current = Some(copies.len() - 1);
        } else if message.type_ == "d" {
            if let Some(idx) = current {
                let data = message.fields.data.clone().unwrap_or_default();
                copies[idx].chunks.push(data);
            }
        }
    }
    copies
        .into_iter()
        .map(|item| CopyData {
            frame: item.frame,
            direction: item.direction,
            data: item.chunks.concat(),
        })
        .collect()
}

fn frame_number(frame: &str) -> i64 {
    frame
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .parse::<i64>()
        .unwrap_or(1_000_000_000_000)
}

fn stream_direction(stream: &StreamData, server_ports: &[u16]) -> String {
    if let Ok(dport) = stream.dport.trim().parse::<i64>() {
        if server_ports.iter().any(|port| *port as i64 == dport) {
            return "frontend".into();
        }
    }
    if let Ok(sport) = stream.sport.trim().parse::<i64>() {
        if server_ports.iter().any(|port| *port as i64 == sport) {
            return "backend".into();
        }
    }
    let data = &stream.data;
    if data.len() >= 8 {
        let code = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as i32;
        if code == PROTOCOL_V3
            || code == SSL_REQUEST
            || code == CANCEL_REQUEST
            || code == GSSENC_REQUEST
        {
            return "frontend".into();
        }
    }
    if let Some(&first) = data.first() {
        match first {
            b'Q' | b'P' | b'B' | b'p' => return "frontend".into(),
            b'R' | b'T' | b'D' | b'Z' | b'C' | b'E' | b'G' | b'H' | b'W' => {
                return "backend".into()
            }
            _ => {}
        }
    }
    String::new()
}

fn sensitive_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(pass|pwd|token|secret|flag)").unwrap())
}

fn scan_flags(
    ctx: &mut FeatureContext,
    seen: &mut std::collections::HashSet<(String, String)>,
    text: &str,
    frame: &str,
    detail: &str,
) {
    for flag in find_flags(text) {
        let key = (frame.to_string(), flag.clone());
        if !seen.insert(key) {
            continue;
        }
        ctx.report(&format!("发现 flag: {flag}"), "good");
        ctx.add_finding("flag", &flag, frame, detail, "good", None);
    }
}

pub fn analyze(ctx: &mut FeatureContext) {
    let streams = matched_streams(ctx, "postgres");
    if streams.is_empty() {
        ctx.report("没有发现 PostgreSQL 流量", "warn");
        return;
    }
    report_non_default(ctx, &streams, "PostgreSQL", "postgres");

    let ports = default_ports("postgres");
    let mut messages: Vec<PgMessage> = Vec::new();
    for stream in &streams {
        if ctx.check_cancel().is_err() {
            return;
        }
        if stream.gaps > 0 || stream.truncated {
            ctx.report(
                &format!(
                    "PostgreSQL 流 {} 存在 {} 处序列空洞，解析结果可能不完整",
                    stream.stream, stream.gaps
                ),
                "warn",
            );
        }
        let direction = stream_direction(stream, ports);
        let lookup = |offset: usize| stream.frame_at(offset);
        messages.extend(parse_stream(&stream.data, Some(&lookup), &direction));
    }
    messages.sort_by_key(|message| frame_number(&message.frame));
    ctx.set_progress(10);

    let mut query_lines: Vec<String> = Vec::new();
    let mut passwords: Vec<String> = Vec::new();
    let mut copy_files: Vec<String> = Vec::new();
    let mut users: Vec<(String, String)> = Vec::new();
    let mut databases: Vec<(String, String)> = Vec::new();
    let mut seen_flags: std::collections::HashSet<(String, String)> =
        std::collections::HashSet::new();

    for message in messages.iter().filter(|message| message.type_ == "startup") {
        if ctx.check_cancel().is_err() {
            return;
        }
        let frame = message.frame.clone();
        let fields = &message.fields;
        let kind = fields
            .kind
            .clone()
            .unwrap_or_else(|| "StartupMessage".to_string());
        if kind == "SSLRequest" || kind == "GSSENCRequest" {
            ctx.report(&format!("帧 {frame} PostgreSQL {kind} 请求"), "info");
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "postgres".into());
            ctx.add_finding(
                "protocol",
                &format!("PostgreSQL {kind}"),
                &frame,
                "客户端请求加密/协商连接",
                "info",
                Some(extra),
            );
        } else if kind == "CancelRequest" {
            ctx.report(&format!("帧 {frame} PostgreSQL {kind} 请求"), "info");
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "postgres".into());
            let pid = match fields.pid {
                Some(pid) => pid.to_string(),
                None => "None".to_string(),
            };
            ctx.add_finding(
                "protocol",
                "PostgreSQL CancelRequest",
                &frame,
                &format!("pid={pid}"),
                "warn",
                Some(extra),
            );
        } else if kind != "StartupMessage" {
            ctx.report(&format!("帧 {frame} PostgreSQL {kind} 请求"), "info");
        }
        let user = fields.param("user").unwrap_or("").to_string();
        let database = fields.param("database").unwrap_or("").to_string();
        if !user.is_empty() || !database.is_empty() {
            ctx.report(
                &format!(
                    "PostgreSQL 连接 用户={} 数据库={}",
                    if user.is_empty() { "-" } else { &user },
                    if database.is_empty() { "-" } else { &database }
                ),
                "good",
            );
            if !user.is_empty() {
                if let Some(entry) = users.iter_mut().find(|(key, _)| *key == user) {
                    entry.1 = frame.clone();
                } else {
                    users.push((user.clone(), frame.clone()));
                }
                ctx.report(&format!("凭据: PostgreSQL 用户 {user}"), "good");
            }
            if !database.is_empty() {
                if let Some(entry) = databases.iter_mut().find(|(key, _)| *key == database) {
                    entry.1 = frame.clone();
                } else {
                    databases.push((database.clone(), frame.clone()));
                }
            }
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "postgres".into());
            extra.insert("account".into(), user.clone());
            extra.insert("database".into(), database.clone());
            ctx.add_finding(
                "credential",
                &format!(
                    "PostgreSQL 用户 {}",
                    if user.is_empty() { "-" } else { &user }
                ),
                &frame,
                &format!("user={user} database={database}"),
                "good",
                Some(extra),
            );
        }
        if let Some(application) = fields.param("application_name") {
            if !application.is_empty() {
                ctx.report(&format!("客户端 application_name: {application}"), "info");
            }
        }
    }

    for event in auth_events(&messages) {
        if ctx.check_cancel().is_err() {
            return;
        }
        let frame = event.frame.clone();
        if let Some(password) = event.password.clone().filter(|value| !value.is_empty()) {
            if !passwords.contains(&password) {
                passwords.push(password.clone());
            }
            ctx.report(
                &format!("帧 {frame} PostgreSQL 明文口令: {password}"),
                "good",
            );
            ctx.report(
                &format!("凭据: PostgreSQL 明文密码 {password}"),
                "good",
            );
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "postgres".into());
            extra.insert("secret".into(), password.clone());
            extra.insert("password".into(), password.clone());
            ctx.add_finding(
                "credential",
                &format!("PostgreSQL 明文密码 {password}"),
                &frame,
                &format!("password={password}"),
                "good",
                Some(extra),
            );
            continue;
        }
        let Some(request) = event.request.clone() else {
            continue;
        };
        ctx.report(
            &format!("帧 {frame} PostgreSQL 认证方式: {request}"),
            "info",
        );
        let fields = event.fields.clone().unwrap_or_default();
        if request == "md5" {
            let user_join = if users.is_empty() {
                "-".to_string()
            } else {
                users
                    .iter()
                    .map(|(key, _)| key.clone())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let salt = fields.salt.clone().unwrap_or_default();
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "postgres".into());
            extra.insert("salt".into(), salt.clone());
            ctx.add_finding(
                "hash",
                "PostgreSQL MD5 认证挑战",
                &frame,
                &format!("user={user_join} salt={salt}"),
                "warn",
                Some(extra),
            );
        } else if matches!(
            request.as_str(),
            "cleartext" | "sasl" | "sasl-continue" | "sasl-final"
        ) {
            let mut detail = request.clone();
            if !fields.mechanisms.is_empty() {
                detail.push(' ');
                detail.push_str(&fields.mechanisms.join(","));
            }
            if let Some(data) = fields.data.as_ref() {
                let data_text = decode_text(data);
                if !data_text.is_empty() {
                    detail.push(' ');
                    detail.push_str(&clean_cell(&data_text, 200));
                }
            }
            ctx.report(
                &format!("帧 {frame} PostgreSQL 认证请求: {detail}"),
                "info",
            );
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "postgres".into());
            ctx.add_finding(
                "protocol",
                &format!("PostgreSQL 认证 {request}"),
                &frame,
                &detail,
                "info",
                Some(extra),
            );
        }
    }

    let mut sensitive_queries = 0usize;
    for query in queries(&messages) {
        if ctx.check_cancel().is_err() {
            return;
        }
        let frame = query.frame.clone();
        let text = if !query.query.is_empty() {
            query.query.clone()
        } else if !query.statement.is_empty() {
            query.statement.clone()
        } else {
            String::new()
        };
        let sql = clean_cell(
            if text.is_empty() {
                "(扩展协议)"
            } else {
                &text
            },
            400,
        );
        let rendered = query
            .params
            .iter()
            .map(|item| {
                let value = if item.value.is_empty() {
                    "NULL"
                } else {
                    &item.value
                };
                let type_or = if item.type_name.is_empty() {
                    "?"
                } else {
                    &item.type_name
                };
                let format_or = if item.format.is_empty() {
                    "?"
                } else {
                    &item.format
                };
                format!(
                    "${}={}({},{})",
                    item.index + 1,
                    value,
                    type_or,
                    format_or
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        let mut line = format!("帧 {frame} PostgreSQL 查询: {sql}");
        if !query.params.is_empty() {
            line.push_str(&format!(" 参数: {rendered}"));
        }
        ctx.report(&line, "info");
        query_lines.push(line);
        scan_flags(ctx, &mut seen_flags, &text, &frame, "PostgreSQL 查询");
        for item in &query.params {
            scan_flags(
                ctx,
                &mut seen_flags,
                &item.value,
                &frame,
                &format!("PostgreSQL 绑定参数 {}", item.index + 1),
            );
        }
        for execute_frame in &query.execute_frames {
            if !execute_frame.is_empty() && *execute_frame != frame {
                ctx.report(
                    &format!(
                        "帧 {execute_frame} Execute portal={}",
                        if query.portal.is_empty() {
                            "-"
                        } else {
                            &query.portal
                        }
                    ),
                    "debug",
                );
            }
        }
        if sensitive_re().is_match(&text) {
            sensitive_queries += 1;
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "postgres".into());
            ctx.add_finding(
                "protocol",
                &format!("PostgreSQL 敏感查询 帧 {frame}"),
                &frame,
                &clean_cell(&text, 800),
                "warn",
                Some(extra),
            );
        }
    }

    let mut columns: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut total_rows = 0usize;
    for message in &messages {
        if ctx.check_cancel().is_err() {
            return;
        }
        if message.direction != "backend" {
            continue;
        }
        if message.type_ == "T" {
            columns = message
                .fields
                .columns
                .iter()
                .map(|column| column.name.clone())
                .collect();
            rows.clear();
        } else if message.type_ == "D" {
            total_rows += 1;
            if rows.len() < MAX_LISTED_ROWS {
                rows.push(message.fields.values.clone());
            }
        } else if message.type_ == "C" {
            let tag = clean_cell(message.fields.tag.as_deref().unwrap_or(""), 120);
            ctx.report(
                &format!(
                    "帧 {} PostgreSQL 完成: {tag} ({total_rows} 行)",
                    message.frame
                ),
                "info",
            );
            if !columns.is_empty() {
                ctx.report(&format!("  列: {}", columns.join(", ")), "debug");
            }
            for values in &rows {
                ctx.report(
                    &format!("  {}", clean_cell(&values.join(" | "), 200)),
                    "info",
                );
            }
            total_rows = 0;
        } else if message.type_ == "E" {
            let severity = message.fields.error_field("S");
            let text = message.fields.error_field("M");
            ctx.report(
                &format!(
                    "帧 {} PostgreSQL 错误 {severity}: {}",
                    message.frame,
                    clean_cell(&text, 200)
                ),
                "warn",
            );
        }
    }

    for (index, copy) in copy_data(&messages).into_iter().enumerate() {
        if ctx.check_cancel().is_err() {
            return;
        }
        let number = index + 1;
        if copy.data.is_empty() {
            continue;
        }
        let direction = copy.direction.clone();
        let label = if direction == "in" {
            "pg_copy_in"
        } else {
            "pg_copy_out"
        };
        let name = format!("{label}_{number}.bin");
        let path = ctx
            .write_output(&name, &copy.data)
            .unwrap_or_else(|_| PathBuf::from(&name));
        let digest = md5_hex(&copy.data);
        ctx.report(
            &format!(
                "PostgreSQL COPY 数据 {} 字节已还原 ({direction}) MD5 {digest}",
                copy.data.len()
            ),
            "good",
        );
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("protocol".into(), "postgres".into());
        extra.insert(
            "path".into(),
            path.file_name()
                .map(|value| value.to_string_lossy().to_string())
                .unwrap_or_default(),
        );
        extra.insert("md5".into(), digest.clone());
        ctx.add_finding(
            "file",
            &format!("PostgreSQL COPY 数据 ({} 字节)", copy.data.len()),
            &copy.frame,
            &format!(
                "direction={direction} size={} md5={digest}",
                copy.data.len()
            ),
            "info",
            Some(extra),
        );
        scan_flags(
            ctx,
            &mut seen_flags,
            &payload_text_bytes(&copy.data),
            &copy.frame,
            "PostgreSQL COPY 数据",
        );
        copy_files.push(format!("{name}\t{} 字节", copy.data.len()));
    }

    if !query_lines.is_empty() {
        let text = format!("{}\n", query_lines.join("\n"));
        let _ = ctx.write_output("pg_queries.txt", text.as_bytes());
        ctx.report(
            &format!(
                "PostgreSQL 查询 {} 条，已写入 pg_queries.txt",
                query_lines.len()
            ),
            "info",
        );
    } else {
        ctx.report("没有解析出 PostgreSQL 查询", "warn");
    }
    if !passwords.is_empty() {
        ctx.report(
            &format!("提取到 {} 个 PostgreSQL 明文口令", passwords.len()),
            "good",
        );
    }
    if !users.is_empty() {
        let mut names: Vec<String> = users.iter().map(|(key, _)| key.clone()).collect();
        names.sort();
        ctx.report(&format!("用户: {}", names.join(", ")), "good");
    }
    if !databases.is_empty() {
        let mut names: Vec<String> = databases.iter().map(|(key, _)| key.clone()).collect();
        names.sort();
        ctx.report(&format!("数据库: {}", names.join(", ")), "info");
    }
    if !messages.is_empty() {
        ctx.report(
            &format!(
                "共解析 {} 条 PostgreSQL 消息（{sensitive_queries} 条敏感查询）",
                messages.len()
            ),
            "good",
        );
    }
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: &str, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind.as_bytes()[0]];
        out.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn parses_startup_and_simple_query() {
        let mut data = Vec::new();
        let params = b"user\0alice\0database\0app\0\0";
        data.extend_from_slice(&((4 + 4 + params.len()) as i32).to_be_bytes());
        data.extend_from_slice(&PROTOCOL_V3.to_be_bytes());
        data.extend_from_slice(params);
        let messages = parse_stream(&data, None::<&fn(usize) -> String>, "frontend");
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].name, "StartupMessage");
        assert_eq!(messages[0].fields.param("user"), Some("alice"));
        assert_eq!(messages[0].fields.param("database"), Some("app"));

        let q = message("Q", b"SELECT 1\0");
        let messages = parse_stream(&q, None::<&fn(usize) -> String>, "frontend");
        assert_eq!(messages[0].name, "Query");
        assert_eq!(messages[0].fields.query.as_deref(), Some("SELECT 1"));
    }

    #[test]
    fn parses_bind_with_binary_params() {
        let parse = message("P", b"stmt\0SELECT $1\0\0\x01\0\0\0\x17");
        let bind_body = {
            let mut body = Vec::new();
            body.extend_from_slice(b"portal\0stmt\0");
            body.extend_from_slice(&1i16.to_be_bytes());
            body.extend_from_slice(&1i16.to_be_bytes());
            body.extend_from_slice(&1i16.to_be_bytes());
            body.extend_from_slice(&4i32.to_be_bytes());
            body.extend_from_slice(&42i32.to_be_bytes());
            body.extend_from_slice(&0i16.to_be_bytes());
            body
        };
        let bind = message("B", &bind_body);
        let mut stream = parse;
        stream.extend_from_slice(&bind);
        let messages = parse_stream(&stream, None::<&fn(usize) -> String>, "frontend");
        let records = queries(&messages);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].query, "SELECT $1");
        assert_eq!(records[0].params.len(), 1);
        assert_eq!(records[0].params[0].value, "42");
        assert_eq!(records[0].params[0].type_name, "int4");
        assert_eq!(records[0].params[0].format, "binary");
    }

    #[test]
    fn parses_auth_and_copy() {
        let mut auth = 5i32.to_be_bytes().to_vec();
        auth.extend_from_slice(&[1, 2, 3, 4]);
        let r = message("R", &auth);
        let messages = parse_stream(&r, None::<&fn(usize) -> String>, "backend");
        assert_eq!(messages[0].fields.kind.as_deref(), Some("md5"));
        assert_eq!(messages[0].fields.salt.as_deref(), Some("01020304"));

        let g = message("G", &[0, 0, 0]);
        let d = message("d", b"1\trow\n");
        let c = message("c", b"");
        let mut stream = g;
        stream.extend_from_slice(&d);
        stream.extend_from_slice(&c);
        let messages = parse_stream(&stream, None::<&fn(usize) -> String>, "backend");
        let copies = copy_data(&messages);
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].direction, "in");
        assert_eq!(copies[0].data, b"1\trow\n");
    }
}
