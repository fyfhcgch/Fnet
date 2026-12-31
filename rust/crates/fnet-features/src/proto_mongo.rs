//! MongoDB wire protocol + BSON parsing and GridFS/SCRAM analysis.
//!
//! Port of ``fnet/utils/mongodb.py`` and ``fnet/features/mongodb.py``.

use std::collections::HashMap;

use base64::Engine;
use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use fnet_core::pcap::payload_text_bytes;
use regex::Regex;

use crate::common::clean_cell;
use crate::crypto_w1e::md5_hex;
use crate::streams::{matched_streams, report_non_default};

pub const MAX_MESSAGE: usize = 64 * 1024 * 1024;
pub const MAX_DOCUMENT: usize = 16 * 1024 * 1024;
pub const MAX_GRIDFS_FILES: usize = 200;
pub const MAX_GRIDFS_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BsonError(pub String);

impl std::fmt::Display for BsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

fn err<T>(message: &str) -> Result<T, BsonError> {
    Err(BsonError(message.to_string()))
}

#[derive(Debug, Clone)]
pub enum BsonValue {
    Double(f64),
    String(String),
    Doc(BsonDoc),
    Array(Vec<BsonValue>),
    Binary(u8, Vec<u8>),
    Null,
    ObjectId(String),
    Bool(bool),
    Int32(i32),
    Int64(i64),
    Regex(String, String),
    Timestamp { increment: u32, timestamp: u32 },
    MaxKey,
    MinKey,
}

pub type BsonDoc = Vec<(String, BsonValue)>;

impl BsonValue {
    pub fn binary_text(subtype: u8, data: &[u8]) -> String {
        let _ = subtype;
        match std::str::from_utf8(data) {
            Ok(text) => text.to_string(),
            Err(_) => base64::engine::general_purpose::STANDARD.encode(data),
        }
    }

    pub fn text(&self) -> String {
        match self {
            BsonValue::Binary(subtype, data) => Self::binary_text(*subtype, data),
            other => other.python_str(),
        }
    }
}

pub fn python_float_str(value: f64) -> String {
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

fn py_repr_string(text: &str) -> String {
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

fn py_repr(value: &BsonValue) -> String {
    match value {
        BsonValue::String(text) => py_repr_string(text),
        BsonValue::Binary(subtype, data) => {
            let hexed: String = data.iter().map(|byte| format!("{byte:02x}")).collect();
            let _ = subtype;
            format!("BinaryValue(subtype={subtype}, data=b'{hexed}')")
        }
        BsonValue::ObjectId(hex) => format!("ObjectId(hex='{hex}')"),
        BsonValue::Array(items) => {
            let parts: Vec<String> = items.iter().map(py_repr).collect();
            format!("[{}]", parts.join(", "))
        }
        BsonValue::Doc(entries) => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(key, item)| format!("{}: {}", py_repr_string(key), py_repr(item)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
        BsonValue::Regex(pattern, options) => {
            format!("({}, {})", py_repr_string(pattern), py_repr_string(options))
        }
        BsonValue::Timestamp {
            increment,
            timestamp,
        } => format!("{{'increment': {increment}, 'timestamp': {timestamp}}}"),
        other => other.python_str(),
    }
}

impl BsonValue {
    pub fn python_str(&self) -> String {
        match self {
            BsonValue::Double(value) => python_float_str(*value),
            BsonValue::String(text) => text.clone(),
            BsonValue::Doc(entries) => {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|(key, item)| format!("{}: {}", py_repr_string(key), py_repr(item)))
                    .collect();
                format!("{{{}}}", parts.join(", "))
            }
            BsonValue::Array(items) => {
                let parts: Vec<String> = items.iter().map(py_repr).collect();
                format!("[{}]", parts.join(", "))
            }
            BsonValue::Binary(subtype, data) => Self::binary_text(*subtype, data),
            BsonValue::Null => "None".to_string(),
            BsonValue::ObjectId(hex) => hex.clone(),
            BsonValue::Bool(flag) => if *flag { "True" } else { "False" }.to_string(),
            BsonValue::Int32(value) => value.to_string(),
            BsonValue::Int64(value) => value.to_string(),
            BsonValue::Regex(pattern, options) => format!("({pattern}, {options})"),
            BsonValue::Timestamp {
                increment,
                timestamp,
            } => format!("{{'increment': {increment}, 'timestamp': {timestamp}}}"),
            BsonValue::MaxKey => "MaxKey".to_string(),
            BsonValue::MinKey => "MinKey".to_string(),
        }
    }

    pub fn is_truthy(&self) -> bool {
        match self {
            BsonValue::Null => false,
            BsonValue::Bool(flag) => *flag,
            BsonValue::Int32(value) => *value != 0,
            BsonValue::Int64(value) => *value != 0,
            BsonValue::Double(value) => *value != 0.0,
            BsonValue::String(text) => !text.is_empty(),
            BsonValue::Array(items) => !items.is_empty(),
            BsonValue::Doc(entries) => !entries.is_empty(),
            BsonValue::Binary(_, data) => !data.is_empty(),
            _ => true,
        }
    }

    pub fn to_i64(&self) -> Option<i64> {
        match self {
            BsonValue::Int32(value) => Some(*value as i64),
            BsonValue::Int64(value) => Some(*value),
            BsonValue::Double(value) => Some(*value as i64),
            BsonValue::Bool(flag) => Some(if *flag { 1 } else { 0 }),
            BsonValue::String(text) => text.trim().parse::<i64>().ok(),
            _ => None,
        }
    }
}

pub fn doc_get<'a>(doc: &'a BsonDoc, key: &str) -> Option<&'a BsonValue> {
    doc.iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

pub fn doc_contains(doc: &BsonDoc, key: &str) -> bool {
    doc.iter().any(|(name, _)| name == key)
}

fn doc_insert(doc: &mut BsonDoc, key: String, value: BsonValue) {
    if let Some(entry) = doc.iter_mut().find(|(name, _)| *name == key) {
        entry.1 = value;
    } else {
        doc.push((key, value));
    }
}

fn cstring(data: &[u8], index: usize) -> Result<(String, usize), BsonError> {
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

fn read_i32(data: &[u8], index: usize) -> Result<i32, BsonError> {
    if index + 4 > data.len() {
        return err("truncated int32");
    }
    Ok(i32::from_le_bytes([
        data[index],
        data[index + 1],
        data[index + 2],
        data[index + 3],
    ]))
}

fn read_u32(data: &[u8], index: usize) -> Result<u32, BsonError> {
    if index + 4 > data.len() {
        return err("truncated uint32");
    }
    Ok(u32::from_le_bytes([
        data[index],
        data[index + 1],
        data[index + 2],
        data[index + 3],
    ]))
}

fn read_i64(data: &[u8], index: usize) -> Result<i64, BsonError> {
    if index + 8 > data.len() {
        return err("truncated int64");
    }
    Ok(i64::from_le_bytes([
        data[index],
        data[index + 1],
        data[index + 2],
        data[index + 3],
        data[index + 4],
        data[index + 5],
        data[index + 6],
        data[index + 7],
    ]))
}

fn read_f64(data: &[u8], index: usize) -> Result<f64, BsonError> {
    if index + 8 > data.len() {
        return err("truncated double");
    }
    Ok(f64::from_le_bytes([
        data[index],
        data[index + 1],
        data[index + 2],
        data[index + 3],
        data[index + 4],
        data[index + 5],
        data[index + 6],
        data[index + 7],
    ]))
}

fn decode_string(data: &[u8], index: usize) -> Result<(String, usize), BsonError> {
    if index + 4 > data.len() {
        return err("truncated string length");
    }
    let length = read_i32(data, index)?;
    if length < 1 || index + 4 + length as usize > data.len() {
        return err("bad string length");
    }
    let length = length as usize;
    let raw = &data[index + 4..index + 4 + length - 1];
    Ok((
        String::from_utf8_lossy(raw).to_string(),
        index + 4 + length,
    ))
}

fn decode_value(
    kind: u8,
    data: &[u8],
    index: usize,
    depth: usize,
) -> Result<(BsonValue, usize), BsonError> {
    if depth > 32 {
        return err("BSON nesting too deep");
    }
    match kind {
        0x01 => Ok((BsonValue::Double(read_f64(data, index)?), index + 8)),
        0x02 => {
            let (text, next) = decode_string(data, index)?;
            Ok((BsonValue::String(text), next))
        }
        0x03 => {
            let (doc, next) = decode_document(data, index, depth + 1)?;
            Ok((BsonValue::Doc(doc), next))
        }
        0x04 => {
            let (doc, next) = decode_document(data, index, depth + 1)?;
            let mut numeric_keys: Option<Vec<(i64, String)>> = Some(Vec::new());
            for (key, _) in &doc {
                match key.trim().parse::<i64>() {
                    Ok(number) => {
                        if let Some(keys) = numeric_keys.as_mut() {
                            keys.push((number, key.clone()));
                        }
                    }
                    Err(_) => {
                        numeric_keys = None;
                        break;
                    }
                }
            }
            let array = if let Some(mut keys) = numeric_keys {
                keys.sort_by_key(|(number, _)| *number);
                keys.iter()
                    .filter_map(|(_, key)| doc_get(&doc, key).cloned())
                    .collect()
            } else {
                doc.iter().map(|(_, value)| value.clone()).collect()
            };
            Ok((BsonValue::Array(array), next))
        }
        0x05 => {
            if index + 5 > data.len() {
                return err("truncated binary value");
            }
            let length = read_i32(data, index)?;
            let subtype = data[index + 4];
            let start = index + 5;
            if length < 0 || start + length as usize > data.len() {
                return err("truncated binary value");
            }
            let length = length as usize;
            Ok((
                BsonValue::Binary(subtype, data[start..start + length].to_vec()),
                start + length,
            ))
        }
        0x06 | 0x0A => Ok((BsonValue::Null, index)),
        0x07 => {
            let end = (index + 12).min(data.len());
            let hexed: String = data[index.min(data.len())..end]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            Ok((BsonValue::ObjectId(hexed), index + 12))
        }
        0x08 => {
            if index >= data.len() {
                return err("truncated bool");
            }
            Ok((BsonValue::Bool(data[index] != 0), index + 1))
        }
        0x09 => Ok((BsonValue::Int64(read_i64(data, index)?), index + 8)),
        0x0B => {
            let (pattern, next) = cstring(data, index)?;
            let (options, next) = cstring(data, next)?;
            Ok((BsonValue::Regex(pattern, options), next))
        }
        0x0C => {
            let (_namespace, next) = decode_string(data, index)?;
            let end = (next + 12).min(data.len());
            let hexed: String = data[next.min(data.len())..end]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            Ok((BsonValue::ObjectId(hexed), next + 12))
        }
        0x0D | 0x0E => {
            let (text, next) = decode_string(data, index)?;
            Ok((BsonValue::String(text), next))
        }
        0x0F => {
            let total = read_i32(data, index)?;
            let end = if total >= 0 {
                index.saturating_add(total as usize)
            } else {
                index.saturating_sub(total.unsigned_abs() as usize)
            };
            let (code, cursor) = decode_string(data, index + 4)?;
            let (_scope, _cursor) = decode_document(data, cursor, depth + 1)?;
            Ok((BsonValue::String(code), end))
        }
        0x10 => Ok((BsonValue::Int32(read_i32(data, index)?), index + 4)),
        0x11 => {
            let increment = read_u32(data, index)?;
            let timestamp = read_u32(data, index + 4)?;
            Ok((
                BsonValue::Timestamp {
                    increment,
                    timestamp,
                },
                index + 8,
            ))
        }
        0x12 => Ok((BsonValue::Int64(read_i64(data, index)?), index + 8)),
        0x13 => {
            let start = index.min(data.len());
            let end = (index + 16).min(data.len());
            let hexed: String = data[start..end]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            Ok((BsonValue::String(format!("0x{hexed}")), index + 16))
        }
        0x7F => Ok((BsonValue::MaxKey, index)),
        0xFF => Ok((BsonValue::MinKey, index)),
        other => err(&format!("unsupported BSON type 0x{other:02x}")),
    }
}

pub fn decode_document(
    data: &[u8],
    offset: usize,
    depth: usize,
) -> Result<(BsonDoc, usize), BsonError> {
    if offset + 4 > data.len() {
        return err("truncated BSON header");
    }
    let size = read_i32(data, offset)?;
    if size < 5 || size as usize > MAX_DOCUMENT || offset + size as usize > data.len() {
        return err("bad BSON document size");
    }
    let end = offset + size as usize;
    let mut index = offset + 4;
    let mut document: BsonDoc = Vec::new();
    while index < end - 1 {
        if index >= data.len() {
            return err("truncated BSON document");
        }
        let kind = data[index];
        index += 1;
        let (name, next) = cstring(data, index)?;
        index = next;
        let (value, next) = decode_value(kind, data, index, depth)?;
        index = next;
        doc_insert(&mut document, name, value);
    }
    if index >= end || data[index] != 0 {
        return err("missing BSON terminator");
    }
    Ok((document, end))
}

#[derive(Debug, Clone)]
pub enum Section {
    Kind0 { document: BsonDoc },
    Kind1 { identifier: String, documents: Vec<BsonDoc> },
}

#[derive(Debug, Clone, Default)]
pub struct BodyFields {
    pub flags: Option<u32>,
    pub sections: Vec<Section>,
    pub namespace: Option<String>,
    pub full_name: Option<String>,
    pub documents: Vec<BsonDoc>,
    pub cursor_id: Option<i64>,
    pub starting_from: Option<i32>,
    pub number_returned: Option<i32>,
    pub number_to_return: Option<i32>,
    pub skip: Option<i32>,
    pub cursors: Vec<i64>,
    pub body_len: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct MongoMessage {
    pub frame: String,
    pub offset: usize,
    pub request_id: i32,
    pub response_to: i32,
    pub opcode: i32,
    pub name: String,
    pub body: BodyFields,
    pub raw: Vec<u8>,
    pub truncated: bool,
}

fn opcode_name(opcode: i32) -> String {
    match opcode {
        1 => "OP_REPLY".into(),
        2001 => "OP_UPDATE".into(),
        2002 => "OP_INSERT".into(),
        2004 => "OP_QUERY".into(),
        2005 => "OP_GET_MORE".into(),
        2006 => "OP_DELETE".into(),
        2007 => "OP_KILL_CURSORS".into(),
        2012 => "OP_COMPRESSED".into(),
        2013 => "OP_MSG".into(),
        other => format!("OP_{other}"),
    }
}

fn parse_op_msg(body: &[u8]) -> Result<BodyFields, BsonError> {
    if body.len() < 4 {
        return err("short OP_MSG");
    }
    let flags = read_u32(body, 0)?;
    let payload = if flags & 1 != 0 && body.len() >= 8 {
        &body[..body.len() - 4]
    } else {
        body
    };
    let mut index = 4usize;
    let mut sections = Vec::new();
    while index < payload.len() {
        let kind = payload[index];
        index += 1;
        if kind == 0 {
            let (document, next) = decode_document(payload, index, 0)?;
            sections.push(Section::Kind0 { document });
            index = next;
        } else if kind == 1 {
            if index + 4 > payload.len() {
                return err("short OP_MSG sequence");
            }
            let size = read_i32(payload, index)?;
            if size < 5 {
                return err("bad OP_MSG sequence size");
            }
            let end = index + size as usize;
            if end > payload.len() {
                return err("bad OP_MSG sequence size");
            }
            let (identifier, mut cursor) = cstring(payload, index + 4)?;
            let mut documents = Vec::new();
            while cursor < end {
                let (document, next) = decode_document(payload, cursor, 0)?;
                documents.push(document);
                cursor = next;
            }
            sections.push(Section::Kind1 {
                identifier,
                documents,
            });
            index = end;
        } else {
            return err("unknown OP_MSG section kind");
        }
    }
    Ok(BodyFields {
        flags: Some(flags),
        sections,
        ..Default::default()
    })
}

fn parse_op_query(body: &[u8]) -> Result<BodyFields, BsonError> {
    if body.len() < 4 {
        return err("short OP_QUERY");
    }
    let flags = read_u32(body, 0)?;
    let (namespace, index) = cstring(body, 4)?;
    let skip = read_i32(body, index)?;
    let number = read_i32(body, index + 4)?;
    let mut cursor = index + 8;
    let (query, next) = decode_document(body, cursor, 0)?;
    cursor = next;
    let mut documents = vec![query];
    if cursor < body.len() {
        let (selector, _next) = decode_document(body, cursor, 0)?;
        documents.push(selector);
    }
    Ok(BodyFields {
        flags: Some(flags),
        namespace: Some(namespace),
        skip: Some(skip),
        number_to_return: Some(number),
        documents,
        ..Default::default()
    })
}

fn parse_op_reply(body: &[u8]) -> Result<BodyFields, BsonError> {
    if body.len() < 20 {
        return err("short OP_REPLY");
    }
    let flags = read_u32(body, 0)?;
    let cursor_id = read_i64(body, 4)?;
    let starting = read_i32(body, 12)?;
    let number = read_i32(body, 16)?;
    let mut index = 20usize;
    let mut documents = Vec::new();
    while index < body.len() {
        let (document, next) = decode_document(body, index, 0)?;
        documents.push(document);
        index = next;
    }
    Ok(BodyFields {
        flags: Some(flags),
        cursor_id: Some(cursor_id),
        starting_from: Some(starting),
        number_returned: Some(number),
        documents,
        ..Default::default()
    })
}

fn parse_op_get_more(body: &[u8]) -> Result<BodyFields, BsonError> {
    let (namespace, index) = cstring(body, 4)?;
    let number = read_i32(body, index)?;
    Ok(BodyFields {
        namespace: Some(namespace),
        number_to_return: Some(number),
        ..Default::default()
    })
}

fn parse_op_kill_cursors(body: &[u8]) -> Result<BodyFields, BsonError> {
    let count = read_i32(body, 4)?;
    let mut index = 8usize;
    let mut cursors = Vec::new();
    for _ in 0..count.max(0) {
        cursors.push(read_i64(body, index)?);
        index += 8;
    }
    Ok(BodyFields {
        cursors,
        ..Default::default()
    })
}

fn parse_op_insert(body: &[u8]) -> Result<BodyFields, BsonError> {
    let (namespace, mut index) = cstring(body, 4)?;
    let mut documents = Vec::new();
    while index < body.len() {
        let (document, next) = decode_document(body, index, 0)?;
        documents.push(document);
        index = next;
    }
    Ok(BodyFields {
        namespace: Some(namespace),
        documents,
        ..Default::default()
    })
}

fn parse_op_update(body: &[u8]) -> Result<BodyFields, BsonError> {
    let (namespace, index) = cstring(body, 4)?;
    let (selector, next) = decode_document(body, index, 0)?;
    let (update, _next) = decode_document(body, next, 0)?;
    Ok(BodyFields {
        namespace: Some(namespace),
        documents: vec![selector, update],
        ..Default::default()
    })
}

fn parse_op_delete(body: &[u8]) -> Result<BodyFields, BsonError> {
    let (namespace, index) = cstring(body, 4)?;
    let (selector, _next) = decode_document(body, index, 0)?;
    Ok(BodyFields {
        namespace: Some(namespace),
        documents: vec![selector],
        ..Default::default()
    })
}

fn parse_body(opcode: i32, body: &[u8]) -> Result<BodyFields, BsonError> {
    match opcode {
        2013 => parse_op_msg(body),
        2004 => parse_op_query(body),
        1 => parse_op_reply(body),
        2005 => parse_op_get_more(body),
        2007 => parse_op_kill_cursors(body),
        2002 => parse_op_insert(body),
        2001 => parse_op_update(body),
        2006 => parse_op_delete(body),
        _ => Ok(BodyFields {
            body_len: Some(body.len()),
            ..Default::default()
        }),
    }
}

pub fn parse_stream<F: Fn(usize) -> String>(
    data: &[u8],
    frame_lookup: Option<&F>,
) -> Vec<MongoMessage> {
    let mut messages = Vec::new();
    let mut index = 0usize;
    let size = data.len();
    while index + 16 <= size {
        let length = read_i32(data, index).unwrap_or(0);
        let request_id = read_i32(data, index + 4).unwrap_or(0);
        let response_to = read_i32(data, index + 8).unwrap_or(0);
        let opcode = read_i32(data, index + 12).unwrap_or(0);
        if length < 16 || length as usize > MAX_MESSAGE || index + length as usize > size {
            break;
        }
        let length = length as usize;
        let body = &data[index + 16..index + length];
        let frame = frame_lookup.map(|lookup| lookup(index)).unwrap_or_default();
        let (fields, truncated) = match parse_body(opcode, body) {
            Ok(fields) => (fields, false),
            Err(_) => (BodyFields::default(), true),
        };
        messages.push(MongoMessage {
            frame,
            offset: index,
            request_id,
            response_to,
            opcode,
            name: opcode_name(opcode),
            body: fields,
            raw: data[index..index + length].to_vec(),
            truncated,
        });
        index += length;
    }
    messages
}

pub fn namespace(message: &MongoMessage) -> String {
    if let Some(value) = message.body.namespace.as_ref().or(message.body.full_name.as_ref()) {
        if !value.is_empty() {
            return value.clone();
        }
    }
    for section in &message.body.sections {
        if let Section::Kind0 { document } = section {
            if let Some(db_value) = doc_get(document, "$db") {
                if db_value.is_truthy() {
                    let db = db_value.python_str();
                    for (key, item) in document {
                        if key.starts_with('$') {
                            continue;
                        }
                        if let BsonValue::String(text) = item {
                            return format!("{db}.{text}");
                        }
                    }
                }
            }
        }
    }
    String::new()
}

pub fn documents(message: &MongoMessage) -> Vec<&BsonDoc> {
    let mut result: Vec<&BsonDoc> = Vec::new();
    for section in &message.body.sections {
        match section {
            Section::Kind0 { document } => result.push(document),
            Section::Kind1 { documents, .. } => {
                for document in documents {
                    result.push(document);
                }
            }
        }
    }
    for document in &message.body.documents {
        result.push(document);
    }
    result
}

pub fn collection_name(message: &MongoMessage) -> String {
    let value = namespace(message);
    match value.split_once('.') {
        Some((_, collection)) => collection.to_string(),
        None => value,
    }
}

fn iter_strings_into(value: &BsonValue, depth: usize, out: &mut Vec<String>) {
    if depth > 32 {
        return;
    }
    match value {
        BsonValue::Doc(entries) => {
            for (key, item) in entries {
                out.push(key.clone());
                iter_strings_into(item, depth + 1, out);
            }
        }
        BsonValue::Array(items) => {
            for item in items {
                iter_strings_into(item, depth + 1, out);
            }
        }
        BsonValue::Regex(pattern, options) => {
            out.push(pattern.clone());
            out.push(options.clone());
        }
        BsonValue::Binary(subtype, data) => out.push(BsonValue::binary_text(*subtype, data)),
        BsonValue::Timestamp {
            increment,
            timestamp,
        } => {
            out.push("increment".to_string());
            out.push("timestamp".to_string());
            out.push(increment.to_string());
            out.push(timestamp.to_string());
        }
        BsonValue::Null => {}
        other => out.push(other.python_str()),
    }
}

pub fn iter_strings(value: &BsonValue) -> Vec<String> {
    let mut out = Vec::new();
    iter_strings_into(value, 0, &mut out);
    out
}

pub fn command_of(message: &MongoMessage) -> String {
    for document in documents(message) {
        for (key, _) in document {
            if !key.starts_with('$') {
                return key.clone();
            }
        }
    }
    String::new()
}

fn payload_text(value: Option<&BsonValue>) -> String {
    match value {
        Some(BsonValue::Binary(_, data)) => data.iter().map(|&byte| byte as char).collect(),
        Some(BsonValue::Null) | None => String::new(),
        Some(other) => other.python_str(),
    }
}

fn scram_fields(payload: &str) -> HashMap<String, String> {
    let mut fields = HashMap::new();
    for part in payload.split(',') {
        if let Some((key, value)) = part.split_once('=') {
            fields.insert(key.to_string(), value.to_string());
        }
    }
    fields
}

#[derive(Debug, Clone, Default)]
pub struct ScramEvent {
    pub frame: String,
    pub kind: String,
    pub mechanism: String,
    pub payload: String,
    pub user: Option<String>,
    pub client_nonce: Option<String>,
    pub proof: Option<String>,
    pub channel: Option<String>,
    pub salt: Option<String>,
    pub iterations: Option<String>,
    pub server_nonce: Option<String>,
    pub verifier: Option<String>,
    pub error: Option<String>,
}

pub fn scram_exchanges(messages: &[MongoMessage]) -> Vec<ScramEvent> {
    let mut events = Vec::new();
    let mut active = String::new();
    for message in messages {
        for document in documents(message) {
            let mechanism_value = doc_get(document, "mechanism");
            let text_mechanisms = doc_get(document, "saslSupportedMechs");
            if let Some(text_value) = text_mechanisms {
                if text_value.is_truthy()
                    && !mechanism_value.map(|value| value.is_truthy()).unwrap_or(false)
                {
                    let text = match text_value {
                        BsonValue::Array(items) => items
                            .iter()
                            .map(|item| item.python_str())
                            .collect::<Vec<_>>()
                            .join(" "),
                        other => other.python_str(),
                    };
                    if text.to_uppercase().contains("SCRAM") {
                        events.push(ScramEvent {
                            frame: message.frame.clone(),
                            kind: "mechanisms".into(),
                            mechanism: text,
                            ..Default::default()
                        });
                    }
                }
            }
            let mechanism_str = mechanism_value
                .filter(|value| value.is_truthy())
                .map(|value| value.python_str());
            if let Some(text) = &mechanism_str {
                if text.to_uppercase().contains("SCRAM") {
                    active = text.clone();
                }
            }
            let has_sasl = doc_contains(document, "saslStart")
                || doc_contains(document, "saslContinue")
                || (doc_contains(document, "payload")
                    && (doc_contains(document, "conversationId") || doc_contains(document, "done")));
            if !has_sasl {
                continue;
            }
            let mechanism = mechanism_str
                .filter(|text| !text.is_empty())
                .unwrap_or_else(|| active.clone());
            if mechanism.is_empty() || !mechanism.to_uppercase().contains("SCRAM") {
                continue;
            }
            let payload = payload_text(doc_get(document, "payload"));
            let fields = scram_fields(&payload);
            let mut event = ScramEvent {
                frame: message.frame.clone(),
                kind: "scram".into(),
                mechanism,
                payload: payload.clone(),
                ..Default::default()
            };
            if doc_contains(document, "saslStart") {
                let bare = payload.strip_prefix("n,,").unwrap_or(&payload);
                let start = scram_fields(bare);
                event.user = Some(
                    start
                        .get("n")
                        .cloned()
                        .unwrap_or_default()
                        .replace("=2C", ","),
                );
                event.client_nonce = Some(start.get("r").cloned().unwrap_or_default());
            } else if fields.contains_key("p") {
                event.kind = "scram-final".into();
                event.proof = Some(fields.get("p").cloned().unwrap_or_default());
                event.client_nonce = Some(fields.get("r").cloned().unwrap_or_default());
                event.channel = Some(fields.get("c").cloned().unwrap_or_default());
            } else if fields.contains_key("s") {
                event.kind = "scram-server".into();
                event.salt = Some(fields.get("s").cloned().unwrap_or_default());
                event.iterations = Some(fields.get("i").cloned().unwrap_or_default());
                event.server_nonce = Some(fields.get("r").cloned().unwrap_or_default());
            } else if fields.contains_key("v") {
                event.kind = "scram-verified".into();
                event.verifier = Some(fields.get("v").cloned().unwrap_or_default());
            } else if fields.contains_key("e") {
                event.kind = "scram-error".into();
                event.error = Some(fields.get("e").cloned().unwrap_or_default());
            }
            events.push(event);
        }
    }
    events
}

fn doc_id(value: Option<&BsonValue>) -> String {
    match value {
        Some(BsonValue::Null) | None => String::new(),
        Some(other) => other.python_str(),
    }
}

fn bson_int_or_zero(value: Option<&BsonValue>) -> i64 {
    value
        .filter(|item| item.is_truthy())
        .and_then(|item| item.to_i64())
        .unwrap_or(0)
}

fn doc_str_or_empty(value: Option<&BsonValue>) -> String {
    match value {
        Some(item) if item.is_truthy() => item.python_str(),
        _ => String::new(),
    }
}

#[derive(Debug, Clone)]
struct GridMeta {
    id: String,
    frame: String,
    filename: String,
    length: i64,
    chunk_size: i64,
    content_type: String,
    md5: String,
}

#[derive(Debug, Clone)]
pub struct GridFile {
    pub id: String,
    pub frame: String,
    pub filename: String,
    pub length: i64,
    pub chunk_size: i64,
    pub content_type: String,
    pub md5: String,
    pub data: Vec<u8>,
    pub chunks: usize,
    pub complete: bool,
    pub actual_length: usize,
    pub actual_md5: String,
}

pub fn gridfs_files(messages: &[MongoMessage]) -> Vec<GridFile> {
    let mut files: Vec<(String, GridMeta)> = Vec::new();
    let mut chunks: Vec<(String, HashMap<i64, (Vec<u8>, String)>)> = Vec::new();
    for message in messages {
        let name = collection_name(message);
        for document in documents(message) {
            if doc_contains(document, "files_id") && doc_contains(document, "data") {
                let identifier = doc_id(doc_get(document, "files_id"));
                let number = doc_get(document, "n").and_then(|value| value.to_i64()).unwrap_or(0);
                let Some(data_value) = doc_get(document, "data") else {
                    continue;
                };
                let BsonValue::Binary(_, data) = data_value else {
                    continue;
                };
                if let Some((_, map)) = chunks.iter_mut().find(|(key, _)| *key == identifier) {
                    map.insert(number, (data.clone(), message.frame.clone()));
                } else {
                    let mut map = HashMap::new();
                    map.insert(number, (data.clone(), message.frame.clone()));
                    chunks.push((identifier, map));
                }
            } else if doc_contains(document, "filename")
                && (doc_contains(document, "chunkSize") || name.ends_with(".files"))
            {
                let identifier = doc_id(doc_get(document, "_id"));
                let meta = GridMeta {
                    id: identifier.clone(),
                    frame: message.frame.clone(),
                    filename: doc_str_or_empty(doc_get(document, "filename")),
                    length: bson_int_or_zero(doc_get(document, "length")),
                    chunk_size: bson_int_or_zero(doc_get(document, "chunkSize")),
                    content_type: {
                        let first = doc_str_or_empty(doc_get(document, "contentType"));
                        if first.is_empty() {
                            doc_str_or_empty(doc_get(document, "content_type"))
                        } else {
                            first
                        }
                    },
                    md5: doc_str_or_empty(doc_get(document, "md5")),
                };
                if let Some(entry) = files.iter_mut().find(|(key, _)| *key == identifier) {
                    entry.1 = meta;
                } else {
                    files.push((identifier, meta));
                }
            }
        }
    }

    let mut identifiers: Vec<String> = Vec::new();
    for (key, _) in &files {
        if !identifiers.contains(key) {
            identifiers.push(key.clone());
        }
    }
    for (key, _) in &chunks {
        if !identifiers.contains(key) {
            identifiers.push(key.clone());
        }
    }

    let mut result = Vec::new();
    for identifier in identifiers.into_iter().take(MAX_GRIDFS_FILES) {
        let meta = files
            .iter()
            .find(|(key, _)| *key == identifier)
            .map(|(_, meta)| meta.clone())
            .unwrap_or_else(|| GridMeta {
                id: identifier.clone(),
                frame: String::new(),
                filename: String::new(),
                length: 0,
                chunk_size: 0,
                content_type: String::new(),
                md5: String::new(),
            });
        let parts = chunks
            .iter()
            .find(|(key, _)| *key == identifier)
            .map(|(_, map)| map.clone())
            .unwrap_or_default();
        let mut numbers: Vec<i64> = parts.keys().copied().collect();
        numbers.sort();
        let mut data: Vec<u8> = Vec::new();
        for number in &numbers {
            if let Some((chunk, _)) = parts.get(number) {
                data.extend_from_slice(chunk);
                if data.len() >= MAX_GRIDFS_BYTES {
                    data.truncate(MAX_GRIDFS_BYTES);
                    break;
                }
            }
        }
        let first_frame = if !meta.frame.is_empty() {
            meta.frame.clone()
        } else if let Some(min_number) = numbers.first() {
            parts
                .get(min_number)
                .map(|(_, frame)| frame.clone())
                .unwrap_or_default()
        } else {
            String::new()
        };
        let all_present = (0..parts.len() as i64).all(|number| parts.contains_key(&number));
        let complete = all_present && (meta.length == 0 || data.len() as i64 >= meta.length);
        let actual_md5 = md5_hex(&data);
        result.push(GridFile {
            id: meta.id,
            frame: first_frame,
            filename: meta.filename,
            length: meta.length,
            chunk_size: meta.chunk_size,
            content_type: meta.content_type,
            md5: meta.md5,
            actual_length: data.len(),
            data,
            chunks: parts.len(),
            complete,
            actual_md5,
        });
    }
    result
}

pub fn sensitive_tokens(value: &BsonValue) -> Vec<String> {
    let mut tokens = Vec::new();
    sensitive_tokens_into(value, 0, &mut tokens);
    tokens
}

fn sensitive_tokens_into(value: &BsonValue, depth: usize, tokens: &mut Vec<String>) {
    if depth > 16 {
        return;
    }
    match value {
        BsonValue::Doc(entries) => {
            for (key, item) in entries {
                let lowered = key.to_lowercase();
                if matches!(
                    lowered.as_str(),
                    "user" | "username" | "login" | "account" | "password" | "passwd" | "pwd"
                        | "token" | "secret" | "key"
                ) && !matches!(item, BsonValue::Doc(_) | BsonValue::Array(_))
                {
                    let rendered = payload_text(Some(item));
                    if !rendered.is_empty() {
                        tokens.push(format!("{key}={rendered}"));
                    }
                }
                sensitive_tokens_into(item, depth + 1, tokens);
            }
        }
        BsonValue::Array(items) => {
            for item in items {
                sensitive_tokens_into(item, depth + 1, tokens);
            }
        }
        _ => {}
    }
}

fn safe_name_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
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

fn py_opt(value: &Option<String>) -> String {
    match value {
        Some(text) => text.clone(),
        None => "None".to_string(),
    }
}

pub fn analyze(ctx: &mut FeatureContext) {
    let streams = matched_streams(ctx, "mongodb");
    if streams.is_empty() {
        ctx.report("没有发现 MongoDB 流量", "warn");
        return;
    }
    report_non_default(ctx, &streams, "MongoDB", "mongodb");

    let mut command_lines: Vec<String> = Vec::new();
    let mut listed_users: Vec<String> = Vec::new();
    let mut exported: Vec<String> = Vec::new();
    let mut collections: Vec<(String, String)> = Vec::new();
    let mut seen_tokens: std::collections::HashSet<(String, String)> =
        std::collections::HashSet::new();
    let mut seen_flags: std::collections::HashSet<(String, String)> =
        std::collections::HashSet::new();

    let stream_count = streams.len();
    for (index, stream) in streams.iter().enumerate() {
        if ctx.check_cancel().is_err() {
            return;
        }
        ctx.set_progress((index as f64 / stream_count as f64 * 90.0) as i32);
        if stream.gaps > 0 {
            ctx.report(
                &format!(
                    "MongoDB 流 {} 存在 {} 处序列空洞，解析结果可能不完整",
                    stream.stream, stream.gaps
                ),
                "warn",
            );
        }
        let lookup = |offset: usize| stream.frame_at(offset);
        let messages = parse_stream(&stream.data, Some(&lookup));
        let direction = stream.direction();
        let mut truncated = 0usize;
        for message in &messages {
            if ctx.check_cancel().is_err() {
                return;
            }
            let frame = message.frame.clone();
            if message.truncated {
                truncated += 1;
                ctx.report(
                    &format!(
                        "帧 {frame} MongoDB {} 消息无法解码（{} 字节）",
                        message.name,
                        message.raw.len()
                    ),
                    "warn",
                );
                continue;
            }
            let command = command_of(message);
            let namespace = namespace(message);
            let collection = collection_name(message);
            if !collection.is_empty() {
                if let Some(entry) = collections.iter_mut().find(|(key, _)| *key == collection) {
                    entry.1 = frame.clone();
                } else {
                    collections.push((collection.clone(), frame.clone()));
                }
            }
            if !command.is_empty() || !namespace.is_empty() {
                let raw_line = format!(
                    "帧 {frame} MongoDB {} {} {}",
                    message.name,
                    if command.is_empty() { "-" } else { &command },
                    namespace
                );
                let line = raw_line.trim_end().to_string();
                ctx.report(&line, "info");
                command_lines.push(line);
            }
            let docs = documents(message);
            for document in docs {
                for token in sensitive_tokens(&BsonValue::Doc(document.clone())) {
                    let key_pair = (frame.clone(), token.clone());
                    if !seen_tokens.insert(key_pair) {
                        continue;
                    }
                    ctx.report(
                        &format!("  帧敏感字段: {}", clean_cell(&token, 200)),
                        "good",
                    );
                    ctx.report(
                        &format!("凭据: MongoDB {}", clean_cell(&token, 200)),
                        "good",
                    );
                    let (key, value) = token.split_once('=').unwrap_or((token.as_str(), ""));
                    let lowered = key.to_lowercase();
                    let account = if lowered.starts_with("user")
                        || lowered.starts_with("login")
                        || lowered.starts_with("account")
                    {
                        value.to_string()
                    } else {
                        String::new()
                    };
                    let secret = if lowered.starts_with("pass")
                        || lowered.starts_with("pwd")
                        || lowered.starts_with("token")
                        || lowered.starts_with("secret")
                        || lowered.starts_with("key")
                    {
                        value.to_string()
                    } else {
                        String::new()
                    };
                    let mut extra = std::collections::BTreeMap::new();
                    extra.insert("protocol".into(), "mongodb".into());
                    if !account.is_empty() {
                        extra.insert("account".into(), account);
                    }
                    if !secret.is_empty() {
                        extra.insert("secret".into(), secret.clone());
                        extra.insert("password".into(), secret);
                    }
                    ctx.add_finding(
                        "credential",
                        &format!("MongoDB {}", clean_cell(&token, 80)),
                        &frame,
                        &token,
                        "good",
                        Some(extra),
                    );
                }
                let label = if !namespace.is_empty() {
                    namespace.clone()
                } else if !collection.is_empty() {
                    collection.clone()
                } else {
                    message.name.clone()
                };
                for value in iter_strings(&BsonValue::Doc(document.clone())) {
                    for flag in find_flags(&value) {
                        let key_pair = (frame.clone(), flag.clone());
                        if !seen_flags.insert(key_pair) {
                            continue;
                        }
                        ctx.report(&format!("发现 flag: {flag}"), "good");
                        ctx.add_finding(
                            "flag",
                            &flag,
                            &frame,
                            &format!("MongoDB {label}"),
                            "good",
                            None,
                        );
                    }
                }
            }
        }
        for event in scram_exchanges(&messages) {
            if ctx.check_cancel().is_err() {
                return;
            }
            let frame = event.frame.clone();
            let user = event.user.clone().unwrap_or_default();
            let mechanism = event.mechanism.clone();
            match event.kind.as_str() {
                "mechanisms" => ctx.report(
                    &format!("帧 {frame} MongoDB 支持的 SASL 机制: {mechanism}"),
                    "debug",
                ),
                "scram" if !user.is_empty() => {
                    if !listed_users.contains(&user) {
                        listed_users.push(user.clone());
                        ctx.report(
                            &format!(
                                "帧 {frame} MongoDB SCRAM 认证 [{direction}] 用户={user} 机制={mechanism}"
                            ),
                            "good",
                        );
                        let mut extra = std::collections::BTreeMap::new();
                        extra.insert("protocol".into(), "mongodb".into());
                        extra.insert("account".into(), user.clone());
                        extra.insert("mechanism".into(), mechanism.clone());
                        ctx.add_finding(
                            "credential",
                            &format!("MongoDB SCRAM 用户 {user}"),
                            &frame,
                            &format!(
                                "user={user} mechanism={mechanism} nonce={}",
                                py_opt(&event.client_nonce)
                            ),
                            "good",
                            Some(extra),
                        );
                    }
                }
                "scram-server" => ctx.report(
                    &format!(
                        "帧 {frame} MongoDB {mechanism} 挑战: iterations={} salt={}",
                        py_opt(&event.iterations),
                        py_opt(&event.salt)
                    ),
                    "info",
                ),
                "scram-final" => {
                    let proof = event.proof.clone().unwrap_or_default();
                    if !proof.is_empty() {
                        let mut extra = std::collections::BTreeMap::new();
                        extra.insert("protocol".into(), "mongodb".into());
                        ctx.add_finding(
                            "hash",
                            &format!("MongoDB {mechanism} 客户端 proof"),
                            &frame,
                            &format!(
                                "proof={} nonce={}",
                                &proof[..proof.len().min(200)],
                                event.client_nonce.clone().unwrap_or_default()
                            ),
                            "warn",
                            Some(extra),
                        );
                    }
                }
                "scram-error" => ctx.report(
                    &format!(
                        "帧 {frame} MongoDB SCRAM 失败: {}",
                        event.error.clone().unwrap_or_default()
                    ),
                    "warn",
                ),
                "scram-verified" => {
                    ctx.report(&format!("帧 {frame} MongoDB SCRAM 认证成功"), "good")
                }
                _ => {}
            }
        }
        for grid in gridfs_files(&messages) {
            if ctx.check_cancel().is_err() {
                return;
            }
            if grid.data.is_empty() {
                continue;
            }
            let name = safe_name(&grid.filename, "gridfs.bin");
            let path = match ctx.write_output(&format!("gridfs_{name}"), &grid.data) {
                Ok(path) => path,
                Err(_) => std::path::PathBuf::from(format!("gridfs_{name}")),
            };
            let expected = if grid.length != 0 {
                grid.length
            } else if grid.actual_length != 0 {
                grid.actual_length as i64
            } else {
                0
            };
            let status = if grid.complete { "完整" } else { "不完整" };
            let md5_note = if !grid.md5.is_empty() && grid.md5 != grid.actual_md5 {
                "（与 fs.files 中记录的 MD5 不一致！）"
            } else {
                ""
            };
            let display_name = if !grid.filename.is_empty() {
                grid.filename.clone()
            } else {
                name.clone()
            };
            ctx.report(
                &format!(
                    "GridFS 文件 {display_name} 已还原: {} 字节 ({status}, {} 个分块{md5_note})",
                    grid.actual_length, grid.chunks
                ),
                "good",
            );
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "mongodb".into());
            extra.insert(
                "path".into(),
                path.file_name()
                    .map(|name| name.to_string_lossy().to_string())
                    .unwrap_or_default(),
            );
            extra.insert("size".into(), grid.actual_length.to_string());
            ctx.add_finding(
                "file",
                &format!("GridFS 文件 {display_name}"),
                &grid.frame,
                &format!(
                    "size={} expected={expected} md5={} chunks={} complete={}",
                    grid.actual_length,
                    grid.actual_md5,
                    grid.chunks,
                    if grid.complete { "True" } else { "False" }
                ),
                if !md5_note.is_empty() { "warn" } else { "info" },
                Some(extra),
            );
            for flag in find_flags(&payload_text_bytes(&grid.data)) {
                let key_pair = (grid.frame.clone(), flag.clone());
                if !seen_flags.insert(key_pair) {
                    continue;
                }
                ctx.report(&format!("发现 flag: {flag}"), "good");
                ctx.add_finding("flag", &flag, &grid.frame, "GridFS 文件内容", "good", None);
            }
            exported.push(format!(
                "{display_name}\t{} 字节\tmd5={}",
                grid.actual_length, grid.actual_md5
            ));
        }
        if truncated > 0 {
            ctx.report(
                &format!(
                    "MongoDB 流 {} 有 {truncated} 条消息解析失败（截断或损坏）",
                    stream.stream
                ),
                "warn",
            );
        }
    }

    if !collections.is_empty() {
        let mut names: Vec<String> = collections.iter().map(|(key, _)| key.clone()).collect();
        names.sort();
        let listed = names
            .iter()
            .take(80)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        ctx.report(&format!("集合: {listed}"), "info");
        for name in names.iter().take(30) {
            let frame = collections
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, frame)| frame.clone())
                .unwrap_or_default();
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "mongodb".into());
            ctx.add_finding(
                "protocol",
                &format!("MongoDB 集合 {}", clean_cell(name, 120)),
                &frame,
                "MongoDB collection",
                "info",
                Some(extra),
            );
        }
    }
    if !command_lines.is_empty() {
        let text = format!("{}\n", command_lines.join("\n"));
        let _ = ctx.write_output("mongodb_commands.txt", text.as_bytes());
        ctx.report(
            &format!(
                "MongoDB 命令 {} 条，已写入 mongodb_commands.txt",
                command_lines.len()
            ),
            "info",
        );
    } else {
        ctx.report("没有解析出 MongoDB 命令", "warn");
    }
    if !exported.is_empty() {
        ctx.report(&format!("共还原 {} 个 GridFS 文件", exported.len()), "good");
    }
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_doc(entries: &[(&str, BsonValue)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (key, value) in entries {
            match value {
                BsonValue::String(text) => {
                    body.push(0x02);
                    body.extend_from_slice(key.as_bytes());
                    body.push(0);
                    let bytes = text.as_bytes();
                    body.extend_from_slice(&((bytes.len() + 1) as i32).to_le_bytes());
                    body.extend_from_slice(bytes);
                    body.push(0);
                }
                BsonValue::Int32(number) => {
                    body.push(0x10);
                    body.extend_from_slice(key.as_bytes());
                    body.push(0);
                    body.extend_from_slice(&number.to_le_bytes());
                }
                BsonValue::Binary(subtype, data) => {
                    body.push(0x05);
                    body.extend_from_slice(key.as_bytes());
                    body.push(0);
                    body.extend_from_slice(&(data.len() as i32).to_le_bytes());
                    body.push(*subtype);
                    body.extend_from_slice(data);
                }
                _ => {}
            }
        }
        body.push(0);
        let size = (body.len() + 4) as i32;
        let mut out = size.to_le_bytes().to_vec();
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn decodes_bson_and_gridfs() {
        let doc = build_doc(&[
            ("_id", BsonValue::String("file1".into())),
            ("filename", BsonValue::String("flag.txt".into())),
            ("length", BsonValue::Int32(5)),
        ]);
        let decoded = decode_document(&doc, 0, 0).unwrap().0;
        assert_eq!(
            doc_get(&decoded, "filename").unwrap().python_str(),
            "flag.txt"
        );
        let tokens = sensitive_tokens(&BsonValue::Doc(decoded));
        assert!(tokens.is_empty());
    }

    #[test]
    fn extracts_scram_and_tokens() {
        let mut doc_entries = vec![
            ("saslStart", BsonValue::Int32(1)),
            ("mechanism", BsonValue::String("SCRAM-SHA-256".into())),
            (
                "payload",
                BsonValue::Binary(0, b"n,,n=alice,r=abc".to_vec()),
            ),
        ];
        let doc = build_doc(&doc_entries);
        let mut msg_body = 4u32.to_le_bytes().to_vec();
        msg_body.push(0);
        msg_body.extend_from_slice(&doc);
        let mut packet = Vec::new();
        let total = (16 + msg_body.len()) as i32;
        packet.extend_from_slice(&total.to_le_bytes());
        packet.extend_from_slice(&1i32.to_le_bytes());
        packet.extend_from_slice(&0i32.to_le_bytes());
        packet.extend_from_slice(&2013i32.to_le_bytes());
        packet.extend_from_slice(&msg_body);
        let messages = parse_stream(&packet, None::<&fn(usize) -> String>);
        assert_eq!(messages.len(), 1);
        assert!(!messages[0].truncated);
        let events = scram_exchanges(&messages);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].user.as_deref(), Some("alice"));
        assert_eq!(events[0].client_nonce.as_deref(), Some("abc"));

        doc_entries.clear();
        let doc = build_doc(&[
            ("user", BsonValue::String("bob".into())),
            ("password", BsonValue::String("secret".into())),
        ]);
        let decoded = decode_document(&doc, 0, 0).unwrap().0;
        let tokens = sensitive_tokens(&BsonValue::Doc(decoded));
        assert_eq!(tokens, vec!["user=bob", "password=secret"]);
    }

    #[test]
    fn safe_name_sanitises_paths() {
        assert_eq!(safe_name("..\\dir/flag.txt", "gridfs.bin"), "flag.txt");
        assert_eq!(safe_name("", "gridfs.bin"), "gridfs.bin");
        assert_eq!(safe_name("a b?c", "gridfs.bin"), "a_b_c");
    }
}
