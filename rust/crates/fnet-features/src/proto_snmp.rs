//! SNMP traffic analysis: versions, communities, USM users, OIDs and traps.
//!
//! Port of ``fnet/features/snmp.py``.

use std::collections::{HashMap, HashSet};

use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;

use crate::common::{clean_cell, table, tshark_rows};

pub const PUBLIC_COMMUNITIES: &[&str] = &["public", "private"];
pub const MAX_ROWS: usize = 50_000;
pub const MAX_TABLE_ROWS: usize = 300;
pub const MAX_LOGGED_VARBINDS: usize = 300;
pub const MAX_LOGGED_PAIRS: usize = 100;
pub const MAX_SET_FINDINGS: usize = 100;
pub const MAX_ERROR_FINDINGS: usize = 50;

pub const PDU_FIELDS: &[(&str, &str)] = &[
    ("get-request", "snmp.get_request_element"),
    ("get-next-request", "snmp.get_next_request_element"),
    ("get-response", "snmp.get_response_element"),
    ("set-request", "snmp.set_request_element"),
    ("trap", "snmp.trap_element"),
    ("getBulkRequest", "snmp.getBulkRequest_element"),
    ("informRequest", "snmp.informRequest_element"),
    ("snmpV2-trap", "snmp.snmpV2_trap_element"),
    ("report", "snmp.report_element"),
];

pub fn pdu_name(tag: u8) -> Option<&'static str> {
    match tag {
        0xA0 => Some("get-request"),
        0xA1 => Some("get-next-request"),
        0xA2 => Some("get-response"),
        0xA3 => Some("set-request"),
        0xA4 => Some("trap"),
        0xA5 => Some("getBulkRequest"),
        0xA6 => Some("informRequest"),
        0xA7 => Some("snmpV2-trap"),
        0xA8 => Some("report"),
        _ => None,
    }
}

pub const REQUEST_PDUS: &[&str] = &[
    "get-request",
    "get-next-request",
    "getBulkRequest",
    "set-request",
    "informRequest",
];
pub const TRAP_PDUS: &[&str] = &["trap", "snmpV2-trap"];

pub const SNMP_FIELDS: &[&str] = &[
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "udp.srcport",
    "udp.dstport",
    "snmp.version",
    "snmp.community",
    "snmp.msgVersion",
    "snmp.msgUserName",
    "snmp.v3.flags.auth",
    "snmp.v3.flags.crypt",
    "snmp.v3.flags.report",
    "snmp.v3.auth",
    "snmp.get_request_element",
    "snmp.get_next_request_element",
    "snmp.get_response_element",
    "snmp.set_request_element",
    "snmp.trap_element",
    "snmp.getBulkRequest_element",
    "snmp.informRequest_element",
    "snmp.snmpV2_trap_element",
    "snmp.report_element",
    "snmp.request_id",
    "snmp.error_status",
    "snmp.enterprise",
    "snmp.agent_addr",
    "snmp.generic_trap",
    "snmp.specific_trap",
    "snmp.time_stamp",
    "snmp.non_repeaters",
    "snmp.max_repetitions",
    "snmp.name",
    "snmp.value.octets",
    "snmp.value.int",
    "snmp.value.oid",
    "snmp.value.timeticks",
    "snmp.value.ipv4",
    "snmp.value.u32",
    "snmp.value.g32",
    "snmp.value.counter",
    "snmp.value.opaque",
    "snmp.value.unk",
    "snmp.noSuchObject",
    "snmp.noSuchInstance",
    "snmp.endOfMibView",
    "snmp.response_in",
    "snmp.response_to",
    "snmp.time",
    "snmp.contextName",
    "snmp.msgAuthoritativeEngineID",
    "snmp.msgID",
    "snmp.msgFlags",
    "snmp.msgAuthenticationParameters",
    "snmp.msgPrivacyParameters",
    "snmp.authentication_ok",
    "snmp.authentication_error",
    "snmp.encryptedPDU",
    "udp.payload",
];

pub const TSHARK_VALUE_FIELDS: &[(&str, &str)] = &[
    ("snmp.value.octets", "OCTET STRING"),
    ("snmp.value.int", "INTEGER"),
    ("snmp.value.oid", "OID"),
    ("snmp.value.timeticks", "TimeTicks"),
    ("snmp.value.ipv4", "IpAddress"),
    ("snmp.value.u32", "Unsigned32"),
    ("snmp.value.g32", "Gauge32"),
    ("snmp.value.counter", "Counter"),
    ("snmp.value.opaque", "Opaque"),
    ("snmp.value.unk", "Unknown"),
];

pub const TSHARK_EMPTY_VALUE_FIELDS: &[(&str, &str)] = &[
    ("snmp.value.null", "NULL"),
    ("snmp.noSuchObject", "noSuchObject"),
    ("snmp.noSuchInstance", "noSuchInstance"),
    ("snmp.endOfMibView", "endOfMibView"),
];

pub const SUMMARY_COLUMNS: &[&str] = &[
    "帧",
    "时间",
    "版本",
    "PDU",
    "源IP",
    "源端口",
    "目的IP",
    "目的端口",
    "Community",
    "用户",
    "安全级别",
    "请求ID",
    "错误状态",
    "响应于帧",
    "耗时(秒)",
    "Trap目标",
    "OID数量",
    "OID列表",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BerError(pub String);

fn err<T>(message: &str) -> Result<T, BerError> {
    Err(BerError(message.to_string()))
}

fn read_tlv<'a>(data: &'a [u8], offset: usize) -> Result<(u8, &'a [u8], usize), BerError> {
    if offset >= data.len() {
        return err("TLV 截断");
    }
    let tag = data[offset];
    let mut pos = offset + 1;
    if pos >= data.len() {
        return err("缺少长度字节");
    }
    let first = data[pos];
    pos += 1;
    let length: usize;
    if first & 0x80 != 0 {
        let count = (first & 0x7F) as usize;
        if count == 0 || count > 4 || pos + count > data.len() {
            return err("长度字段非法");
        }
        let mut value: usize = 0;
        for &byte in &data[pos..pos + count] {
            value = (value << 8) | byte as usize;
        }
        length = value;
        pos += count;
    } else {
        length = first as usize;
    }
    let end = pos + length;
    if end > data.len() {
        return err("内容截断");
    }
    Ok((tag, &data[pos..end], end))
}

fn ber_int_signed(content: &[u8]) -> i128 {
    if content.is_empty() {
        return 0;
    }
    let mut value: i128 = if content[0] & 0x80 != 0 { -1 } else { 0 };
    for &byte in content {
        value = value.wrapping_shl(8) | byte as i128;
    }
    value
}

fn ber_int_unsigned(content: &[u8]) -> u128 {
    if content.is_empty() {
        return 0;
    }
    let mut value: u128 = 0;
    for &byte in content {
        value = value.wrapping_shl(8) | byte as u128;
    }
    value
}

pub fn decode_oid(content: &[u8]) -> Result<String, BerError> {
    if content.is_empty() {
        return err("OID 为空");
    }
    let mut subids: Vec<u128> = Vec::new();
    let mut value: u128 = 0;
    let mut pending = false;
    for &byte in content {
        value = value.wrapping_shl(7) | (byte & 0x7F) as u128;
        pending = byte & 0x80 != 0;
        if !pending {
            subids.push(value);
            value = 0;
        }
    }
    if pending {
        return err("OID 截断");
    }
    let first = subids[0];
    let mut arcs: Vec<u128> = Vec::new();
    if first < 40 {
        arcs.push(0);
        arcs.push(first);
    } else if first < 80 {
        arcs.push(1);
        arcs.push(first - 40);
    } else {
        arcs.push(2);
        arcs.push(first - 80);
    }
    arcs.extend_from_slice(&subids[1..]);
    Ok(arcs
        .iter()
        .map(|arc| arc.to_string())
        .collect::<Vec<_>>()
        .join("."))
}

fn octets_text(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return hex::encode(data);
    };
    let printable = text
        .chars()
        .all(|ch| matches!(ch, '\t' | '\r' | '\n') || crate::pyutil::is_printable_char(ch));
    if printable {
        text.to_string()
    } else {
        hex::encode(data)
    }
}

fn ipv4_text(content: &[u8]) -> String {
    if content.len() == 4 {
        content
            .iter()
            .map(|byte| byte.to_string())
            .collect::<Vec<_>>()
            .join(".")
    } else {
        hex::encode(content)
    }
}

fn decode_value(tag: u8, content: &[u8]) -> Result<(String, String, String), BerError> {
    let value = match tag {
        0x02 => (
            "INTEGER".to_string(),
            ber_int_signed(content).to_string(),
            String::new(),
        ),
        0x04 => (
            "OCTET STRING".to_string(),
            octets_text(content),
            hex::encode(content),
        ),
        0x05 => ("NULL".to_string(), String::new(), String::new()),
        0x06 => ("OID".to_string(), decode_oid(content)?, String::new()),
        0x40 => (
            "IpAddress".to_string(),
            ipv4_text(content),
            hex::encode(content),
        ),
        0x41 => (
            "Counter32".to_string(),
            ber_int_unsigned(content).to_string(),
            String::new(),
        ),
        0x42 => (
            "Gauge32".to_string(),
            ber_int_unsigned(content).to_string(),
            String::new(),
        ),
        0x43 => (
            "TimeTicks".to_string(),
            ber_int_unsigned(content).to_string(),
            String::new(),
        ),
        0x44 => (
            "Opaque".to_string(),
            hex::encode(content),
            hex::encode(content),
        ),
        0x46 => (
            "Counter64".to_string(),
            ber_int_unsigned(content).to_string(),
            String::new(),
        ),
        0x80 => ("noSuchObject".to_string(), String::new(), String::new()),
        0x81 => ("noSuchInstance".to_string(), String::new(), String::new()),
        0x82 => ("endOfMibView".to_string(), String::new(), String::new()),
        other => (
            format!("0x{other:02x}"),
            hex::encode(content),
            hex::encode(content),
        ),
    };
    Ok(value)
}

#[derive(Debug, Clone, Default)]
pub struct Varbind {
    pub oid: String,
    pub type_name: String,
    pub value: String,
    pub raw: String,
}

fn parse_varbinds(content: &[u8]) -> Result<Vec<Varbind>, BerError> {
    let mut varbinds = Vec::new();
    let mut offset = 0usize;
    while offset < content.len() {
        let (tag, item, next) = read_tlv(content, offset)?;
        offset = next;
        if tag != 0x30 {
            return err("VarBind 不是 SEQUENCE");
        }
        let (name_tag, name_bytes, pos) = read_tlv(item, 0)?;
        if name_tag != 0x06 {
            return err("VarBind 缺少 OID");
        }
        let oid = decode_oid(name_bytes)?;
        let (value_tag, value_bytes, _) = read_tlv(item, pos)?;
        let (type_name, value, raw) = decode_value(value_tag, value_bytes)?;
        varbinds.push(Varbind {
            oid,
            type_name,
            value,
            raw,
        });
    }
    Ok(varbinds)
}

#[derive(Debug, Clone, Default)]
pub struct Pdu {
    pub pdu: String,
    pub request_id: String,
    pub error_status: String,
    pub error_index: String,
    pub varbinds: Vec<Varbind>,
    pub enterprise: String,
    pub agent_addr: String,
    pub generic_trap: String,
    pub specific_trap: String,
    pub time_stamp: String,
    pub non_repeaters: String,
    pub max_repetitions: String,
}

fn parse_pdu(tag: u8, content: &[u8]) -> Result<Pdu, BerError> {
    let mut pdu = Pdu {
        pdu: pdu_name(tag)
            .map(str::to_string)
            .unwrap_or_else(|| format!("0x{tag:02x}")),
        ..Default::default()
    };
    let mut offset = 0usize;
    if tag == 0xA4 {
        let (etag, ebytes, next) = read_tlv(content, offset)?;
        offset = next;
        if etag == 0x06 {
            pdu.enterprise = decode_oid(ebytes)?;
        }
        let (atag, abytes, next) = read_tlv(content, offset)?;
        offset = next;
        if atag == 0x40 {
            pdu.agent_addr = ipv4_text(abytes);
        }
        let (gtag, gbytes, next) = read_tlv(content, offset)?;
        offset = next;
        if gtag == 0x02 {
            pdu.generic_trap = ber_int_signed(gbytes).to_string();
        }
        let (stag, sbytes, next) = read_tlv(content, offset)?;
        offset = next;
        if stag == 0x02 {
            pdu.specific_trap = ber_int_signed(sbytes).to_string();
        }
        let (ttag, tbytes, next) = read_tlv(content, offset)?;
        offset = next;
        if ttag == 0x43 {
            pdu.time_stamp = ber_int_unsigned(tbytes).to_string();
        }
    } else {
        let (rtag, rbytes, next) = read_tlv(content, offset)?;
        offset = next;
        if rtag == 0x02 {
            pdu.request_id = ber_int_signed(rbytes).to_string();
        }
        let (etag, ebytes, next) = read_tlv(content, offset)?;
        offset = next;
        if etag == 0x02 {
            pdu.error_status = ber_int_signed(ebytes).to_string();
        }
        let (itag, ibytes, next) = read_tlv(content, offset)?;
        offset = next;
        if itag == 0x02 {
            pdu.error_index = ber_int_signed(ibytes).to_string();
        }
        if tag == 0xA5 {
            let (ntag, nbytes, next) = read_tlv(content, offset)?;
            offset = next;
            if ntag == 0x02 {
                pdu.non_repeaters = ber_int_signed(nbytes).to_string();
            }
            let (mtag, mbytes, next) = read_tlv(content, offset)?;
            offset = next;
            if mtag == 0x02 {
                pdu.max_repetitions = ber_int_signed(mbytes).to_string();
            }
        }
    }
    if offset < content.len() {
        let (vtag, vbytes, _) = read_tlv(content, offset)?;
        if vtag == 0x30 {
            pdu.varbinds = parse_varbinds(vbytes)?;
        }
    }
    Ok(pdu)
}

fn merge_pdu(result: &mut SnmpDecoded, pdu: &Pdu) {
    result.pdu = pdu.pdu.clone();
    result.request_id = pdu.request_id.clone();
    result.error_status = pdu.error_status.clone();
    result.error_index = pdu.error_index.clone();
    result.varbinds = pdu.varbinds.clone();
    result.enterprise = pdu.enterprise.clone();
    result.agent_addr = pdu.agent_addr.clone();
    result.generic_trap = pdu.generic_trap.clone();
    result.specific_trap = pdu.specific_trap.clone();
    result.time_stamp = pdu.time_stamp.clone();
    result.non_repeaters = pdu.non_repeaters.clone();
    result.max_repetitions = pdu.max_repetitions.clone();
}

fn parse_usm(result: &mut SnmpDecoded, content: &[u8]) -> Result<(), BerError> {
    let (tag, body, _) = read_tlv(content, 0)?;
    if tag != 0x30 {
        return Ok(());
    }
    let mut pos = 0usize;
    let (tag, data, next) = read_tlv(body, pos)?;
    pos = next;
    if tag == 0x04 {
        result.engine_id = hex::encode(data);
    }
    let (_, _, next) = read_tlv(body, pos)?;
    pos = next;
    let (_, _, next) = read_tlv(body, pos)?;
    pos = next;
    let (tag, data, next) = read_tlv(body, pos)?;
    pos = next;
    if tag == 0x04 {
        result.user = octets_text(data);
    }
    let (tag, data, next) = read_tlv(body, pos)?;
    pos = next;
    if tag == 0x04 {
        result.auth_params = hex::encode(data);
    }
    let (tag, data, next) = read_tlv(body, pos)?;
    pos = next;
    if tag == 0x04 {
        result.priv_params = hex::encode(data);
    }
    let _ = pos;
    Ok(())
}

fn parse_scoped_pdu(result: &mut SnmpDecoded, content: &[u8]) -> Result<(), BerError> {
    let mut pos = 0usize;
    let (_, _, next) = read_tlv(content, pos)?;
    pos = next;
    let (tag, data, next) = read_tlv(content, pos)?;
    pos = next;
    if tag == 0x04 {
        result.context_name = octets_text(data);
    }
    let (ptag, pbytes, _) = read_tlv(content, pos)?;
    let pdu = parse_pdu(ptag, pbytes)?;
    merge_pdu(result, &pdu);
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub struct SnmpDecoded {
    pub version_num: i128,
    pub version: String,
    pub community: String,
    pub v3: bool,
    pub user: String,
    pub engine_id: String,
    pub context_name: String,
    pub flags: u8,
    pub auth: bool,
    pub priv_: bool,
    pub auth_params: String,
    pub priv_params: String,
    pub encrypted: bool,
    pub pdu: String,
    pub request_id: String,
    pub error_status: String,
    pub error_index: String,
    pub varbinds: Vec<Varbind>,
    pub enterprise: String,
    pub agent_addr: String,
    pub generic_trap: String,
    pub specific_trap: String,
    pub time_stamp: String,
    pub non_repeaters: String,
    pub max_repetitions: String,
    pub msg_id: String,
}

fn parse_v1v2(result: &mut SnmpDecoded, body: &[u8], offset: usize) -> Result<(), BerError> {
    let (ctag, cbytes, off) = read_tlv(body, offset)?;
    if ctag != 0x04 {
        return Ok(());
    }
    result.community = octets_text(cbytes);
    let (ptag, pbytes, _) = read_tlv(body, off)?;
    let pdu = parse_pdu(ptag, pbytes)?;
    merge_pdu(result, &pdu);
    Ok(())
}

fn parse_v3(result: &mut SnmpDecoded, body: &[u8], offset: usize) -> Result<(), BerError> {
    let (gtag, gbytes, off) = read_tlv(body, offset)?;
    if gtag == 0x30 {
        let mut gpos = 0usize;
        let (tag, data, next) = read_tlv(gbytes, gpos)?;
        gpos = next;
        if tag == 0x02 {
            result.msg_id = ber_int_signed(data).to_string();
        }
        let (_, _, next) = read_tlv(gbytes, gpos)?;
        gpos = next;
        let (tag, data, next) = read_tlv(gbytes, gpos)?;
        gpos = next;
        let _ = gpos;
        if tag == 0x04 && !data.is_empty() {
            let flags = data[0];
            result.flags = flags;
            result.auth = flags & 0x01 != 0;
            result.priv_ = flags & 0x02 != 0;
        }
    }
    let (stag, sbytes, off2) = read_tlv(body, off)?;
    if stag == 0x04 {
        let _ = parse_usm(result, sbytes);
    }
    if off2 < body.len() {
        let (dtag, dbytes, _) = read_tlv(body, off2)?;
        if dtag == 0x04 {
            result.encrypted = true;
        } else if dtag == 0x30 {
            let _ = parse_scoped_pdu(result, dbytes);
        }
    }
    Ok(())
}

pub fn decode_snmp_message(data: &[u8]) -> Option<SnmpDecoded> {
    if data.is_empty() {
        return None;
    }
    let (tag, body, _) = read_tlv(data, 0).ok()?;
    if tag != 0x30 {
        return None;
    }
    let (vtag, vbytes, offset) = read_tlv(body, 0).ok()?;
    if vtag != 0x02 {
        return None;
    }
    let version_num = ber_int_signed(vbytes);
    let mut result = SnmpDecoded {
        version_num,
        ..Default::default()
    };
    if version_num == 0 || version_num == 1 {
        result.version = if version_num == 0 { "v1" } else { "v2c" }.to_string();
        let _ = parse_v1v2(&mut result, body, offset);
        return Some(result);
    }
    if version_num == 3 {
        result.version = "v3".to_string();
        result.v3 = true;
        let _ = parse_v3(&mut result, body, offset);
        return Some(result);
    }
    result.version = format!("v{version_num}");
    Some(result)
}

pub fn truthy(value: &str) -> bool {
    let lowered = value.trim().to_lowercase();
    !matches!(lowered.as_str(), "" | "0" | "false" | "no" | "none")
}

#[derive(Debug, Clone, Default)]
pub struct Row {
    values: HashMap<String, String>,
}

impl Row {
    pub fn from_cells(cells: &[String]) -> Row {
        let mut values = HashMap::new();
        for (index, name) in SNMP_FIELDS.iter().enumerate() {
            let value = cells.get(index).cloned().unwrap_or_default();
            values.insert((*name).to_string(), value);
        }
        Row { values }
    }

    pub fn get(&self, key: &str) -> &str {
        self.values.get(key).map(String::as_str).unwrap_or("")
    }
}

fn decode_py_hex(token: &str) -> Option<Vec<u8>> {
    let bytes = token.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0usize;
    while index < bytes.len() {
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        let high = hex_nibble(bytes[index])?;
        index += 1;
        if index >= bytes.len() {
            return None;
        }
        let low = hex_nibble(bytes[index])?;
        index += 1;
        out.push((high << 4) | low);
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn payload_bytes(row: &Row) -> Vec<u8> {
    let raw = row.get("udp.payload").trim().replace(':', "");
    if raw.is_empty() || raw.len() % 2 != 0 {
        return Vec::new();
    }
    decode_py_hex(&raw).unwrap_or_default()
}

fn split_joined(value: &str) -> Vec<String> {
    let text = value.trim();
    if text.is_empty() {
        return Vec::new();
    }
    text.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

fn varbinds_from_fields(row: &Row) -> Vec<Varbind> {
    let names = split_joined(row.get("snmp.name"));
    if names.is_empty() {
        return Vec::new();
    }
    let mut tokens: Vec<(String, String)> = Vec::new();
    for (field, type_name) in TSHARK_VALUE_FIELDS {
        for token in split_joined(row.get(field)) {
            let value = if *field == "snmp.value.octets" {
                match decode_py_hex(&token) {
                    Some(bytes) => octets_text(&bytes),
                    None => token,
                }
            } else {
                token
            };
            tokens.push(((*type_name).to_string(), value));
        }
    }
    for (field, type_name) in TSHARK_EMPTY_VALUE_FIELDS {
        for _ in split_joined(row.get(field)) {
            tokens.push(((*type_name).to_string(), String::new()));
        }
    }
    let mut varbinds = Vec::new();
    if tokens.len() == names.len() {
        for (name, (type_name, value)) in names.into_iter().zip(tokens.into_iter()) {
            varbinds.push(Varbind {
                oid: name,
                type_name,
                value,
                raw: String::new(),
            });
        }
    } else {
        for name in names {
            varbinds.push(Varbind {
                oid: name,
                type_name: String::new(),
                value: String::new(),
                raw: String::new(),
            });
        }
    }
    varbinds
}

fn version_of(row: &Row, parsed: Option<&SnmpDecoded>) -> String {
    let raw = row.get("snmp.version").trim();
    let msg_version = row.get("snmp.msgVersion").trim();
    let mapped = |value: &str| match value {
        "0" | "v1" => Some("v1"),
        "1" | "v2c" => Some("v2c"),
        "3" | "v3" => Some("v3"),
        _ => None,
    };
    if let Some(version) = mapped(raw) {
        return version.to_string();
    }
    if let Some(version) = mapped(msg_version) {
        return version.to_string();
    }
    if !raw.is_empty() {
        return raw.to_string();
    }
    if let Some(parsed) = parsed {
        if !parsed.version.is_empty() {
            return parsed.version.clone();
        }
    }
    "未知".to_string()
}

fn pdu_of(row: &Row, parsed: Option<&SnmpDecoded>) -> String {
    for (name, field) in PDU_FIELDS {
        if truthy(row.get(field)) {
            return (*name).to_string();
        }
    }
    if let Some(parsed) = parsed {
        if !parsed.pdu.is_empty() {
            return parsed.pdu.clone();
        }
        if parsed.encrypted {
            return "encryptedPDU".to_string();
        }
    }
    "未知".to_string()
}

#[derive(Debug, Clone, Default)]
pub struct V3Info {
    pub user: String,
    pub auth: bool,
    pub priv_: bool,
    pub level: String,
    pub engine_id: String,
    pub context: String,
    pub auth_protocol: String,
    pub encrypted: bool,
}

fn parse_hex_int(text: &str) -> i64 {
    let mut value = text.trim();
    let mut negative = false;
    if let Some(rest) = value.strip_prefix('-') {
        negative = true;
        value = rest;
    } else if let Some(rest) = value.strip_prefix('+') {
        value = rest;
    }
    if let Some(rest) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        value = rest;
    }
    let parsed = i64::from_str_radix(value, 16).unwrap_or(0);
    if negative {
        -parsed
    } else {
        parsed
    }
}

fn v3_info(row: &Row, parsed: Option<&SnmpDecoded>) -> V3Info {
    let mut user = row.get("snmp.msgUserName").trim().to_string();
    if user.is_empty() {
        if let Some(parsed) = parsed {
            user = parsed.user.clone();
        }
    }
    let mut auth: Option<bool> = None;
    let mut priv_flag: Option<bool> = None;
    let auth_raw = row.get("snmp.v3.flags.auth").trim();
    let priv_raw = row.get("snmp.v3.flags.crypt").trim();
    if !auth_raw.is_empty() {
        auth = Some(truthy(auth_raw));
    }
    if !priv_raw.is_empty() {
        priv_flag = Some(truthy(priv_raw));
    }
    if auth.is_none() || priv_flag.is_none() {
        let flags_hex = row.get("snmp.msgFlags").trim();
        if !flags_hex.is_empty() {
            let flags = parse_hex_int(flags_hex);
            if auth.is_none() {
                auth = Some(flags & 0x01 != 0);
            }
            if priv_flag.is_none() {
                priv_flag = Some(flags & 0x02 != 0);
            }
        }
    }
    if (auth.is_none() || priv_flag.is_none()) && parsed.map(|p| p.v3).unwrap_or(false) {
        let parsed = parsed.unwrap();
        if auth.is_none() {
            auth = Some(parsed.auth);
        }
        if priv_flag.is_none() {
            priv_flag = Some(parsed.priv_);
        }
    }
    let auth = auth.unwrap_or(false);
    let priv_flag = priv_flag.unwrap_or(false);
    let level = if auth && priv_flag {
        "authPriv"
    } else if auth {
        "authNoPriv"
    } else {
        "noAuthNoPriv"
    };
    let mut engine_id = row.get("snmp.msgAuthoritativeEngineID").trim().to_string();
    if engine_id.is_empty() {
        if let Some(parsed) = parsed {
            engine_id = parsed.engine_id.clone();
        }
    }
    let mut context = row.get("snmp.contextName").trim().to_string();
    if context.is_empty() {
        if let Some(parsed) = parsed {
            context = parsed.context_name.clone();
        }
    }
    let encrypted = parsed.map(|p| p.encrypted).unwrap_or(false)
        || truthy(row.get("snmp.encryptedPDU"));
    V3Info {
        user,
        auth,
        priv_: priv_flag,
        level: level.to_string(),
        engine_id,
        context,
        auth_protocol: row.get("snmp.v3.auth").trim().to_string(),
        encrypted,
    }
}

fn first_nonempty(values: &[&str]) -> String {
    for value in values {
        let text = value.trim();
        if !text.is_empty() {
            return text.to_string();
        }
    }
    String::new()
}

#[derive(Debug, Clone, Default)]
pub struct Record {
    pub frame: String,
    pub time: String,
    pub version: String,
    pub pdu: String,
    pub src: String,
    pub dst: String,
    pub sport: String,
    pub dport: String,
    pub community: String,
    pub v3: V3Info,
    pub user: String,
    pub security: String,
    pub request_id: String,
    pub error_status: String,
    pub enterprise: String,
    pub agent_addr: String,
    pub generic_trap: String,
    pub specific_trap: String,
    pub time_stamp: String,
    pub response_to: String,
    pub response_in: String,
    pub tshark_delta: String,
    pub varbinds: Vec<Varbind>,
}

fn build_record(row: &Row) -> Record {
    let parsed = decode_snmp_message(&payload_bytes(row));
    let version = version_of(row, parsed.as_ref());
    let mut community = row.get("snmp.community").trim().to_string();
    if community.is_empty() {
        if let Some(parsed) = &parsed {
            if parsed.version == "v1" || parsed.version == "v2c" {
                community = parsed.community.clone();
            }
        }
    }
    let pdu = pdu_of(row, parsed.as_ref());
    let varbinds = if let Some(parsed) = &parsed {
        if !parsed.varbinds.is_empty() {
            parsed.varbinds.clone()
        } else if !parsed.encrypted {
            varbinds_from_fields(row)
        } else {
            Vec::new()
        }
    } else {
        varbinds_from_fields(row)
    };
    let mut v3 = v3_info(row, parsed.as_ref());
    let is_v3 = version == "v3" || !v3.user.is_empty() || v3.auth || v3.priv_;
    if !is_v3 {
        v3.level = String::new();
    }
    let request_id = first_nonempty(&[
        row.get("snmp.request_id"),
        parsed
            .as_ref()
            .map(|item| item.request_id.as_str())
            .unwrap_or(""),
    ]);
    let error_status = first_nonempty(&[
        row.get("snmp.error_status"),
        parsed
            .as_ref()
            .map(|item| item.error_status.as_str())
            .unwrap_or(""),
    ]);
    let enterprise = first_nonempty(&[
        row.get("snmp.enterprise"),
        parsed
            .as_ref()
            .map(|item| item.enterprise.as_str())
            .unwrap_or(""),
    ]);
    let agent_addr = first_nonempty(&[
        row.get("snmp.agent_addr"),
        parsed
            .as_ref()
            .map(|item| item.agent_addr.as_str())
            .unwrap_or(""),
    ]);
    let generic_trap = first_nonempty(&[
        row.get("snmp.generic_trap"),
        parsed
            .as_ref()
            .map(|item| item.generic_trap.as_str())
            .unwrap_or(""),
    ]);
    let specific_trap = first_nonempty(&[
        row.get("snmp.specific_trap"),
        parsed
            .as_ref()
            .map(|item| item.specific_trap.as_str())
            .unwrap_or(""),
    ]);
    let time_stamp = first_nonempty(&[
        row.get("snmp.time_stamp"),
        parsed
            .as_ref()
            .map(|item| item.time_stamp.as_str())
            .unwrap_or(""),
    ]);
    Record {
        frame: row.get("frame.number").trim().to_string(),
        time: row.get("frame.time_epoch").trim().to_string(),
        version,
        pdu,
        src: row.get("ip.src").trim().to_string(),
        dst: row.get("ip.dst").trim().to_string(),
        sport: row.get("udp.srcport").trim().to_string(),
        dport: row.get("udp.dstport").trim().to_string(),
        community,
        user: if is_v3 { v3.user.clone() } else { String::new() },
        security: if is_v3 { v3.level.clone() } else { String::new() },
        request_id,
        error_status,
        enterprise,
        agent_addr,
        generic_trap,
        specific_trap,
        time_stamp,
        response_to: row.get("snmp.response_to").trim().to_string(),
        response_in: row.get("snmp.response_in").trim().to_string(),
        tshark_delta: row.get("snmp.time").trim().to_string(),
        v3,
        varbinds,
    }
}

fn endpoint(rec: &Record) -> String {
    format!("{}:{} -> {}:{}", rec.src, rec.sport, rec.dst, rec.dport)
}

fn varbind_text(rec: &Record, limit: usize) -> String {
    let parts: Vec<String> = rec
        .varbinds
        .iter()
        .map(|item| {
            let value = &item.value;
            if !value.is_empty() {
                format!("{}={value}", item.oid)
            } else {
                format!(
                    "{}={}",
                    item.oid,
                    if item.type_name.is_empty() {
                        "-"
                    } else {
                        &item.type_name
                    }
                )
            }
        })
        .collect();
    clean_cell(&parts.join("; "), limit)
}

fn parse_frame(frame: &str) -> Option<i64> {
    let text = frame.trim();
    if !text.is_empty() && text.chars().all(|ch| ch.is_ascii_digit()) {
        text.parse::<i64>().ok()
    } else {
        None
    }
}

#[derive(Debug, Clone)]
pub struct Pair {
    pub request: usize,
    pub response: usize,
    pub delta: String,
}

fn pair_entry(records: &[Record], request: usize, response: usize) -> Pair {
    let req = &records[request];
    let resp = &records[response];
    let mut delta = String::new();
    if !req.time.is_empty() && !resp.time.is_empty() {
        if let (Ok(req_time), Ok(resp_time)) = (req.time.parse::<f64>(), resp.time.parse::<f64>()) {
            delta = format!("{:.6}", resp_time - req_time);
        }
    }
    if delta.is_empty() {
        delta = resp.tshark_delta.clone();
    }
    Pair {
        request,
        response,
        delta,
    }
}

fn pair_requests(records: &[Record]) -> Vec<Pair> {
    let mut by_frame: HashMap<String, usize> = HashMap::new();
    for (index, rec) in records.iter().enumerate() {
        by_frame.insert(rec.frame.clone(), index);
    }
    let mut pairs: Vec<Pair> = Vec::new();
    let mut paired_frames: HashSet<String> = HashSet::new();
    let mut requests_by_id: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, rec) in records.iter().enumerate() {
        if REQUEST_PDUS.contains(&rec.pdu.as_str()) {
            if !rec.request_id.is_empty() {
                requests_by_id
                    .entry(rec.request_id.clone())
                    .or_default()
                    .push(index);
            }
            continue;
        }
        if rec.pdu != "get-response" {
            continue;
        }
        let mut request: Option<usize> = None;
        let response_to = rec.response_to.clone();
        if !response_to.is_empty() {
            if let Some(&candidate) = by_frame.get(&response_to) {
                if records[candidate].frame != rec.frame {
                    request = Some(candidate);
                }
            }
        }
        if request.is_none() && !rec.request_id.is_empty() {
            if let Some(candidates) = requests_by_id.get(&rec.request_id) {
                for &candidate in candidates {
                    if records[candidate].src == rec.dst && records[candidate].dst == rec.src {
                        request = Some(candidate);
                        break;
                    }
                }
                if request.is_none() && !candidates.is_empty() {
                    request = candidates.last().copied();
                }
            }
        }
        let Some(request_index) = request else {
            continue;
        };
        let pair = pair_entry(records, request_index, index);
        pairs.push(pair);
        paired_frames.insert(records[request_index].frame.clone());
        paired_frames.insert(rec.frame.clone());
    }
    for (index, rec) in records.iter().enumerate() {
        if paired_frames.contains(&rec.frame) || !REQUEST_PDUS.contains(&rec.pdu.as_str()) {
            continue;
        }
        let response_in = rec.response_in.clone();
        if response_in.is_empty() {
            continue;
        }
        let Some(&response_index) = by_frame.get(&response_in) else {
            continue;
        };
        if paired_frames.contains(&records[response_index].frame) {
            continue;
        }
        let pair = pair_entry(records, index, response_index);
        pairs.push(pair);
        paired_frames.insert(rec.frame.clone());
        paired_frames.insert(records[response_index].frame.clone());
    }
    pairs.sort_by_key(|item| {
        (
            parse_frame(&records[item.request].frame).unwrap_or(0),
            parse_frame(&records[item.response].frame).unwrap_or(0),
        )
    });
    pairs
}

fn delta_display(delta: &str) -> String {
    match delta.trim().parse::<f64>() {
        Ok(value) => format!("{value:.3}s"),
        Err(_) => {
            if delta.is_empty() {
                "-".to_string()
            } else {
                delta.to_string()
            }
        }
    }
}

fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

fn write_csv(columns: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    let header: Vec<String> = columns.iter().map(|cell| csv_escape(cell)).collect();
    out.push_str(&header.join(","));
    out.push('\n');
    for row in rows {
        let cells: Vec<String> = row
            .iter()
            .map(|cell| csv_escape(&clean_cell(cell, 500)))
            .collect();
        out.push_str(&cells.join(","));
        out.push('\n');
    }
    out
}

fn add_count(counts: &mut Vec<(String, usize)>, key: &str) {
    if let Some(entry) = counts.iter_mut().find(|(name, _)| name == key) {
        entry.1 += 1;
    } else {
        counts.push((key.to_string(), 1));
    }
}

fn most_common(counts: &[(String, usize)]) -> Vec<(String, usize)> {
    let mut sorted = counts.to_vec();
    sorted.sort_by(|a, b| b.1.cmp(&a.1));
    sorted
}

fn py_dict_str(counts: &[(String, usize)]) -> String {
    let parts: Vec<String> = counts
        .iter()
        .map(|(name, count)| format!("'{}': {count}", name.replace('\\', "\\\\").replace('\'', "\\'")))
        .collect();
    format!("{{{}}}", parts.join(", "))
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

fn latin1_ignore(data: &[u8]) -> String {
    data.iter().map(|&byte| byte as char).collect()
}

struct CommunityStat {
    frame: String,
    count: usize,
    versions: HashSet<String>,
    endpoints: HashSet<String>,
    public: bool,
}

struct UserStat {
    frame: String,
    count: usize,
    levels: HashSet<String>,
    auth: bool,
    priv_: bool,
    auth_protocols: HashSet<String>,
    engine_ids: HashSet<String>,
    endpoints: HashSet<String>,
}

struct TrapStat {
    frame: String,
    count: usize,
    sources: HashSet<String>,
    communities: HashSet<String>,
    enterprises: HashSet<String>,
    generic: HashSet<String>,
    specific: HashSet<String>,
}

fn sorted_join(set: &HashSet<String>, separator: &str, limit: Option<usize>) -> String {
    let mut items: Vec<String> = set.iter().cloned().collect();
    items.sort();
    if let Some(limit) = limit {
        items.truncate(limit);
    }
    items.join(separator)
}

pub fn analyze(ctx: &mut FeatureContext) {
    let fields: Vec<String> = SNMP_FIELDS.iter().map(|name| name.to_string()).collect();
    let rows = tshark_rows(ctx, &fields, "snmp", MAX_ROWS, None);
    if rows.is_empty() {
        ctx.report("没有发现 SNMP 流量", "warn");
        ctx.set_progress(100);
        return;
    }

    let mut records: Vec<Record> = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        if ctx.check_cancel().is_err() {
            return;
        }
        if index != 0 && index % 200 == 0 {
            ctx.set_progress((index as f64 / rows.len() as f64 * 40.0) as i32);
        }
        records.push(build_record(&Row::from_cells(row)));
    }
    ctx.set_progress(45);

    let mut version_counts: Vec<(String, usize)> = Vec::new();
    let mut pdu_counts: Vec<(String, usize)> = Vec::new();
    let mut oid_counts: Vec<(String, usize)> = Vec::new();
    for rec in &records {
        add_count(&mut version_counts, &rec.version);
        add_count(&mut pdu_counts, &rec.pdu);
        for item in &rec.varbinds {
            add_count(&mut oid_counts, &item.oid);
        }
    }

    let pairs = pair_requests(&records);
    let mut pair_by_response: HashMap<String, usize> = HashMap::new();
    for (index, pair) in pairs.iter().enumerate() {
        pair_by_response.insert(records[pair.response].frame.clone(), index);
    }

    let mut table_rows: Vec<Vec<String>> = Vec::new();
    for rec in &records {
        let who = if !rec.community.is_empty() {
            rec.community.clone()
        } else if !rec.user.is_empty() {
            format!("用户={}", rec.user)
        } else {
            "-".to_string()
        };
        table_rows.push(vec![
            rec.frame.clone(),
            rec.version.clone(),
            rec.pdu.clone(),
            format!("{}:{}", rec.src, rec.sport),
            format!("{}:{}", rec.dst, rec.dport),
            who,
            rec.varbinds.len().to_string(),
        ]);
    }
    let table_fields: Vec<String> = [
        "帧",
        "版本",
        "PDU",
        "源",
        "目的",
        "Community/用户",
        "OID 数量",
    ]
    .iter()
    .map(|value| value.to_string())
    .collect();
    table(
        ctx,
        "SNMP 报文",
        &table_fields,
        &table_rows,
        MAX_TABLE_ROWS,
        160,
    );

    let mut sorted_versions = version_counts.clone();
    sorted_versions.sort_by(|a, b| a.0.cmp(&b.0));
    let version_text = sorted_versions
        .iter()
        .map(|(name, count)| format!("{name}={count}"))
        .collect::<Vec<_>>()
        .join("、");
    let pdu_text = most_common(&pdu_counts)
        .iter()
        .map(|(name, count)| format!("{name}={count}"))
        .collect::<Vec<_>>()
        .join("、");
    let mut overview_lines: Vec<String> = vec![
        format!("帧数: {}", records.len()),
        format!(
            "版本分布: {}",
            if version_text.is_empty() {
                "无"
            } else {
                &version_text
            }
        ),
        format!(
            "PDU 分布: {}",
            if pdu_text.is_empty() { "无" } else { &pdu_text }
        ),
        format!("请求-响应配对: {} 组", pairs.len()),
        format!("OID 去重数: {}", oid_counts.len()),
    ];
    if !oid_counts.is_empty() {
        let top = most_common(&oid_counts)
            .iter()
            .take(8)
            .map(|(oid, count)| format!("{oid}×{count}"))
            .collect::<Vec<_>>()
            .join("、");
        overview_lines.push(format!("高频 OID: {top}"));
    }
    ctx.report(
        &format!(
            "SNMP 流量概览: {} 帧 ({})",
            records.len(),
            if version_text.is_empty() {
                "未知版本"
            } else {
                &version_text
            }
        ),
        "good",
    );
    for line in overview_lines.iter().skip(1) {
        ctx.report(&format!("  {line}"), "info");
    }
    let mut overview_extra = std::collections::BTreeMap::new();
    overview_extra.insert("protocol".into(), "snmp".into());
    overview_extra.insert("frames".into(), records.len().to_string());
    overview_extra.insert("versions".into(), py_dict_str(&version_counts));
    overview_extra.insert("pdus".into(), py_dict_str(&pdu_counts));
    overview_extra.insert("pairs".into(), pairs.len().to_string());
    overview_extra.insert("oids".into(), oid_counts.len().to_string());
    ctx.add_finding(
        "protocol",
        &format!("SNMP 流量概览: {} 帧", records.len()),
        "",
        &overview_lines.join("\n"),
        "info",
        Some(overview_extra),
    );

    let mut communities: Vec<(String, CommunityStat)> = Vec::new();
    let mut users: Vec<(String, UserStat)> = Vec::new();
    let mut traps: Vec<((String, String, String), TrapStat)> = Vec::new();
    let mut seen_flags: HashSet<String> = HashSet::new();
    let mut oid_lines: Vec<String> = Vec::new();
    let mut logged_varbinds = 0usize;
    let mut set_findings = 0usize;
    let mut error_findings = 0usize;

    for (index, rec) in records.iter().enumerate() {
        if ctx.check_cancel().is_err() {
            return;
        }
        if index != 0 && index % 200 == 0 {
            ctx.set_progress(45 + (index as f64 / records.len() as f64 * 45.0) as i32);
        }
        let frame = rec.frame.clone();
        let pdu = rec.pdu.clone();

        if !rec.community.is_empty() {
            if let Some((_, stat)) = communities
                .iter_mut()
                .find(|(name, _)| *name == rec.community)
            {
                stat.count += 1;
                stat.versions.insert(rec.version.clone());
                stat.endpoints.insert(endpoint(rec));
                stat.public = PUBLIC_COMMUNITIES.contains(&rec.community.to_lowercase().as_str());
            } else {
                let mut versions = HashSet::new();
                versions.insert(rec.version.clone());
                let mut endpoints = HashSet::new();
                endpoints.insert(endpoint(rec));
                communities.push((
                    rec.community.clone(),
                    CommunityStat {
                        frame: frame.clone(),
                        count: 1,
                        versions,
                        endpoints,
                        public: PUBLIC_COMMUNITIES
                            .contains(&rec.community.to_lowercase().as_str()),
                    },
                ));
            }
        }

        if rec.version == "v3" || !rec.user.is_empty() {
            ctx.report(
                &format!(
                    "帧 {frame} SNMPv3 [{pdu}] 用户={} 安全级别={} {}",
                    if rec.user.is_empty() { "-" } else { &rec.user },
                    if rec.security.is_empty() { "-" } else { &rec.security },
                    endpoint(rec)
                ),
                "info",
            );
            if !rec.user.is_empty() {
                if let Some((_, stat)) = users.iter_mut().find(|(name, _)| *name == rec.user) {
                    stat.count += 1;
                    stat.levels.insert(rec.security.clone());
                    stat.auth = stat.auth || rec.v3.auth;
                    stat.priv_ = stat.priv_ || rec.v3.priv_;
                    if !rec.v3.auth_protocol.is_empty() {
                        stat.auth_protocols.insert(rec.v3.auth_protocol.clone());
                    }
                    if !rec.v3.engine_id.is_empty() {
                        stat.engine_ids.insert(rec.v3.engine_id.clone());
                    }
                    stat.endpoints.insert(endpoint(rec));
                } else {
                    let mut levels = HashSet::new();
                    levels.insert(rec.security.clone());
                    let mut auth_protocols = HashSet::new();
                    if !rec.v3.auth_protocol.is_empty() {
                        auth_protocols.insert(rec.v3.auth_protocol.clone());
                    }
                    let mut engine_ids = HashSet::new();
                    if !rec.v3.engine_id.is_empty() {
                        engine_ids.insert(rec.v3.engine_id.clone());
                    }
                    let mut endpoints = HashSet::new();
                    endpoints.insert(endpoint(rec));
                    users.push((
                        rec.user.clone(),
                        UserStat {
                            frame: frame.clone(),
                            count: 1,
                            levels,
                            auth: rec.v3.auth,
                            priv_: rec.v3.priv_,
                            auth_protocols,
                            engine_ids,
                            endpoints,
                        },
                    ));
                }
            }
            if rec.v3.encrypted {
                ctx.report(
                    &format!(
                        "帧 {frame} SNMPv3 PDU 已加密（用户={}），无法解析明文 OID",
                        if rec.user.is_empty() { "-" } else { &rec.user }
                    ),
                    "info",
                );
            }
        }

        if pdu == "set-request" {
            let oids: Vec<String> = rec.varbinds.iter().map(|item| item.oid.clone()).collect();
            let mut summary = if let Some(first) = rec.varbinds.first() {
                format!(
                    "SNMP SET 操作 {}={}",
                    first.oid,
                    if first.value.is_empty() { "-" } else { &first.value }
                )
            } else {
                "SNMP SET 操作".to_string()
            };
            if rec.varbinds.len() > 1 {
                summary.push_str(&format!(" 等 {} 个变量", rec.varbinds.len()));
            }
            let detail = format!(
                "帧 {frame} {} version={} community={} 用户={}\n变量: {}",
                endpoint(rec),
                rec.version,
                if rec.community.is_empty() { "-" } else { &rec.community },
                if rec.user.is_empty() { "-" } else { &rec.user },
                varbind_text(rec, 2000)
            );
            ctx.report(
                &format!(
                    "帧 {frame} SNMP SET 操作 [{}] {} community={} {}",
                    rec.version,
                    endpoint(rec),
                    if rec.community.is_empty() { "-" } else { &rec.community },
                    varbind_text(rec, 240)
                ),
                "warn",
            );
            if set_findings < MAX_SET_FINDINGS {
                set_findings += 1;
                let mut extra = std::collections::BTreeMap::new();
                extra.insert("protocol".into(), "snmp".into());
                extra.insert("pdu".into(), pdu.clone());
                extra.insert("community".into(), rec.community.clone());
                extra.insert("user".into(), rec.user.clone());
                extra.insert("oids".into(), oids.join(","));
                ctx.add_finding("protocol", &summary, &frame, &detail, "warn", Some(extra));
            } else if set_findings == MAX_SET_FINDINGS {
                set_findings += 1;
                ctx.report(
                    &format!("SNMP SET 操作超过 {MAX_SET_FINDINGS} 条，后续仅记录日志"),
                    "warn",
                );
            }
        }

        if TRAP_PDUS.contains(&pdu.as_str()) {
            let target = format!("{}:{}", rec.dst, rec.dport);
            ctx.report(
                &format!(
                    "帧 {frame} SNMP {pdu} {} community={} 目标={target} enterprise={} generic-trap={} specific-trap={}",
                    endpoint(rec),
                    if rec.community.is_empty() { "-" } else { &rec.community },
                    if rec.enterprise.is_empty() { "-" } else { &rec.enterprise },
                    if rec.generic_trap.is_empty() { "-" } else { &rec.generic_trap },
                    if rec.specific_trap.is_empty() { "-" } else { &rec.specific_trap }
                ),
                "info",
            );
            let key = (rec.dst.clone(), rec.dport.clone(), pdu.clone());
            let existing = traps.iter().position(|(name, _)| *name == key);
            let stat = if let Some(idx) = existing {
                &mut traps[idx].1
            } else {
                traps.push((
                    key,
                    TrapStat {
                        frame: frame.clone(),
                        count: 0,
                        sources: HashSet::new(),
                        communities: HashSet::new(),
                        enterprises: HashSet::new(),
                        generic: HashSet::new(),
                        specific: HashSet::new(),
                    },
                ));
                &mut traps.last_mut().unwrap().1
            };
            stat.count += 1;
            if !rec.src.is_empty() {
                stat.sources.insert(format!("{}:{}", rec.src, rec.sport));
            }
            if !rec.community.is_empty() {
                stat.communities.insert(rec.community.clone());
            }
            if !rec.enterprise.is_empty() {
                stat.enterprises.insert(rec.enterprise.clone());
            }
            if !rec.generic_trap.is_empty() {
                stat.generic.insert(rec.generic_trap.clone());
            }
            if !rec.specific_trap.is_empty() {
                stat.specific.insert(rec.specific_trap.clone());
            }
        }

        if !rec.error_status.is_empty()
            && rec.error_status != "0"
            && rec.error_status != "noError"
        {
            ctx.report(
                &format!(
                    "帧 {frame} SNMP 错误响应 error-status={} {}",
                    rec.error_status,
                    endpoint(rec)
                ),
                "warn",
            );
            if error_findings < MAX_ERROR_FINDINGS {
                error_findings += 1;
                let mut extra = std::collections::BTreeMap::new();
                extra.insert("protocol".into(), "snmp".into());
                extra.insert("error_status".into(), rec.error_status.clone());
                ctx.add_finding(
                    "protocol",
                    &format!("SNMP 错误响应 error-status={}", rec.error_status),
                    &frame,
                    &format!(
                        "帧 {frame} {} PDU={pdu} 请求ID={}",
                        endpoint(rec),
                        if rec.request_id.is_empty() {
                            "-"
                        } else {
                            &rec.request_id
                        }
                    ),
                    "warn",
                    Some(extra),
                );
            }
        }

        let mut candidates: Vec<(String, String, String)> = Vec::new();
        if !rec.community.is_empty() {
            candidates.push((rec.community.clone(), "community".to_string(), String::new()));
        }
        if !rec.user.is_empty() {
            candidates.push((rec.user.clone(), "SNMPv3 用户".to_string(), String::new()));
        }
        for item in &rec.varbinds {
            let mut texts: Vec<String> = vec![item.value.clone()];
            if item.type_name == "OCTET STRING" && !item.raw.is_empty() {
                if let Ok(raw) = hex::decode(&item.raw) {
                    texts.push(utf8_ignore(&raw));
                    texts.push(latin1_ignore(&raw));
                }
            }
            for text in texts {
                if !text.is_empty() {
                    candidates.push((text, format!("OID {}", item.oid), item.oid.clone()));
                }
            }
        }
        for (text, source, oid) in candidates {
            for flag in find_flags(&text) {
                if !seen_flags.insert(flag.clone()) {
                    continue;
                }
                let detail = format!(
                    "帧 {frame} SNMP {pdu} 来源: {source}\n值: {}",
                    clean_cell(&text, 600)
                );
                ctx.report(
                    &format!("帧 {frame} SNMP 发现 flag: {flag} ({source})"),
                    "good",
                );
                let mut extra = std::collections::BTreeMap::new();
                extra.insert("protocol".into(), "snmp".into());
                extra.insert("pdu".into(), pdu.clone());
                extra.insert("oid".into(), oid.clone());
                extra.insert("source".into(), source.clone());
                ctx.add_finding("flag", &flag, &frame, &detail, "good", Some(extra));
            }
        }

        for item in &rec.varbinds {
            let line = format!(
                "帧 {frame} [{pdu}] {} ({}) = {}",
                item.oid,
                if item.type_name.is_empty() {
                    "-"
                } else {
                    &item.type_name
                },
                item.value
            );
            oid_lines.push(clean_cell(&line, 1000));
            if logged_varbinds < MAX_LOGGED_VARBINDS {
                logged_varbinds += 1;
                ctx.report(
                    &format!(
                        "帧 {frame} SNMP OID {} ({}) = {}",
                        item.oid,
                        if item.type_name.is_empty() {
                            "-"
                        } else {
                            &item.type_name
                        },
                        clean_cell(&item.value, 240)
                    ),
                    "info",
                );
            }
        }
    }

    ctx.set_progress(92);

    for (community, stat) in &communities {
        let versions = {
            let joined = sorted_join(&stat.versions, "/", None);
            if joined.is_empty() {
                "未知".to_string()
            } else {
                joined
            }
        };
        let endpoints = sorted_join(&stat.endpoints, ", ", Some(8));
        let detail = format!(
            "community={community} 版本={versions} 帧数={} 首次帧={} 端点={endpoints}",
            stat.count, stat.frame
        );
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("protocol".into(), "snmp".into());
        extra.insert("community".into(), community.clone());
        extra.insert("versions".into(), versions.clone());
        extra.insert(
            "public".into(),
            if stat.public { "True" } else { "False" }.into(),
        );
        extra.insert("frames".into(), stat.count.to_string());
        extra.insert("endpoints".into(), endpoints.clone());
        if stat.public {
            ctx.report(
                &format!(
                    "SNMP 公开 community: {community} ({versions}, 共 {} 帧)",
                    stat.count
                ),
                "info",
            );
            ctx.add_finding(
                "credential",
                &format!("SNMP 公开 community {community} ({versions})"),
                &stat.frame,
                &detail,
                "info",
                Some(extra),
            );
        } else {
            ctx.report(
                &format!(
                    "SNMP community 凭据: {community} ({versions}, 共 {} 帧) {endpoints}",
                    stat.count
                ),
                "good",
            );
            ctx.add_finding(
                "credential",
                &format!("SNMP community 凭据 {community} ({versions})"),
                &stat.frame,
                &detail,
                "good",
                Some(extra),
            );
        }
    }

    for (user, stat) in &users {
        let levels = {
            let joined = sorted_join(&stat.levels, "/", None);
            if joined.is_empty() {
                "noAuthNoPriv".to_string()
            } else {
                joined
            }
        };
        let engine_ids = sorted_join(&stat.engine_ids, ", ", Some(4));
        let protocols = {
            let joined = sorted_join(&stat.auth_protocols, ", ", None);
            if joined.is_empty() {
                "-".to_string()
            } else {
                joined
            }
        };
        let endpoints = sorted_join(&stat.endpoints, ", ", Some(8));
        let level = if stat.auth || stat.priv_ { "good" } else { "info" };
        let detail = format!(
            "用户={user} 安全级别={levels} 认证协议={protocols} EngineID={} 帧数={} 首次帧={} 端点={endpoints}",
            if engine_ids.is_empty() { "-" } else { &engine_ids },
            stat.count,
            stat.frame
        );
        ctx.report(
            &format!(
                "SNMPv3 用户 {user} 出现 {} 次（安全级别 {levels}）",
                stat.count
            ),
            if level == "good" { "good" } else { "info" },
        );
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("protocol".into(), "snmp".into());
        extra.insert("user".into(), user.clone());
        extra.insert("security".into(), levels.clone());
        extra.insert(
            "auth".into(),
            if stat.auth { "True" } else { "False" }.into(),
        );
        extra.insert(
            "priv".into(),
            if stat.priv_ { "True" } else { "False" }.into(),
        );
        extra.insert("auth_protocol".into(), protocols);
        extra.insert("engine_id".into(), engine_ids);
        extra.insert("frames".into(), stat.count.to_string());
        extra.insert("endpoints".into(), endpoints);
        ctx.add_finding(
            "credential",
            &format!("SNMPv3 用户 {user} ({levels})"),
            &stat.frame,
            &detail,
            level,
            Some(extra),
        );
    }

    for ((dst, dport, pdu), stat) in &traps {
        let target = format!("{dst}:{dport}");
        let sources = {
            let joined = sorted_join(&stat.sources, ", ", Some(8));
            if joined.is_empty() {
                "-".to_string()
            } else {
                joined
            }
        };
        let communities_join = sorted_join(&stat.communities, ", ", None);
        let enterprises_join = sorted_join(&stat.enterprises, ", ", None);
        let generic_join = sorted_join(&stat.generic, ",", None);
        let specific_join = sorted_join(&stat.specific, ",", None);
        let detail = format!(
            "目标={target} 类型={pdu} 帧数={} 首次帧={} 来源={sources} community={} enterprise={} generic-trap={} specific-trap={}",
            stat.count,
            stat.frame,
            if communities_join.is_empty() { "-" } else { &communities_join },
            if enterprises_join.is_empty() { "-" } else { &enterprises_join },
            if generic_join.is_empty() { "-" } else { &generic_join },
            if specific_join.is_empty() { "-" } else { &specific_join }
        );
        ctx.report(
            &format!(
                "SNMP Trap 目标 {target} ({pdu}, 共 {} 帧)",
                stat.count
            ),
            "info",
        );
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("protocol".into(), "snmp".into());
        extra.insert("target".into(), target.clone());
        extra.insert("pdu".into(), pdu.clone());
        extra.insert("community".into(), sorted_join(&stat.communities, ",", None));
        extra.insert("enterprise".into(), sorted_join(&stat.enterprises, ",", None));
        extra.insert("frames".into(), stat.count.to_string());
        ctx.add_finding(
            "protocol",
            &format!("SNMP Trap 目标 {target} ({pdu})"),
            &stat.frame,
            &detail,
            "info",
            Some(extra),
        );
    }

    for pair in pairs.iter().take(MAX_LOGGED_PAIRS) {
        let request = &records[pair.request];
        let response = &records[pair.response];
        ctx.report(
            &format!(
                "SNMP 请求-响应配对: 帧 {} ({}) <-> 帧 {} ({}), 耗时 {}, 响应变量 {} 个",
                request.frame,
                request.pdu,
                response.frame,
                response.pdu,
                delta_display(&pair.delta),
                response.varbinds.len()
            ),
            "info",
        );
    }
    if pairs.len() > MAX_LOGGED_PAIRS {
        ctx.report(
            &format!(
                "仅显示前 {MAX_LOGGED_PAIRS} 组请求-响应配对（共 {} 组）",
                pairs.len()
            ),
            "warn",
        );
    }
    if !pairs.is_empty() {
        let pair_detail = pairs
            .iter()
            .take(100)
            .map(|pair| {
                let request = &records[pair.request];
                let response = &records[pair.response];
                format!(
                    "帧 {} ({}) <-> 帧 {} ({}), 耗时 {}",
                    request.frame,
                    request.pdu,
                    response.frame,
                    response.pdu,
                    delta_display(&pair.delta)
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("protocol".into(), "snmp".into());
        extra.insert("pairs".into(), pairs.len().to_string());
        ctx.add_finding(
            "protocol",
            &format!("SNMP 请求-响应配对 {} 组", pairs.len()),
            &records[pairs[0].request].frame,
            &pair_detail,
            "info",
            Some(extra),
        );
    }

    let mut summary_rows: Vec<Vec<String>> = Vec::new();
    for rec in &records {
        let pair_index = pair_by_response.get(&rec.frame).copied();
        let response_to = match pair_index {
            Some(index) => records[pairs[index].request].frame.clone(),
            None => rec.response_to.clone(),
        };
        let delta = match pair_index {
            Some(index) => pairs[index].delta.clone(),
            None => rec.tshark_delta.clone(),
        };
        let trap_target = if TRAP_PDUS.contains(&rec.pdu.as_str()) {
            format!("{}:{}", rec.dst, rec.dport)
        } else {
            String::new()
        };
        let oids = rec
            .varbinds
            .iter()
            .map(|item| item.oid.clone())
            .collect::<Vec<_>>()
            .join(",");
        summary_rows.push(vec![
            rec.frame.clone(),
            rec.time.clone(),
            rec.version.clone(),
            rec.pdu.clone(),
            rec.src.clone(),
            rec.sport.clone(),
            rec.dst.clone(),
            rec.dport.clone(),
            rec.community.clone(),
            rec.user.clone(),
            rec.security.clone(),
            rec.request_id.clone(),
            rec.error_status.clone(),
            response_to,
            delta,
            trap_target,
            rec.varbinds.len().to_string(),
            oids,
        ]);
    }
    let csv_text = write_csv(SUMMARY_COLUMNS, &summary_rows);
    let _ = ctx.write_output("snmp_summary.csv", csv_text.as_bytes());
    ctx.report(
        &format!(
            "SNMP 报文摘要 {} 行，已写入 snmp_summary.csv",
            summary_rows.len()
        ),
        "info",
    );
    if !oid_lines.is_empty() {
        let text = format!("{}\n", oid_lines.join("\n"));
        let _ = ctx.write_output("snmp_oids.txt", text.as_bytes());
        ctx.report(
            &format!(
                "SNMP OID/值明细 {} 条，已写入 snmp_oids.txt",
                oid_lines.len()
            ),
            "info",
        );
    } else {
        ctx.report("没有解析出 SNMP OID 变量（SNMPv3 PDU 可能已加密）", "info");
    }
    if !seen_flags.is_empty() {
        ctx.report(&format!("SNMP 共发现 {} 个 flag", seen_flags.len()), "good");
    }
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_oid_and_tlv() {
        let (tag, value, end) = read_tlv(&[0x06, 0x03, 0x2b, 0x06, 0x01], 0).unwrap();
        assert_eq!(tag, 0x06);
        assert_eq!(end, 5);
        assert_eq!(decode_oid(value).unwrap(), "1.3.6.1");
        assert_eq!(decode_oid(&[0x2b, 0x81, 0x04, 0x01]).unwrap(), "1.3.132.1");
        assert_eq!(decode_oid(&[0x2b, 0x82, 0x04, 0x01]).unwrap(), "1.3.260.1");
        assert!(decode_oid(&[0x2b, 0x81]).is_err());
    }

    #[test]
    fn decodes_v2c_get_response() {
        // SEQUENCE { version INTEGER 1, community OCTET STRING "public",
        //   get-response { request-id 7, error-status 0, error-index 0,
        //     varbinds { { OID 1.3.6.1.2.1.1.1.0, OCTET STRING "hello" } } } }
        let oid = [
            0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00,
        ];
        let octet = [0x04, 0x05, b'h', b'e', b'l', b'l', b'o'];
        let mut varbind = vec![0x30, (oid.len() + octet.len()) as u8];
        varbind.extend_from_slice(&oid);
        varbind.extend_from_slice(&octet);
        let mut varbinds = vec![0x30, varbind.len() as u8];
        varbinds.extend_from_slice(&varbind);
        let mut pdu_content = vec![0x02, 0x01, 0x07, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00];
        pdu_content.extend_from_slice(&varbinds);
        let mut pdu = vec![0xA2, pdu_content.len() as u8];
        pdu.extend_from_slice(&pdu_content);
        let mut body = vec![0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c'];
        body.extend_from_slice(&pdu);
        let mut packet = vec![0x30, body.len() as u8];
        packet.extend_from_slice(&body);
        let decoded = decode_snmp_message(&packet).unwrap();
        assert_eq!(decoded.version, "v2c");
        assert_eq!(decoded.community, "public");
        assert_eq!(decoded.pdu, "get-response");
        assert_eq!(decoded.request_id, "7");
        assert_eq!(decoded.varbinds.len(), 1);
        assert_eq!(decoded.varbinds[0].oid, "1.3.6.1.2.1.1.1.0");
        assert_eq!(decoded.varbinds[0].value, "hello");
        assert_eq!(decoded.varbinds[0].type_name, "OCTET STRING");
    }

    #[test]
    fn csv_escapes_special_cells() {
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("a\"b"), "\"a\"\"b\"");
        assert_eq!(csv_escape("plain"), "plain");
    }

    #[test]
    fn octets_text_uses_python_printability() {
        assert_eq!(octets_text(b"hello world"), "hello world");
        assert_eq!(octets_text(b"a\tb\r\nc"), "a\tb\r\nc");
        assert_eq!(octets_text("abc\u{00a0}def".as_bytes()), "616263c2a0646566");
        assert_eq!(octets_text("abc\u{200b}def".as_bytes()), "616263e2808b646566");
        assert_eq!(
            octets_text("abc\u{2066}def".as_bytes()),
            hex::encode("abc\u{2066}def")
        );
        assert_eq!(octets_text(&[0xff]), "ff");
        assert_eq!(octets_text(b""), "");
    }

    #[test]
    fn varbind_octets_accept_python_fromhex_whitespace() {
        let mut row = Row::default();
        row.values.insert("snmp.name".into(), "1.3.6.1.2.1.1.1.0".into());
        row.values.insert("snmp.value.octets".into(), "66 6c".into());
        let varbinds = varbinds_from_fields(&row);
        assert_eq!(varbinds.len(), 1);
        assert_eq!(varbinds[0].value, "fl");

        let mut row = Row::default();
        row.values.insert("snmp.name".into(), "1.3.6.1.2.1.1.1.0".into());
        row.values.insert("snmp.value.octets".into(), "6 6".into());
        let varbinds = varbinds_from_fields(&row);
        assert_eq!(varbinds[0].value, "6 6");

        let mut row = Row::default();
        row.values.insert("udp.payload".into(), "66 6c 7a".into());
        assert_eq!(payload_bytes(&row), vec![b'f', b'l', b'z']);
        let mut row = Row::default();
        row.values.insert("udp.payload".into(), "66 6c".into());
        assert!(payload_bytes(&row).is_empty());
    }
}
