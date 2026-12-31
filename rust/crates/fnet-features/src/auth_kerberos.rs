//! Kerberos 5 message parsing, decryption and offline-cracking helpers.
//!
//! Port of ``fnet/features/kerberos.py`` and ``fnet/utils/kerberos.py``.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::sync::OnceLock;

use fnet_core::context::FeatureContext;
use regex::Regex;

use crate::common::{clean_cell, tshark_rows};
use crate::crypto_w1e::{
    aes_decrypt_block, aes_encrypt_block, hmac_md5, hmac_sha1, nt_hash, pbkdf2_hmac_sha1, rc4,
};

pub const FIELDS: &[&str] = &[
    "frame.number",
    "frame.time_epoch",
    "tcp.stream",
    "kerberos.msg_type",
    "kerberos.cname_string",
    "kerberos.realm",
    "kerberos.etype",
    "kerberos.cipher",
    "kerberos.sname_string",
    "kerberos.salt",
    "kerberos.padata_type",
    "kerberos.padata_value",
    "kerberos.error_code",
];

const IDX_FRAME: usize = 0;
const IDX_TIME: usize = 1;
const IDX_MSG_TYPE: usize = 3;
const IDX_CNAME: usize = 4;
const IDX_REALM: usize = 5;
const IDX_ETYPE: usize = 6;
const IDX_CIPHER: usize = 7;
const IDX_SNAME: usize = 8;
const IDX_SALT: usize = 9;
const IDX_PADATA_TYPE: usize = 10;
const IDX_PADATA_VALUE: usize = 11;
const IDX_ERROR: usize = 12;

pub const ETYPE_NAMES_HANDLER: &[(i64, &str)] = &[
    (1, "DES-CBC-CRC"),
    (3, "DES-CBC-MD5"),
    (17, "AES128-CTS"),
    (18, "AES256-CTS"),
    (23, "RC4-HMAC"),
    (24, "RC4-HMAC-EXP"),
];

pub const MSG_NAMES_HANDLER: &[(i64, &str)] = &[
    (10, "AS-REQ"),
    (11, "AS-REP"),
    (12, "TGS-REQ"),
    (13, "TGS-REP"),
    (30, "KRB-ERROR"),
];

pub const MSG_NAMES: &[(i64, &str)] = &[
    (10, "AS-REQ"),
    (11, "AS-REP"),
    (12, "TGS-REQ"),
    (13, "TGS-REP"),
    (14, "AP-REQ"),
    (15, "AP-REP"),
    (20, "KRB-SAFE"),
    (21, "KRB-PRIV"),
    (22, "KRB-CRED"),
    (30, "KRB-ERROR"),
];

pub const ETYPE_NAMES: &[(i64, &str)] = &[
    (1, "DES-CBC-CRC"),
    (3, "DES-CBC-MD5"),
    (16, "DES3-CBC-SHA1-KD"),
    (17, "AES128-CTS-HMAC-SHA1-96"),
    (18, "AES256-CTS-HMAC-SHA1-96"),
    (23, "RC4-HMAC"),
    (24, "RC4-HMAC-EXP"),
];

pub const PADATA_NAMES: &[(i64, &str)] = &[
    (1, "PA-TGS-REQ"),
    (2, "PA-ENC-TIMESTAMP"),
    (3, "PA-PW-SALT"),
    (11, "PA-ETYPE-INFO"),
    (12, "PA-SAM-CHALLENGE"),
    (13, "PA-SAM-RESPONSE"),
    (16, "PA-PK-AS-REQ"),
    (17, "PA-PK-AS-REP"),
    (19, "PA-ETYPE-INFO2"),
    (20, "PA-USE-SPECIFIED-KVNO"),
    (128, "PA-PAC-REQUEST"),
    (129, "PA-FOR-USER"),
    (133, "PA-FX-COOKIE"),
    (136, "PA-FX-FAST"),
    (137, "PA-FX-ERROR"),
    (138, "PA-ENCRYPTED-CHALLENGE"),
    (141, "PA-OTP-CHALLENGE"),
    (142, "PA-OTP-REQUEST"),
    (167, "PA-PAC-OPTIONS"),
];

pub const PAC_BUFFER_NAMES: &[(i64, &str)] = &[
    (1, "LOGON_INFO"),
    (2, "CREDENTIAL_INFO"),
    (3, "SERVER_CHECKSUM (old)"),
    (6, "SERVER_CHECKSUM"),
    (7, "PRIVSVR_CHECKSUM"),
    (10, "CLIENT_INFO"),
    (11, "S4U_DELEGATION_INFO"),
    (12, "UPN_DNS_INFO"),
    (13, "PAC_ATTRIBUTES_INFO"),
    (14, "PAC_REQUESTOR"),
    (17, "PAC_DEVICE_INFO"),
];

pub fn lookup(table: &[(i64, &'static str)], key: i64) -> Option<&'static str> {
    table
        .iter()
        .find(|(item, _)| *item == key)
        .map(|(_, name)| *name)
}

fn reply_usage(msg_type: i64) -> &'static [i64] {
    match msg_type {
        11 => &[3],
        13 => &[8, 9],
        10 => &[1],
        _ => &[],
    }
}

fn hashcat_modes_for(msg_type: i64, etype: i64) -> Vec<i64> {
    match (msg_type, etype) {
        (11, 23) => vec![18200],
        (13, 23) => vec![13100],
        (11, 17) => vec![19800],
        (11, 18) => vec![19900],
        (13, 17) => vec![19600],
        (13, 18) => vec![19700],
        _ => Vec::new(),
    }
}

fn split_elements(value: &str) -> Vec<&str> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"[,\s]+").unwrap());
    re.split(value)
        .filter(|item| !item.is_empty())
        .collect()
}

fn first_element(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"[,\s]+").unwrap());
    re.split(value).next().unwrap_or("").to_string()
}

fn int_values(value: &str) -> Vec<i64> {
    let mut out = Vec::new();
    for item in split_elements(value) {
        if let Ok(parsed) = item.parse::<i64>() {
            out.push(parsed);
        }
    }
    out
}

fn clean_hex(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_ascii_hexdigit())
        .collect()
}

fn parse_int_or(value: &str, fallback: i64) -> i64 {
    let text = value.trim();
    if text.is_empty() {
        return fallback;
    }
    text.parse::<i64>().unwrap_or(fallback)
}

// ---------------------------------------------------------------------------
// DER parser
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerError(pub String);

fn read_tlv(data: &[u8], offset: usize) -> Result<(u8, Vec<u8>, usize), DerError> {
    if offset >= data.len() {
        return Err(DerError("truncated tag".into()));
    }
    let tag = data[offset];
    let mut cursor = offset + 1;
    if tag & 0x1F == 0x1F {
        return Err(DerError("unsupported high tag number".into()));
    }
    if cursor >= data.len() {
        return Err(DerError("truncated length".into()));
    }
    let first = data[cursor];
    cursor += 1;
    let length: usize;
    if first < 0x80 {
        length = first as usize;
    } else if first == 0x80 {
        return Err(DerError("indefinite length is not supported".into()));
    } else {
        let count = (first & 0x7F) as usize;
        if count > 4 || cursor + count > data.len() {
            return Err(DerError("invalid length".into()));
        }
        let mut value = 0usize;
        for byte in &data[cursor..cursor + count] {
            value = (value << 8) | *byte as usize;
        }
        length = value;
        cursor += count;
    }
    if length > 16 * 1024 * 1024 || cursor + length > data.len() {
        return Err(DerError("truncated value".into()));
    }
    Ok((tag, data[cursor..cursor + length].to_vec(), cursor + length))
}

fn children(data: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, DerError> {
    let mut items = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let (tag, value, next) = read_tlv(data, offset)?;
        items.push((tag, value));
        offset = next;
    }
    Ok(items)
}

fn find_context(items: &[(u8, Vec<u8>)], number: u8) -> Option<Vec<u8>> {
    for (tag, value) in items {
        if tag & 0xC0 == 0x80 && tag & 0x1F == number {
            return Some(value.clone());
        }
    }
    None
}

fn unwrap_tag(value: &[u8], tags: &[u8]) -> Vec<u8> {
    if value.is_empty() {
        return Vec::new();
    }
    if let Ok((tag, inner, end)) = read_tlv(value, 0) {
        if end == value.len() && tags.contains(&tag) {
            return inner;
        }
    }
    value.to_vec()
}

fn int_value(value: Option<&[u8]>) -> Option<i64> {
    let value = value?;
    if value.is_empty() {
        return None;
    }
    let mut data = value.to_vec();
    if let Ok((tag, inner, end)) = read_tlv(&data, 0) {
        if end == data.len() && tag == 0x02 {
            data = inner;
        }
    }
    if data.is_empty() {
        return None;
    }
    Some(bytes_to_signed_be(&data))
}

fn bytes_to_signed_be(data: &[u8]) -> i64 {
    if data.is_empty() {
        return 0;
    }
    let negative = data[0] & 0x80 != 0;
    let mut value: i128 = if negative { -1 } else { 0 };
    for byte in data {
        value = (value << 8) | *byte as i128;
    }
    value as i64
}

fn str_value(value: Option<&[u8]>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    if value.is_empty() {
        return String::new();
    }
    let inner = unwrap_tag(value, &[0x0C, 0x13, 0x16, 0x1B]);
    String::from_utf8_lossy(&inner).to_string()
}

fn octets_value(value: Option<&[u8]>) -> Vec<u8> {
    let Some(value) = value else {
        return Vec::new();
    };
    if value.is_empty() {
        return Vec::new();
    }
    unwrap_tag(value, &[0x04])
}

fn seq_children(value: Option<&[u8]>) -> Vec<(u8, Vec<u8>)> {
    let Some(value) = value else {
        return Vec::new();
    };
    if value.is_empty() {
        return Vec::new();
    }
    let mut data: Vec<u8> = value.to_vec();
    for _ in 0..4 {
        let Ok((tag, inner, end)) = read_tlv(&data, 0) else {
            break;
        };
        if end != data.len() {
            break;
        }
        if tag == 0x30 || tag == 0x31 {
            return children(&inner).unwrap_or_default();
        }
        if tag & 0x20 != 0 && matches!(tag & 0xC0, 0x40 | 0x80) {
            data = inner;
            continue;
        }
        break;
    }
    children(&data).unwrap_or_default()
}

fn principal(value: Option<&[u8]>) -> String {
    let mut parts = Vec::new();
    for (tag, item) in seq_children(value) {
        if tag & 0xC0 == 0x80 && tag & 0x1F == 1 {
            for (_str_tag, raw) in seq_children(Some(&item)) {
                let text = String::from_utf8_lossy(&raw).to_string();
                if !text.is_empty() {
                    parts.push(text);
                }
            }
        }
    }
    parts.join("/")
}

fn padata(value: Option<&[u8]>) -> Vec<PadataEntry> {
    let mut entries = Vec::new();
    for (tag, item) in seq_children(value) {
        if tag != 0x30 {
            continue;
        }
        let mut entry_type: Option<i64> = None;
        let mut entry_value: Vec<u8> = Vec::new();
        for (field_tag, field_value) in children(&item).unwrap_or_default() {
            let number = if field_tag & 0xC0 == 0x80 {
                Some(field_tag & 0x1F)
            } else {
                None
            };
            if number == Some(1) {
                entry_type = int_value(Some(&field_value));
            } else if number == Some(2) {
                entry_value = octets_value(Some(&field_value));
            } else if field_tag == 0x02 && entry_type.is_none() {
                entry_type = int_value(Some(&field_value));
            } else if field_tag == 0x04 && entry_value.is_empty() {
                entry_value = field_value;
            }
        }
        if let Some(kind) = entry_type {
            entries.push(PadataEntry {
                kind,
                name: lookup(PADATA_NAMES, kind)
                    .map(|name| name.to_string())
                    .unwrap_or_else(|| kind.to_string()),
                value: entry_value,
            });
        }
    }
    entries
}

#[derive(Debug, Clone, Default)]
pub struct PadataEntry {
    pub kind: i64,
    pub name: String,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct EncryptedPart {
    pub etype: Option<i64>,
    pub kvno: Option<i64>,
    pub cipher: Vec<u8>,
}

fn encrypted_part(value: Option<&[u8]>) -> Option<EncryptedPart> {
    let value = value?;
    if value.is_empty() {
        return None;
    }
    let items = seq_children(Some(value));
    if items.is_empty() {
        return None;
    }
    let etype = int_value(find_context(&items, 0).as_deref());
    let cipher = octets_value(find_context(&items, 2).as_deref());
    if etype.is_none() || cipher.is_empty() {
        return None;
    }
    let kvno = int_value(find_context(&items, 1).as_deref());
    Some(EncryptedPart {
        etype,
        kvno,
        cipher,
    })
}

pub fn parse_encrypted_part(data: &[u8]) -> Option<EncryptedPart> {
    let items = seq_children(Some(data));
    if items.is_empty() {
        return None;
    }
    let etype = int_value(find_context(&items, 0).as_deref());
    let cipher = octets_value(find_context(&items, 2).as_deref());
    if etype.is_none() || cipher.is_empty() {
        return None;
    }
    Some(EncryptedPart {
        etype,
        kvno: int_value(find_context(&items, 1).as_deref()),
        cipher,
    })
}

fn ticket(value: Option<&[u8]>) -> Option<TicketInfo> {
    let items = seq_children(value);
    if items.is_empty() {
        return None;
    }
    Some(TicketInfo {
        realm: str_value(find_context(&items, 1).as_deref()),
        sname: principal(find_context(&items, 2).as_deref()),
        enc_part: encrypted_part(find_context(&items, 3).as_deref()),
    })
}

#[derive(Debug, Clone, Default)]
pub struct TicketInfo {
    pub realm: String,
    pub sname: String,
    pub enc_part: Option<EncryptedPart>,
}

#[derive(Debug, Clone, Default)]
pub struct KdcMessage {
    pub pvno: Option<i64>,
    pub msg_type: i64,
    pub cname: String,
    pub realm: String,
    pub sname: String,
    pub etypes: Vec<i64>,
    pub padata: Vec<PadataEntry>,
    pub enc_part: Option<EncryptedPart>,
    pub ticket: Option<TicketInfo>,
    pub error: Option<i64>,
    pub error_text: String,
    pub e_data: Vec<u8>,
}

fn parse_kdc_rep(data: &[u8], app_tag: u8, msg_type: i64) -> Option<KdcMessage> {
    let (tag, outer, _end) = read_tlv(data, 0).ok()?;
    if tag != app_tag {
        return None;
    }
    let items = seq_children(Some(&outer));
    if items.is_empty() {
        return None;
    }
    let parsed_type = int_value(find_context(&items, 1).as_deref());
    if parsed_type.is_some() && parsed_type != Some(msg_type) {
        return None;
    }
    let ticket_info = ticket(find_context(&items, 5).as_deref());
    let enc_part = encrypted_part(find_context(&items, 6).as_deref());
    let etypes = enc_part
        .as_ref()
        .and_then(|part| part.etype)
        .map(|etype| vec![etype])
        .unwrap_or_default();
    Some(KdcMessage {
        pvno: int_value(find_context(&items, 0).as_deref()),
        msg_type,
        cname: principal(find_context(&items, 4).as_deref()),
        realm: str_value(find_context(&items, 3).as_deref()),
        sname: ticket_info
            .as_ref()
            .map(|info| info.sname.clone())
            .unwrap_or_default(),
        etypes,
        padata: padata(find_context(&items, 2).as_deref()),
        enc_part,
        ticket: ticket_info,
        error: None,
        error_text: String::new(),
        e_data: Vec::new(),
    })
}

pub fn parse_as_rep(data: &[u8]) -> Option<KdcMessage> {
    parse_kdc_rep(data, 0x6B, 11)
}

pub fn parse_tgs_rep(data: &[u8]) -> Option<KdcMessage> {
    parse_kdc_rep(data, 0x6D, 13)
}

fn parse_kdc_req(data: &[u8], app_tag: u8, msg_type: i64) -> Option<KdcMessage> {
    let (tag, outer, _end) = read_tlv(data, 0).ok()?;
    if tag != app_tag {
        return None;
    }
    let items = seq_children(Some(&outer));
    if items.is_empty() {
        return None;
    }
    let parsed_type = int_value(find_context(&items, 2).as_deref());
    if parsed_type.is_some() && parsed_type != Some(msg_type) {
        return None;
    }
    let body = seq_children(find_context(&items, 4).as_deref());
    let mut etypes = Vec::new();
    for (_item_tag, item) in seq_children(find_context(&body, 8).as_deref()) {
        if let Some(value) = int_value(Some(&item)) {
            etypes.push(value);
        }
    }
    let padata_entries = padata(find_context(&items, 3).as_deref());
    let mut enc_part = None;
    for entry in &padata_entries {
        if entry.kind == 2 {
            enc_part = parse_encrypted_part(&entry.value);
            break;
        }
    }
    Some(KdcMessage {
        pvno: int_value(find_context(&items, 1).as_deref()),
        msg_type,
        cname: principal(find_context(&body, 1).as_deref()),
        realm: str_value(find_context(&body, 2).as_deref()),
        sname: principal(find_context(&body, 3).as_deref()),
        etypes,
        padata: padata_entries,
        enc_part,
        ticket: None,
        error: None,
        error_text: String::new(),
        e_data: Vec::new(),
    })
}

pub fn parse_as_req(data: &[u8]) -> Option<KdcMessage> {
    parse_kdc_req(data, 0x6A, 10)
}

pub fn parse_tgs_req(data: &[u8]) -> Option<KdcMessage> {
    parse_kdc_req(data, 0x6C, 12)
}

pub fn parse_krb_error(data: &[u8]) -> Option<KdcMessage> {
    let (tag, outer, _end) = read_tlv(data, 0).ok()?;
    if tag != 0x7E {
        return None;
    }
    let items = seq_children(Some(&outer));
    if items.is_empty() {
        return None;
    }
    let msg_type = int_value(find_context(&items, 1).as_deref()).unwrap_or(30);
    Some(KdcMessage {
        pvno: int_value(find_context(&items, 0).as_deref()),
        msg_type,
        cname: principal(find_context(&items, 8).as_deref()),
        realm: str_value(find_context(&items, 9).as_deref()),
        sname: principal(find_context(&items, 10).as_deref()),
        etypes: Vec::new(),
        padata: Vec::new(),
        enc_part: None,
        ticket: None,
        error: int_value(find_context(&items, 6).as_deref()),
        error_text: str_value(find_context(&items, 11).as_deref()),
        e_data: octets_value(find_context(&items, 12).as_deref()),
    })
}

// ---------------------------------------------------------------------------
// AES-CBC-CS3 (RFC 3962), key derivation and HMAC-SHA1-96
// ---------------------------------------------------------------------------
fn xor_vec(left: &[u8], right: &[u8]) -> Vec<u8> {
    left.iter()
        .zip(right.iter())
        .map(|(a, b)| a ^ b)
        .collect()
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

fn rotate_right_block(block: &[u8], bits: usize) -> Vec<u8> {
    let len = block.len();
    if len == 0 {
        return Vec::new();
    }
    let nbytes = (bits / 8) % len;
    let remain = bits % 8;
    if remain == 0 {
        return (0..len)
            .map(|i| block[(i + len - nbytes) % len])
            .collect();
    }
    (0..len)
        .map(|i| {
            let cur = block[(i + len - nbytes) % len];
            let prev = block[(i + len - nbytes + len - 1) % len];
            (cur >> remain) | ((prev << (8 - remain)) & 0xFF)
        })
        .collect()
}

fn add_ones_complement(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut values: Vec<u16> = left
        .iter()
        .zip(right.iter())
        .map(|(a, b)| *a as u16 + *b as u16)
        .collect();
    while values.iter().any(|value| *value > 0xFF) {
        let count = values.len();
        let previous = values.clone();
        for index in 0..count {
            let carry = previous[(index + count - 1) % count] >> 8;
            values[index] = carry + (previous[index] & 0xFF);
        }
    }
    values.into_iter().map(|value| value as u8).collect()
}

fn nfold(data: &[u8], size: usize) -> Vec<u8> {
    if data.is_empty() || size == 0 {
        return Vec::new();
    }
    let length = data.len();
    let lcm = size * length / gcd(size, length);
    let mut big = Vec::new();
    for i in 0..(lcm / length) {
        big.extend_from_slice(&rotate_right_block(data, 13 * i));
    }
    let chunks: Vec<&[u8]> = big.chunks(size).collect();
    let mut result = chunks[0].to_vec();
    for chunk in chunks.iter().skip(1) {
        result = add_ones_complement(&result, chunk);
    }
    result
}

pub fn aes_cts_encrypt(plaintext: &[u8], key: &[u8], iv: Option<&[u8]>) -> Vec<u8> {
    let block_size = 16usize;
    if plaintext.is_empty() {
        return Vec::new();
    }
    let mut iv_block = [0u8; 16];
    if let Some(iv) = iv {
        let len = iv.len().min(16);
        iv_block[..len].copy_from_slice(&iv[..len]);
    }
    if plaintext.len() <= block_size {
        let mut block = [0u8; 16];
        block[..plaintext.len()].copy_from_slice(plaintext);
        let xored = xor_vec(&block, &iv_block);
        return aes_encrypt_block(&xored, key);
    }
    let blocks: Vec<&[u8]> = plaintext.chunks(block_size).collect();
    let full = &blocks[..blocks.len() - 1];
    let last = blocks[blocks.len() - 1];
    let mut cipher_blocks: Vec<Vec<u8>> = Vec::new();
    let mut previous = iv_block.to_vec();
    for block in full {
        let xored = xor_vec(block, &previous);
        previous = aes_encrypt_block(&xored, key);
        cipher_blocks.push(previous.clone());
    }
    let remainder = last.len();
    if remainder == block_size {
        let xored = xor_vec(last, &previous);
        previous = aes_encrypt_block(&xored, key);
        cipher_blocks.push(previous);
        let len = cipher_blocks.len();
        cipher_blocks.swap(len - 2, len - 1);
        return cipher_blocks.concat();
    }
    let mut padded = [0u8; 16];
    padded[..last.len()].copy_from_slice(last);
    let xored = xor_vec(&padded, &previous);
    let final_block = aes_encrypt_block(&xored, key);
    let mut out = Vec::new();
    for block in &cipher_blocks[..cipher_blocks.len() - 1] {
        out.extend_from_slice(block);
    }
    out.extend_from_slice(&final_block);
    out.extend_from_slice(&cipher_blocks[cipher_blocks.len() - 1][..remainder]);
    out
}

pub fn aes_cts_decrypt(ciphertext: &[u8], key: &[u8], iv: Option<&[u8]>) -> Vec<u8> {
    let block_size = 16usize;
    if ciphertext.is_empty() {
        return Vec::new();
    }
    let mut iv_block = [0u8; 16];
    if let Some(iv) = iv {
        let len = iv.len().min(16);
        iv_block[..len].copy_from_slice(&iv[..len]);
    }
    if ciphertext.len() <= block_size {
        let mut padded = [0u8; 16];
        padded[..ciphertext.len()].copy_from_slice(ciphertext);
        let decrypted = aes_decrypt_block(&padded, key);
        let xored = xor_vec(&decrypted, &iv_block);
        return xored[..ciphertext.len().min(xored.len())].to_vec();
    }
    let full = ciphertext.len() / block_size;
    let remainder = ciphertext.len() % block_size;
    if remainder == 0 {
        let mut blocks: Vec<Vec<u8>> = ciphertext
            .chunks(block_size)
            .map(|chunk| chunk.to_vec())
            .collect();
        if blocks.len() == 1 {
            let decrypted = aes_decrypt_block(&blocks[0], key);
            return xor_vec(&decrypted, &iv_block);
        }
        let len = blocks.len();
        blocks.swap(len - 2, len - 1);
        let mut out = Vec::new();
        let mut previous = iv_block.to_vec();
        for block in &blocks {
            let decrypted = aes_decrypt_block(block, key);
            out.extend_from_slice(&xor_vec(&decrypted, &previous));
            previous = block.clone();
        }
        return out;
    }
    let head = &ciphertext[..(full - 1) * block_size];
    let cn = &ciphertext[(full - 1) * block_size..full * block_size];
    let stolen = &ciphertext[full * block_size..];
    let decrypted_cn = aes_decrypt_block(cn, key);
    let mut previous_cipher = stolen.to_vec();
    previous_cipher.extend_from_slice(&decrypted_cn[remainder..]);
    let mut out = Vec::new();
    let mut previous = iv_block.to_vec();
    for pos in (0..head.len()).step_by(block_size) {
        let block = &head[pos..pos + block_size];
        let decrypted = aes_decrypt_block(block, key);
        out.extend_from_slice(&xor_vec(&decrypted, &previous));
        previous = block.to_vec();
    }
    let decrypted_prev = aes_decrypt_block(&previous_cipher, key);
    out.extend_from_slice(&xor_vec(&decrypted_prev, &previous));
    out.extend_from_slice(&xor_vec(&decrypted_cn[..remainder], stolen));
    out
}

pub fn derive_key_constant(key: &[u8], constant: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return Vec::new();
    }
    let mut block = nfold(constant, 16);
    let mut seed = Vec::new();
    while seed.len() < key.len() {
        block = aes_cts_encrypt(&block, key, None);
        seed.extend_from_slice(&block);
    }
    seed.truncate(key.len());
    seed
}

pub fn derive_random(key: &[u8], usage: i64, marker: u8) -> Vec<u8> {
    let mut constant = ((usage as u32).to_be_bytes()).to_vec();
    constant.push(marker);
    derive_key_constant(key, &constant)
}

pub fn aes_hmac_sha1_encrypt(
    key: &[u8],
    usage: i64,
    plaintext: &[u8],
    confounder: Option<&[u8]>,
) -> Vec<u8> {
    let ke = derive_random(key, usage, 0xAA);
    let ki = derive_random(key, usage, 0x55);
    let mut conf = [0u8; 16];
    if let Some(value) = confounder {
        let len = value.len().min(16);
        conf[..len].copy_from_slice(&value[..len]);
    }
    let mut basic = conf.to_vec();
    basic.extend_from_slice(plaintext);
    let mut mac = hmac_sha1(&ki, &basic);
    mac.truncate(12);
    let mut out = aes_cts_encrypt(&basic, &ke, None);
    out.extend_from_slice(&mac);
    out
}

pub fn aes_hmac_sha1_decrypt(key: &[u8], usage: i64, cipher: &[u8]) -> (Vec<u8>, bool) {
    if cipher.len() < 28 {
        return (Vec::new(), false);
    }
    let basic_cipher = &cipher[..cipher.len() - 12];
    let mac = &cipher[cipher.len() - 12..];
    let ke = derive_random(key, usage, 0xAA);
    let ki = derive_random(key, usage, 0x55);
    let basic = aes_cts_decrypt(basic_cipher, &ke, None);
    let mut expected = hmac_sha1(&ki, &basic);
    expected.truncate(12);
    let plaintext = if basic.len() >= 16 {
        basic[16..].to_vec()
    } else {
        Vec::new()
    };
    (plaintext, expected == mac)
}

// ---------------------------------------------------------------------------
// RC4-HMAC (RFC 4757)
// ---------------------------------------------------------------------------
fn rc4_usage(usage: i64) -> i64 {
    match usage {
        3 => 8,
        23 => 13,
        other => other,
    }
}

fn rc4_checksum(key: &[u8], usage: i64, data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let k1 = hmac_md5(key, &(usage as u32).to_le_bytes());
    let checksum = hmac_md5(&k1, data);
    let k3 = hmac_md5(&k1, &checksum);
    (checksum, k3)
}

pub fn rc4_hmac_encrypt(
    key: &[u8],
    usage: i64,
    plaintext: &[u8],
    confounder: Option<&[u8]>,
) -> Vec<u8> {
    let mut conf = [0u8; 8];
    if let Some(value) = confounder {
        let len = value.len().min(8);
        conf[..len].copy_from_slice(&value[..len]);
    }
    let mut data = conf.to_vec();
    data.extend_from_slice(plaintext);
    let (checksum, k3) = rc4_checksum(key, rc4_usage(usage), &data);
    let mut out = checksum;
    out.extend_from_slice(&rc4(&k3, &data));
    out
}

fn rc4_hmac_decrypt_with(
    key: &[u8],
    usage: i64,
    checksum: &[u8],
    body: &[u8],
) -> (Vec<u8>, bool) {
    let k1 = hmac_md5(key, &(usage as u32).to_le_bytes());
    let k3 = hmac_md5(&k1, checksum);
    let data = rc4(&k3, body);
    let expected = hmac_md5(&k1, &data);
    let plaintext = if data.len() >= 8 {
        data[8..].to_vec()
    } else {
        Vec::new()
    };
    (plaintext, expected == checksum)
}

pub fn rc4_hmac_decrypt(key: &[u8], usage: i64, cipher: &[u8]) -> (Vec<u8>, bool) {
    if cipher.len() < 24 {
        return (Vec::new(), false);
    }
    let checksum = &cipher[..16];
    let body = &cipher[16..];
    let (plaintext, valid) = rc4_hmac_decrypt_with(key, rc4_usage(usage), checksum, body);
    if !valid && usage == 9 {
        return rc4_hmac_decrypt_with(key, 8, checksum, body);
    }
    (plaintext, valid)
}

// ---------------------------------------------------------------------------
// Password-to-key helpers
// ---------------------------------------------------------------------------
pub fn derive_key(password: &str, salt: &str, etype: i64, iterations: u32) -> Option<Vec<u8>> {
    if etype == 23 || etype == 24 {
        return Some(nt_hash(password).to_vec());
    }
    if etype == 17 || etype == 18 {
        let length = if etype == 17 { 16 } else { 32 };
        return Some(pbkdf2_hmac_sha1(
            password.as_bytes(),
            salt.as_bytes(),
            iterations,
            length,
        ));
    }
    None
}

pub fn string_to_key(password: &str, salt: &str, etype: i64, iterations: u32) -> Option<Vec<u8>> {
    let seed = derive_key(password, salt, etype, iterations)?;
    if etype == 23 || etype == 24 {
        return Some(seed);
    }
    Some(derive_key_constant(&seed, b"kerberos"))
}

pub fn password_salt(realm: &str, principal: &str) -> String {
    format!("{}{}", realm.to_uppercase(), principal)
}

#[derive(Debug, Clone, Default)]
pub struct DecryptResult {
    pub ok: bool,
    pub checksum_ok: bool,
    pub plaintext: Vec<u8>,
    pub etype: Option<i64>,
    pub usage: i64,
    pub error: String,
}

pub fn encrypt_encrypted_part(
    etype: i64,
    key: &[u8],
    usage: i64,
    plaintext: &[u8],
    confounder: Option<&[u8]>,
) -> Option<EncryptedPart> {
    let cipher = match etype {
        23 | 24 => rc4_hmac_encrypt(key, usage, plaintext, confounder),
        17 | 18 => aes_hmac_sha1_encrypt(key, usage, plaintext, confounder),
        _ => return None,
    };
    Some(EncryptedPart {
        etype: Some(etype),
        kvno: Some(0),
        cipher,
    })
}

pub fn decrypt_encrypted_part(etype: Option<i64>, cipher: &[u8], key: &[u8], usage: i64) -> DecryptResult {
    let mut result = DecryptResult {
        etype,
        usage,
        ..Default::default()
    };
    let Some(etype) = etype else {
        result.error = "missing etype or cipher".into();
        return result;
    };
    if cipher.is_empty() {
        result.error = "missing etype or cipher".into();
        return result;
    }
    let (plaintext, valid) = match etype {
        23 | 24 => rc4_hmac_decrypt(key, usage, cipher),
        17 | 18 => aes_hmac_sha1_decrypt(key, usage, cipher),
        other => {
            result.error = format!("unsupported etype {other}");
            return result;
        }
    };
    result.plaintext = plaintext;
    result.checksum_ok = valid;
    result.ok = valid;
    if !valid {
        result.error = "checksum mismatch".into();
    }
    result
}

// ---------------------------------------------------------------------------
// MIT keytab files
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct KeytabEntry {
    pub realm: String,
    pub components: Vec<String>,
    pub principal: String,
    pub name_type: u32,
    pub timestamp: u32,
    pub kvno: u32,
    pub etype: u16,
    pub key: Vec<u8>,
}

fn counted_octet_string(data: &[u8], offset: usize) -> Option<(Vec<u8>, usize)> {
    if offset + 2 > data.len() {
        return None;
    }
    let length = u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
    let start = offset + 2;
    if start + length > data.len() {
        return None;
    }
    Some((data[start..start + length].to_vec(), start + length))
}

fn parse_keytab_entry(blob: &[u8]) -> Option<KeytabEntry> {
    if blob.len() < 2 {
        return None;
    }
    let count = u16::from_be_bytes([blob[0], blob[1]]) as usize;
    let mut offset = 2usize;
    let (realm, next) = counted_octet_string(blob, offset)?;
    offset = next;
    let mut components = Vec::new();
    for _ in 0..count {
        let (raw, next) = counted_octet_string(blob, offset)?;
        offset = next;
        components.push(String::from_utf8_lossy(&raw).to_string());
    }
    if offset + 8 > blob.len() {
        return None;
    }
    let name_type = u32::from_be_bytes([blob[offset], blob[offset + 1], blob[offset + 2], blob[offset + 3]]);
    let timestamp = u32::from_be_bytes([blob[offset + 4], blob[offset + 5], blob[offset + 6], blob[offset + 7]]);
    offset += 8;
    if offset >= blob.len() {
        return None;
    }
    let kvno8 = blob[offset];
    offset += 1;
    if offset + 4 > blob.len() {
        return None;
    }
    let etype = u16::from_be_bytes([blob[offset], blob[offset + 1]]);
    let key_len = u16::from_be_bytes([blob[offset + 2], blob[offset + 3]]) as usize;
    offset += 4;
    if offset + key_len > blob.len() {
        return None;
    }
    let key = blob[offset..offset + key_len].to_vec();
    offset += key_len;
    let kvno32 = if offset + 4 <= blob.len() {
        u32::from_be_bytes([blob[offset], blob[offset + 1], blob[offset + 2], blob[offset + 3]])
    } else {
        0
    };
    let mut principal = components.join("/");
    let realm_text = String::from_utf8_lossy(&realm).to_string();
    if !realm_text.is_empty() {
        principal = format!("{principal}@{realm_text}");
    }
    Some(KeytabEntry {
        realm: realm_text,
        components,
        principal,
        name_type,
        timestamp,
        kvno: if kvno32 != 0 { kvno32 } else { kvno8 as u32 },
        etype,
        key,
    })
}

pub fn parse_keytab(data: &[u8]) -> Vec<KeytabEntry> {
    let mut entries = Vec::new();
    if data.len() < 2 {
        return entries;
    }
    let mut offset = 2usize;
    while offset <= data.len().saturating_sub(4) {
        let size = i32::from_be_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
        offset += 4;
        if size < 0 {
            offset = offset.saturating_add(size.unsigned_abs() as usize);
            continue;
        }
        if size == 0 {
            continue;
        }
        let end = offset.saturating_add(size as usize);
        if end > data.len() {
            break;
        }
        if let Some(entry) = parse_keytab_entry(&data[offset..end]) {
            entries.push(entry);
        }
        offset = end;
    }
    entries
}

pub type KeytabMap = Vec<(String, BTreeMap<i64, Vec<u8>>)>;

pub fn keytab_keys(data: &[u8]) -> KeytabMap {
    let mut keys: KeytabMap = Vec::new();
    for entry in parse_keytab(data) {
        if let Some((_, map)) = keys.iter_mut().find(|(name, _)| *name == entry.principal) {
            map.insert(entry.etype as i64, entry.key);
        } else {
            let mut map = BTreeMap::new();
            map.insert(entry.etype as i64, entry.key);
            keys.push((entry.principal, map));
        }
    }
    keys
}

// ---------------------------------------------------------------------------
// Privilege Attribute Certificate (PAC)
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct PacBuffer {
    pub kind: i64,
    pub name: String,
    pub length: usize,
    pub offset: usize,
}

fn pac_buffers(data: &[u8]) -> Vec<PacBuffer> {
    if data.len() < 8 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if count == 0 || count > 128 || 8 + count * 12 > data.len() {
        return Vec::new();
    }
    let mut raw = Vec::with_capacity(count);
    for index in 0..count {
        let base = 8 + 12 * index;
        let buffer_type = u32::from_le_bytes([
            data[base],
            data[base + 1],
            data[base + 2],
            data[base + 3],
        ]) as i64;
        let first = u32::from_le_bytes([
            data[base + 4],
            data[base + 5],
            data[base + 6],
            data[base + 7],
        ]) as usize;
        let second = u32::from_le_bytes([
            data[base + 8],
            data[base + 9],
            data[base + 10],
            data[base + 11],
        ]) as usize;
        raw.push((buffer_type, first, second));
    }
    for length_first in [true, false] {
        let mut buffers = Vec::new();
        let mut ok = true;
        for (buffer_type, first, second) in &raw {
            let (length, offset) = if length_first {
                (*first, *second)
            } else {
                (*second, *first)
            };
            if offset.saturating_add(length) > data.len() {
                ok = false;
                break;
            }
            buffers.push(PacBuffer {
                kind: *buffer_type,
                name: lookup(PAC_BUFFER_NAMES, *buffer_type)
                    .map(|name| name.to_string())
                    .unwrap_or_else(|| buffer_type.to_string()),
                length,
                offset,
            });
        }
        if ok {
            return buffers;
        }
    }
    Vec::new()
}

fn is_printable_char(ch: char) -> bool {
    crate::pyutil::is_printable_char(ch)
}

fn plausible_unicode(raw: &[u8]) -> String {
    if raw.len() < 2 || raw.len() % 2 != 0 {
        return String::new();
    }
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let mut text = String::new();
    for item in char::decode_utf16(units) {
        match item {
            Ok(ch) => text.push(ch),
            Err(_) => return String::new(),
        }
    }
    let text = text.trim_end_matches('\0').to_string();
    if text.is_empty() || text.contains('\0') {
        return String::new();
    }
    let printable = text
        .chars()
        .filter(|ch| is_printable_char(*ch) || matches!(ch, '\t' | '\r' | '\n'))
        .count();
    if printable as f64 / (text.chars().count() as f64) < 0.9 {
        return String::new();
    }
    text
}

fn read_unicode_field(blob: &[u8], struct_offset: usize, pac_data: &[u8], blob_offset: usize) -> String {
    if struct_offset + 8 > blob.len() {
        return String::new();
    }
    let mut length = u16::from_le_bytes([blob[struct_offset], blob[struct_offset + 1]]) as usize;
    let pointer = u32::from_le_bytes([
        blob[struct_offset + 4],
        blob[struct_offset + 5],
        blob[struct_offset + 6],
        blob[struct_offset + 7],
    ]) as usize;
    length = length.min(4096);
    if length < 2 {
        return String::new();
    }
    if length % 2 == 1 {
        length -= 1;
    }
    let candidates: [(Option<&[u8]>, usize); 4] = [
        (Some(pac_data), pointer),
        (Some(pac_data), pointer.saturating_add(blob_offset)),
        (Some(pac_data), pointer.saturating_add(8)),
        (Some(blob), pointer),
    ];
    for (container, start) in candidates {
        let Some(container) = container else {
            continue;
        };
        if start + length > container.len() {
            continue;
        }
        let text = plausible_unicode(&container[start..start + length]);
        if !text.is_empty() {
            return text;
        }
    }
    String::new()
}

fn parse_sid(data: &[u8], offset: usize) -> (String, usize) {
    if offset + 8 > data.len() {
        return (String::new(), offset);
    }
    let revision = data[offset];
    let count = data[offset + 1] as usize;
    let mut authority_bytes = [0u8; 8];
    authority_bytes[2..8].copy_from_slice(&data[offset + 2..offset + 8]);
    let authority = u64::from_be_bytes(authority_bytes);
    let end = offset + 8 + 4 * count;
    if count > 15 || end > data.len() {
        return (String::new(), offset);
    }
    let mut text = format!("S-{revision}-{authority}");
    for index in 0..count {
        let base = offset + 8 + 4 * index;
        let value = u32::from_le_bytes([
            data[base],
            data[base + 1],
            data[base + 2],
            data[base + 3],
        ]);
        text.push_str(&format!("-{value}"));
    }
    (text, end)
}

#[derive(Debug, Clone, Default)]
pub struct LogonInfo {
    pub user: String,
    pub full_name: String,
    pub domain: String,
    pub logon_server: String,
    pub user_id: u32,
    pub primary_group_id: u32,
    pub group_ids: Vec<u32>,
    pub logon_count: u16,
    pub bad_password_count: u16,
    pub domain_sid: String,
    pub user_sid: String,
    pub sids: Vec<String>,
}

fn parse_logon_info(blob: &[u8], pac_data: &[u8], blob_offset: usize) -> Option<LogonInfo> {
    let mut info = LogonInfo::default();
    if blob.len() < 96 {
        return Some(info);
    }
    if blob.len() < 100 {
        return None;
    }
    info.user = read_unicode_field(blob, 48, pac_data, blob_offset);
    info.full_name = read_unicode_field(blob, 56, pac_data, blob_offset);
    let mut offset = 96usize;
    info.logon_count = u16::from_le_bytes([blob[offset], blob[offset + 1]]);
    info.bad_password_count = u16::from_le_bytes([blob[offset + 2], blob[offset + 3]]);
    offset += 4;
    if offset + 12 > blob.len() {
        return Some(info);
    }
    info.user_id = u32::from_le_bytes([
        blob[offset],
        blob[offset + 1],
        blob[offset + 2],
        blob[offset + 3],
    ]);
    info.primary_group_id = u32::from_le_bytes([
        blob[offset + 4],
        blob[offset + 5],
        blob[offset + 6],
        blob[offset + 7],
    ]);
    let mut group_count = u32::from_le_bytes([
        blob[offset + 8],
        blob[offset + 9],
        blob[offset + 10],
        blob[offset + 11],
    ]) as usize;
    offset += 12;
    if group_count > 1024 || offset + 4 * group_count + 20 > blob.len() {
        group_count = 0;
    }
    let mut groups = Vec::with_capacity(group_count);
    for index in 0..group_count {
        let base = offset + 4 * index;
        groups.push(u32::from_le_bytes([
            blob[base],
            blob[base + 1],
            blob[base + 2],
            blob[base + 3],
        ]));
    }
    info.group_ids = groups;
    offset += 4 * group_count;
    offset += 4;
    offset += 16;
    info.logon_server = read_unicode_field(blob, offset, pac_data, blob_offset);
    offset += 8;
    info.domain = read_unicode_field(blob, offset, pac_data, blob_offset);
    offset += 8;
    let (domain_sid, _end) = parse_sid(blob, offset);
    info.domain_sid = domain_sid.clone();
    let mut sids = Vec::new();
    if !domain_sid.is_empty() {
        sids.push(domain_sid.clone());
        if info.user_id != 0 {
            info.user_sid = format!("{domain_sid}-{}", info.user_id);
            sids.push(info.user_sid.clone());
        }
        for group_id in &info.group_ids {
            if *group_id != 0 {
                sids.push(format!("{domain_sid}-{group_id}"));
            }
        }
    }
    info.sids = sids;
    Some(info)
}

fn ntlm_from_credential_data(data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let check = |blob: &[u8]| -> Option<(Vec<u8>, Vec<u8>)> {
        if blob.len() < 40 {
            return None;
        }
        let version = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]);
        let flags = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
        if version != 0 || flags != 0 {
            return None;
        }
        let lm_hash = blob[8..24].to_vec();
        let nt_hash = blob[24..40].to_vec();
        if lm_hash.iter().all(|byte| *byte == 0) && nt_hash.iter().all(|byte| *byte == 0) {
            return None;
        }
        Some((lm_hash, nt_hash))
    };
    if let Some(found) = check(data) {
        return found;
    }
    if data.len() >= 4 {
        let count = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
        let mut offset = 4usize;
        if count > 0 && count <= 64 {
            for _ in 0..count {
                if offset + 8 > data.len() {
                    break;
                }
                let credential_type = u32::from_le_bytes([
                    data[offset],
                    data[offset + 1],
                    data[offset + 2],
                    data[offset + 3],
                ]);
                let length = u32::from_le_bytes([
                    data[offset + 4],
                    data[offset + 5],
                    data[offset + 6],
                    data[offset + 7],
                ]) as usize;
                offset += 8;
                if offset + length > data.len() {
                    break;
                }
                let found = check(&data[offset..offset + length]);
                offset += length;
                if credential_type == 2 {
                    if let Some(value) = found {
                        return value;
                    }
                }
            }
        }
    }
    if data.len() > 39 {
        for start in 0..(data.len() - 39) {
            if data[start..start + 8].iter().all(|byte| *byte == 0) {
                if let Some(found) = check(&data[start..start + 40]) {
                    return found;
                }
            }
        }
    }
    (Vec::new(), Vec::new())
}

#[derive(Debug, Clone, Default)]
pub struct CredentialInfo {
    pub version: u32,
    pub etype: u32,
    pub serialized_length: u32,
    pub lm_hash: String,
    pub ntlm_hash: String,
    pub nt_hash: Vec<u8>,
    pub lm_hash_bytes: Vec<u8>,
}

fn parse_credential_info(blob: &[u8]) -> CredentialInfo {
    let mut info = CredentialInfo::default();
    let serialized: &[u8];
    if blob.len() < 12 {
        serialized = blob;
    } else {
        info.version = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]);
        info.etype = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
        let length = u32::from_le_bytes([blob[8], blob[9], blob[10], blob[11]]) as usize;
        info.serialized_length = length as u32;
        if length > 0 && 12 + length <= blob.len() {
            serialized = &blob[12..12 + length];
        } else {
            serialized = &blob[12..];
        }
    }
    let (lm_hash, nt_hash) = ntlm_from_credential_data(serialized);
    info.lm_hash = hex::encode_upper(&lm_hash);
    info.ntlm_hash = hex::encode_upper(&nt_hash);
    info.lm_hash_bytes = lm_hash;
    info.nt_hash = nt_hash;
    info
}

#[derive(Debug, Clone, Default)]
pub struct ClientInfo {
    pub client_id: u64,
    pub name: String,
}

fn parse_client_info(blob: &[u8]) -> ClientInfo {
    let mut info = ClientInfo::default();
    if blob.len() < 10 {
        return info;
    }
    let mut id_bytes = [0u8; 8];
    id_bytes.copy_from_slice(&blob[..8]);
    info.client_id = u64::from_le_bytes(id_bytes);
    let mut length = u16::from_le_bytes([blob[8], blob[9]]) as usize;
    let mut offset = 10usize;
    if length == 0 || offset + length > blob.len() {
        if blob.len() < 12 {
            return info;
        }
        length = u32::from_le_bytes([blob[8], blob[9], blob[10], blob[11]]) as usize;
        offset = 12;
        if length == 0 || offset + length > blob.len() {
            return info;
        }
    }
    if length % 2 == 1 {
        length -= 1;
    }
    if length == 0 {
        return info;
    }
    info.name = crate::crypto_w1e::decode_utf16le_replace(&blob[offset..offset + length])
        .trim_end_matches('\0')
        .to_string();
    info
}

#[derive(Debug, Clone, Default)]
pub struct ServerChecksum {
    pub signature_type: u32,
    pub signature: Vec<u8>,
}

fn parse_server_checksum(blob: &[u8]) -> ServerChecksum {
    if blob.len() < 4 {
        return ServerChecksum::default();
    }
    ServerChecksum {
        signature_type: u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]),
        signature: blob[4..].to_vec(),
    }
}

#[derive(Debug, Clone, Default)]
pub struct Pac {
    pub buffers: Vec<PacBuffer>,
    pub logon_info: Option<LogonInfo>,
    pub credential_info: Option<CredentialInfo>,
    pub client_info: Option<ClientInfo>,
    pub server_checksum: Option<ServerChecksum>,
    pub user: String,
    pub domain: String,
    pub sids: Vec<String>,
    pub ntlm_hash: String,
    pub lm_hash: String,
}

pub fn parse_pac(data: &[u8]) -> Pac {
    let mut result = Pac::default();
    if data.len() < 8 {
        return result;
    }
    let buffers = pac_buffers(data);
    result.buffers = buffers.clone();
    for buffer in &buffers {
        let start = buffer.offset.min(data.len());
        let end = buffer
            .offset
            .saturating_add(buffer.length)
            .min(data.len())
            .max(start);
        let blob = &data[start..end];
        match buffer.kind {
            1 => match parse_logon_info(blob, data, buffer.offset) {
                Some(info) => result.logon_info = Some(info),
                None => break,
            },
            2 => result.credential_info = Some(parse_credential_info(blob)),
            6 => result.server_checksum = Some(parse_server_checksum(blob)),
            10 => result.client_info = Some(parse_client_info(blob)),
            _ => {}
        }
    }
    let logon = result.logon_info.clone().unwrap_or_default();
    let client = result.client_info.clone().unwrap_or_default();
    let credential = result.credential_info.clone().unwrap_or_default();
    result.user = if !logon.user.is_empty() {
        logon.user.clone()
    } else {
        client.name.clone()
    };
    result.domain = logon.domain.clone();
    result.sids = logon.sids.clone();
    result.ntlm_hash = credential.ntlm_hash.clone();
    result.lm_hash = credential.lm_hash.clone();
    result
}

pub fn find_pac(data: &[u8], limit: usize) -> (Option<Pac>, i64) {
    let blob = &data[..data.len().min(limit)];
    if blob.len() < 8 {
        return (None, -1);
    }
    let mut checked = 0usize;
    for offset in 0..(blob.len() - 8) {
        if blob[offset] == 0 && blob[offset + 1] == 0 {
            continue;
        }
        checked += 1;
        if checked > 4096 {
            break;
        }
        let buffers = pac_buffers(&blob[offset..]);
        if buffers.is_empty() {
            continue;
        }
        let types: Vec<i64> = buffers.iter().map(|buffer| buffer.kind).collect();
        let has_known = types.iter().any(|kind| matches!(kind, 1 | 2 | 6 | 7 | 10));
        if !has_known {
            continue;
        }
        let parsed = parse_pac(&blob[offset..]);
        let has_user = !parsed.user.is_empty();
        let has_user_type = types.iter().any(|kind| matches!(kind, 1 | 2 | 10));
        if has_user || !has_user_type {
            return (Some(parsed), offset as i64);
        }
    }
    (None, -1)
}

// ---------------------------------------------------------------------------
// hashcat helpers
// ---------------------------------------------------------------------------
pub fn hashcat_lines(
    msg_type: i64,
    user: &str,
    realm: &str,
    spn: &str,
    etype: i64,
    cipher: &[u8],
) -> Vec<String> {
    if !matches!(msg_type, 11 | 13) || !matches!(etype, 17 | 18 | 23) || cipher.is_empty() {
        return Vec::new();
    }
    let (checksum, edata): (&[u8], &[u8]) = if etype == 23 {
        if cipher.len() <= 16 {
            return Vec::new();
        }
        (&cipher[..16], &cipher[16..])
    } else {
        if cipher.len() <= 12 {
            return Vec::new();
        }
        (&cipher[cipher.len() - 12..], &cipher[..cipher.len() - 12])
    };
    let user = if user.is_empty() { "unknown" } else { user };
    let realm = if realm.is_empty() {
        "UNKNOWN.REALM".to_string()
    } else {
        realm.to_uppercase()
    };
    let checksum_hex = hex::encode(checksum);
    let edata_hex = hex::encode(edata);
    if msg_type == 11 {
        vec![format!(
            "$krb5asrep${etype}${user}@{realm}:{checksum_hex}${edata_hex}"
        )]
    } else {
        let service = if spn.is_empty() { "unknown" } else { spn };
        vec![format!(
            "$krb5tgs${etype}$*{user}${realm}${service}*${checksum_hex}${edata_hex}"
        )]
    }
}

// ---------------------------------------------------------------------------
// Timeline helpers
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct KerberosEvent {
    pub time: f64,
    pub frame: String,
    pub msg_type: i64,
    pub user: String,
    pub realm: String,
    pub spn: String,
    pub etype: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TimelineItem {
    pub time: f64,
    pub frame: Option<i64>,
    pub msg_type: i64,
    pub message: String,
    pub user: String,
    pub realm: String,
    pub spn: String,
    pub etype: Option<i64>,
    pub error: Option<i64>,
    pub detail: String,
}

fn as_int(value: &str, default: Option<i64>) -> Option<i64> {
    value.trim().parse::<i64>().ok().or(default)
}

pub fn build_timeline(events: &[KerberosEvent]) -> Vec<TimelineItem> {
    let mut timeline = Vec::new();
    for event in events {
        let msg_type = event.msg_type;
        let frame = as_int(&event.frame, None);
        let error = event
            .error
            .as_ref()
            .and_then(|value| as_int(value, None));
        let message = lookup(MSG_NAMES, msg_type)
            .map(|name| name.to_string())
            .unwrap_or_else(|| format!("type={msg_type}"));
        timeline.push(TimelineItem {
            time: event.time,
            frame,
            msg_type,
            message,
            user: event.user.clone(),
            realm: event.realm.clone(),
            spn: event.spn.clone(),
            etype: event.etype,
            error,
            detail: String::new(),
        });
    }
    timeline.sort_by(|a, b| {
        a.time
            .partial_cmp(&b.time)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.frame.unwrap_or(0).cmp(&b.frame.unwrap_or(0)))
    });
    timeline
}

#[derive(Debug, Clone, Default)]
pub struct TimelineSummary {
    pub count: usize,
    pub first: Option<f64>,
    pub last: Option<f64>,
    pub duration: f64,
    pub messages: Vec<(String, usize)>,
    pub users: Vec<(String, usize)>,
    pub etypes: Vec<(String, usize)>,
    pub errors: Vec<(String, usize)>,
}

fn bump(items: &mut Vec<(String, usize)>, key: String) {
    if let Some((_, count)) = items.iter_mut().find(|(name, _)| *name == key) {
        *count += 1;
    } else {
        items.push((key, 1));
    }
}

pub fn summarise_timeline(events: &[KerberosEvent]) -> TimelineSummary {
    let timeline = build_timeline(events);
    let mut summary = TimelineSummary {
        count: timeline.len(),
        ..Default::default()
    };
    for item in &timeline {
        bump(&mut summary.messages, item.message.clone());
        let account = if !item.realm.is_empty() {
            format!("{}@{}", item.user, item.realm)
        } else {
            item.user.clone()
        };
        if !account.is_empty() {
            bump(&mut summary.users, account);
        }
        if let Some(etype) = item.etype {
            bump(&mut summary.etypes, etype.to_string());
        }
        if let Some(error) = item.error {
            bump(&mut summary.errors, error.to_string());
        }
    }
    summary.first = timeline.first().map(|item| item.time);
    summary.last = timeline.last().map(|item| item.time);
    summary.duration = match (summary.first, summary.last) {
        (Some(first), Some(last)) if !timeline.is_empty() => last - first,
        _ => 0.0,
    };
    summary
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------
fn expanduser(path: &str) -> String {
    if path == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return home;
        }
    } else if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return format!("{home}/{rest}");
        }
    }
    path.to_string()
}

#[derive(Default)]
struct KeytabCache {
    entries: HashMap<String, KeytabMap>,
}

fn keytab_keys_cached(ctx: &FeatureContext, cache: &mut KeytabCache) -> KeytabMap {
    let path = param_truthy_string(ctx, "kerberos_keytab").trim().to_string();
    if path.is_empty() {
        return Vec::new();
    }
    if let Some(found) = cache.entries.get(&path) {
        return found.clone();
    }
    let expanded = expanduser(&path);
    let data = match fs::read(&expanded) {
        Ok(data) => data,
        Err(err) => {
            ctx.report(&format!("无法读取 keytab {path}: {err}"), "error");
            cache.entries.insert(path, Vec::new());
            return Vec::new();
        }
    };
    let keys = keytab_keys(&data);
    if !keys.is_empty() {
        ctx.report(
            &format!("keytab 载入 {path}，包含 {} 个主体", keys.len()),
            "info",
        );
    } else {
        ctx.report(&format!("keytab 中没有可用密钥: {path}"), "warn");
    }
    cache.entries.insert(path, keys.clone());
    keys
}

fn param_truthy_string(ctx: &FeatureContext, name: &str) -> String {
    crate::pyutil::param_or_str(&ctx.params, name, "")
}

fn keytab_lookup<'a>(keys: &'a KeytabMap, name: &str) -> Option<&'a BTreeMap<i64, Vec<u8>>> {
    if let Some((_, entry)) = keys.iter().find(|(principal, _)| principal == name) {
        return Some(entry);
    }
    let upper = name.to_uppercase();
    keys.iter()
        .find(|(principal, _)| *principal == upper)
        .map(|(_, entry)| entry)
}

fn candidate_keys(
    ctx: &FeatureContext,
    user: &str,
    realm: &str,
    etype: i64,
    salt: &str,
    cache: &mut KeytabCache,
) -> Vec<Vec<u8>> {
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let raw = clean_hex(&param_truthy_string(ctx, "kerberos_key"));
    if !raw.is_empty() && raw.len() % 2 == 0 {
        if let Ok(bytes) = hex::decode(&raw) {
            keys.push(bytes);
        }
    }
    let password = param_truthy_string(ctx, "kerberos_password");
    if !password.is_empty() {
        let use_salt = if salt.is_empty() {
            password_salt(realm, user)
        } else {
            salt.to_string()
        };
        if let Some(key) = string_to_key(&password, &use_salt, etype, 4096) {
            keys.push(key);
        }
    }
    let keytab = keytab_keys_cached(ctx, cache);
    if !keytab.is_empty() {
        let mut candidates = vec![format!("{user}@{realm}"), user.to_string()];
        for (name, _) in &keytab {
            if !name.is_empty() {
                let head = name.split('$').next().unwrap_or("");
                if head.to_lowercase() == user.to_lowercase() {
                    candidates.push(name.clone());
                }
            }
        }
        for name in candidates {
            let Some(entry) = keytab_lookup(&keytab, &name) else {
                continue;
            };
            if let Some(key) = entry.get(&etype) {
                if !key.is_empty() && !keys.contains(key) {
                    keys.push(key.clone());
                }
            }
        }
    }
    keys.truncate(8);
    keys
}

fn decrypt_with_keys(
    ctx: &FeatureContext,
    msg_type: i64,
    user: &str,
    realm: &str,
    etype: i64,
    cipher: &[u8],
    salt: &str,
    cache: &mut KeytabCache,
) -> Option<DecryptResult> {
    let keys = candidate_keys(ctx, user, realm, etype, salt, cache);
    if keys.is_empty() {
        return None;
    }
    for usage in reply_usage(msg_type) {
        for key in &keys {
            let result = decrypt_encrypted_part(Some(etype), cipher, key, *usage);
            if result.ok {
                return Some(result);
            }
        }
    }
    None
}

fn report_pac(ctx: &mut FeatureContext, plaintext: &[u8], user: &str, realm: &str, frame: &str) {
    let (pac, offset) = find_pac(plaintext, 65_536);
    let Some(pac) = pac else {
        return;
    };
    let mut lines = vec![format!("frame={frame} user={user}@{realm} offset={offset}")];
    if !pac.user.is_empty() {
        lines.push(format!("user: {}", pac.user));
    }
    if !pac.domain.is_empty() {
        lines.push(format!("domain: {}", pac.domain));
    }
    if !pac.ntlm_hash.is_empty() {
        lines.push(format!("ntlm_hash: {}", pac.ntlm_hash));
    }
    if !pac.lm_hash.is_empty() {
        lines.push(format!("lm_hash: {}", pac.lm_hash));
    }
    if let Some(logon) = &pac.logon_info {
        if !logon.full_name.is_empty() {
            lines.push(format!("full_name: {}", logon.full_name));
        }
        if !logon.logon_server.is_empty() {
            lines.push(format!("logon_server: {}", logon.logon_server));
        }
        if logon.logon_count != 0 {
            lines.push(format!("logon_count: {}", logon.logon_count));
        }
        if logon.bad_password_count != 0 {
            lines.push(format!("bad_password_count: {}", logon.bad_password_count));
        }
    }
    if !pac.sids.is_empty() {
        lines.push(format!(
            "sids: {}",
            pac.sids.iter().take(20).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    let text = lines.join("\n");
    ctx.report("===== 解密后 PAC =====", "good");
    for line in lines.iter().skip(1) {
        ctx.report(&format!("  {}", clean_cell(line, 300)), "good");
    }
    let name = format!("kerberos_pac_{}.txt", if frame.is_empty() { "frame" } else { frame });
    let _ = ctx.write_output(&name, text.as_bytes());
    let account = if !pac.user.is_empty() {
        pac.user.clone()
    } else {
        user.to_string()
    };
    let domain = if !pac.domain.is_empty() {
        pac.domain.clone()
    } else {
        realm.to_string()
    };
    let mut extra = BTreeMap::new();
    extra.insert("protocol".into(), "kerberos".into());
    extra.insert("account".into(), account.clone());
    ctx.add_finding(
        "protocol",
        &format!("PAC 用户 {account}@{domain}"),
        frame,
        &text,
        "good",
        Some(extra),
    );
    if !pac.ntlm_hash.is_empty() {
        ctx.report(&format!("  NTLM 哈希: {}", pac.ntlm_hash), "good");
        let mut extra = BTreeMap::new();
        extra.insert("protocol".into(), "kerberos".into());
        extra.insert("account".into(), account.clone());
        extra.insert("hash".into(), pac.ntlm_hash.clone());
        extra.insert("mode".into(), "1000".into());
        ctx.add_finding(
            "hash",
            &format!("NTLM {account}"),
            frame,
            &pac.ntlm_hash,
            "good",
            Some(extra),
        );
    }
}

pub fn parse(ctx: &mut FeatureContext) {
    let field_list: Vec<String> = FIELDS.iter().map(|field| field.to_string()).collect();
    let rows = tshark_rows(ctx, &field_list, "kerberos", 200_000, None);
    if rows.is_empty() {
        ctx.report("没有发现 Kerberos 流量", "warn");
        return;
    }

    let mut hashes: Vec<String> = Vec::new();
    let mut seen_hashes: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut counts: Vec<(String, usize)> = Vec::new();
    let mut events: Vec<KerberosEvent> = Vec::new();
    let mut decrypted = 0usize;
    let mut preauth = 0usize;
    let mut keytab_cache = KeytabCache::default();
    let row_count = rows.len();

    for (index, raw) in rows.iter().enumerate() {
        if index % 100 == 0 {
            ctx.set_progress((index as f64 / row_count as f64 * 85.0) as i32);
            if ctx.check_cancel().is_err() {
                return;
            }
        }
        let mut item = vec![String::new(); FIELDS.len()];
        for position in 0..FIELDS.len() {
            item[position] = raw.get(position).cloned().unwrap_or_default();
        }
        let msg_type = parse_int_or(&item[IDX_MSG_TYPE], 0);
        let name = lookup(MSG_NAMES_HANDLER, msg_type)
            .map(|name| name.to_string())
            .unwrap_or_else(|| format!("type={msg_type}"));
        if let Some((_, count)) = counts.iter_mut().find(|(key, _)| *key == name) {
            *count += 1;
        } else {
            counts.push((name.clone(), 1));
        }
        let user = {
            let first = first_element(&item[IDX_CNAME]);
            if first.is_empty() {
                "unknown".to_string()
            } else {
                first
            }
        };
        let realm = {
            let first = first_element(&item[IDX_REALM]).to_uppercase();
            if first.is_empty() {
                "UNKNOWN.REALM".to_string()
            } else {
                first
            }
        };
        let etypes = int_values(&item[IDX_ETYPE]);
        let cipher = clean_hex(&item[IDX_CIPHER]);
        let spn = split_elements(&item[IDX_SNAME]).join(".");
        let error = item[IDX_ERROR].clone();
        let timestamp = item[IDX_TIME].trim().parse::<f64>().unwrap_or(0.0);
        let frame = item[IDX_FRAME].clone();

        events.push(KerberosEvent {
            time: timestamp,
            frame: frame.clone(),
            msg_type,
            user: user.clone(),
            realm: realm.clone(),
            spn: spn.clone(),
            etype: etypes.first().copied(),
            error: if error.is_empty() {
                None
            } else {
                Some(error.clone())
            },
        });

        if msg_type == 30 {
            ctx.report(&format!("帧 {frame} KRB-ERROR 代码 {error}"), "warn");
            continue;
        }
        if etypes.is_empty() {
            continue;
        }
        let summary = etypes
            .iter()
            .map(|etype| {
                lookup(ETYPE_NAMES_HANDLER, *etype)
                    .map(|name| name.to_string())
                    .unwrap_or_else(|| etype.to_string())
            })
            .collect::<Vec<_>>()
            .join(", ");
        let spn_suffix = if spn.is_empty() {
            String::new()
        } else {
            format!(" SN={spn}")
        };
        ctx.report(
            &format!("帧 {frame} {name}: {user}@{realm} [{summary}]{spn_suffix}"),
            "debug",
        );

        if msg_type == 10
            && (split_elements(&item[IDX_PADATA_TYPE]).contains(&"2")
                || !item[IDX_PADATA_VALUE].is_empty())
        {
            preauth += 1;
        }

        if cipher.is_empty() {
            continue;
        }
        let blob: Vec<u8> = if cipher.len() % 2 == 0 {
            hex::decode(&cipher).unwrap_or_default()
        } else {
            Vec::new()
        };
        for etype in &etypes {
            let modes = hashcat_modes_for(msg_type, *etype);
            if modes.is_empty() {
                continue;
            }
            let lines = hashcat_lines(msg_type, &user, &realm, &spn, *etype, &blob);
            for line in lines {
                if !seen_hashes.insert(line.clone()) {
                    continue;
                }
                hashes.push(line.clone());
                let label = format!("{name} etype{etype} (hashcat -m {})", modes[0]);
                ctx.report(&format!("===== {label} ====="), "good");
                ctx.report(&line, "good");
                let mut extra = BTreeMap::new();
                extra.insert("protocol".into(), "kerberos".into());
                extra.insert("account".into(), format!("{user}@{realm}"));
                extra.insert("hash".into(), line.clone());
                extra.insert("mode".into(), modes[0].to_string());
                ctx.add_finding(
                    "hash",
                    &format!("{user}@{realm} {label}"),
                    &frame,
                    &line,
                    "good",
                    Some(extra),
                );
            }
        }

        let mut decrypted_here = false;
        let ordered: Vec<i64> = [18i64, 23, 17]
            .iter()
            .copied()
            .filter(|etype| etypes.contains(etype))
            .collect();
        for etype in ordered {
            if decrypted >= 200 {
                break;
            }
            let salt = first_element(&item[IDX_SALT]);
            let result = decrypt_with_keys(
                ctx,
                msg_type,
                &user,
                &realm,
                etype,
                &blob,
                &salt,
                &mut keytab_cache,
            );
            let Some(result) = result else {
                continue;
            };
            decrypted += 1;
            decrypted_here = true;
            let plaintext = result.plaintext.clone();
            ctx.report(
                &format!(
                    "帧 {frame} {name} 解密成功 (etype {etype}, usage {}, {} 字节)",
                    result.usage,
                    plaintext.len()
                ),
                "good",
            );
            let mut extra = BTreeMap::new();
            extra.insert("protocol".into(), "kerberos".into());
            extra.insert("etype".into(), etype.to_string());
            extra.insert("usage".into(), result.usage.to_string());
            ctx.add_finding(
                "protocol",
                &format!("{name} 解密 {user}@{realm}"),
                &frame,
                "",
                "good",
                Some(extra),
            );
            report_pac(ctx, &plaintext, &user, &realm, &frame);
            break;
        }
        let _ = decrypted_here;
    }

    ctx.report(
        &format!(
            "消息统计: {}",
            counts
                .iter()
                .map(|(name, count)| format!("{name}={count}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        "info",
    );
    if !hashes.is_empty() {
        let text = format!("{}\n", hashes.join("\n"));
        let _ = ctx.write_output("kerberos_hashes.txt", text.as_bytes());
        ctx.report("哈希已保存，可直接尝试 hashcat/ john 离线破解", "good");
    } else {
        ctx.report("没有生成可破解的哈希（可能只包含 AS-REQ 或加密数据为空）", "warn");
    }
    if preauth > 0 {
        ctx.report(
            &format!(
                "发现 {preauth} 条带 pre-auth 的 AS-REQ；若未配置密码/密钥，需先抓取 AS-REP 才能生成 18200 哈希"
            ),
            "info",
        );
    }

    let timeline = build_timeline(&events);
    if !timeline.is_empty() {
        let summary = summarise_timeline(&events);
        ctx.report(
            &format!(
                "===== Kerberos 时间线 ({} 条, {:.1}s) =====",
                summary.count, summary.duration
            ),
            "good",
        );
        for item in timeline.iter().take(100) {
            let stamp = item.time;
            let frame_text = match item.frame {
                Some(value) => value.to_string(),
                None => "None".to_string(),
            };
            let mut line = format!(
                "{stamp:.3}s 帧 {frame_text} {} {}@{}",
                item.message, item.user, item.realm
            );
            if !item.spn.is_empty() {
                line.push_str(&format!(" SN={}", item.spn));
            }
            if let Some(error) = item.error {
                line.push_str(&format!(" 错误={error}"));
            }
            ctx.report(&format!("  {}", clean_cell(&line, 250)), "info");
        }
        if !summary.users.is_empty() {
            let mut users = summary.users.clone();
            users.sort_by(|a, b| b.1.cmp(&a.1));
            let text = users
                .iter()
                .take(20)
                .map(|(name, count)| format!("{name}={count}"))
                .collect::<Vec<_>>()
                .join(", ");
            ctx.report(&format!("用户统计: {text}"), "info");
        }
        let lines: Vec<String> = timeline
            .iter()
            .map(|item| {
                let frame_text = match item.frame {
                    Some(value) => value.to_string(),
                    None => "None".to_string(),
                };
                format!(
                    "{:.6}\t{}\t{}@{}\t{}\t{}",
                    item.time, item.message, item.user, item.realm, item.spn, frame_text
                )
            })
            .collect();
        let text = format!("{}\n", lines.join("\n"));
        let _ = ctx.write_output("kerberos_timeline.txt", text.as_bytes());
    }
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if value.len() < 0x80 {
            out.push(value.len() as u8);
        } else {
            let len = value.len();
            let bytes = len.to_be_bytes();
            let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(7);
            let raw = &bytes[start..];
            out.push(0x80 | raw.len() as u8);
            out.extend_from_slice(raw);
        }
        out.extend_from_slice(value);
        out
    }

    fn der_int(value: i64) -> Vec<u8> {
        let bytes = value.to_be_bytes();
        let start = if value >= 0 {
            bytes.iter().position(|byte| *byte != 0).unwrap_or(7)
        } else {
            let mut idx = 0;
            while idx < 7 && bytes[idx] == 0xff && bytes[idx + 1] & 0x80 != 0 {
                idx += 1;
            }
            idx
        };
        tlv(0x02, &bytes[start..])
    }

    fn context(number: u8, inner: &[u8]) -> Vec<u8> {
        tlv(0xA0 | number, inner)
    }

    fn kerberos_string(text: &str) -> Vec<u8> {
        tlv(0x1B, text.as_bytes())
    }

    fn make_principal(parts: &[&str]) -> Vec<u8> {
        let mut strings = Vec::new();
        for part in parts {
            strings.extend_from_slice(&kerberos_string(part));
        }
        let mut body = context(0, &der_int(1));
        body.extend_from_slice(&context(1, &tlv(0x30, &strings)));
        tlv(0x30, &body)
    }

    fn make_encrypted(etype: i64, cipher: &[u8], kvno: Option<i64>) -> Vec<u8> {
        let mut body = context(0, &der_int(etype));
        if let Some(kvno) = kvno {
            body.extend_from_slice(&context(1, &der_int(kvno)));
        }
        body.extend_from_slice(&context(2, &tlv(0x04, cipher)));
        tlv(0x30, &body)
    }

    fn make_ticket(realm: &str, sname: &[&str], enc: &[u8]) -> Vec<u8> {
        let mut body = context(0, &der_int(5));
        body.extend_from_slice(&context(1, &kerberos_string(realm)));
        body.extend_from_slice(&context(2, &make_principal(sname)));
        body.extend_from_slice(&context(3, enc));
        tlv(0x61, &tlv(0x30, &body))
    }

    fn make_rep(app_tag: u8, msg_type: i64, etype: i64, cipher: &[u8]) -> Vec<u8> {
        let realm = "EXAMPLE.COM";
        let enc = make_encrypted(etype, cipher, Some(2));
        let mut body = context(0, &der_int(5));
        body.extend_from_slice(&context(1, &der_int(msg_type)));
        body.extend_from_slice(&context(3, &kerberos_string(realm)));
        body.extend_from_slice(&context(4, &make_principal(&["alice"])));
        body.extend_from_slice(&context(
            5,
            &make_ticket(realm, &["krbtgt", realm], &enc),
        ));
        body.extend_from_slice(&context(6, &enc));
        tlv(app_tag, &tlv(0x30, &body))
    }

    #[test]
    fn der_and_message_parsing() {
        let enc = make_encrypted(23, &[0x11; 72], Some(2));
        let parsed = parse_encrypted_part(&enc).unwrap();
        assert_eq!(parsed.etype, Some(23));
        assert_eq!(parsed.kvno, Some(2));
        assert_eq!(parsed.cipher, vec![0x11; 72]);
        assert!(parse_encrypted_part(b"").is_none());

        let as_rep = make_rep(0x6B, 11, 23, &[0x44; 80]);
        let parsed = parse_as_rep(&as_rep).unwrap();
        assert_eq!(parsed.msg_type, 11);
        assert_eq!(parsed.cname, "alice");
        assert_eq!(parsed.realm, "EXAMPLE.COM");
        assert_eq!(parsed.sname, "krbtgt/EXAMPLE.COM");
        assert_eq!(parsed.etypes, vec![23]);
        assert_eq!(parsed.enc_part.unwrap().cipher, vec![0x44; 80]);
        assert!(parse_tgs_rep(&as_rep).is_none());

        let tgs_rep = make_rep(0x6D, 13, 18, &[0x55; 96]);
        let parsed = parse_tgs_rep(&tgs_rep).unwrap();
        assert_eq!(parsed.msg_type, 13);
        assert_eq!(parsed.etypes, vec![18]);
    }

    #[test]
    fn rfc3962_aes_cts_and_string_to_key() {
        let key = b"chicken teriyaki";
        let short = b"I would like the ";
        assert_eq!(
            hex::encode(aes_cts_encrypt(short, key, None)),
            "c6353568f2bf8cb4d8a580362da7ff7f97"
        );
        let full = b"I would like the General Gau's Chicken, please, and wonton soup.";
        assert_eq!(full.len(), 64);
        assert_eq!(
            hex::encode(aes_cts_encrypt(full, key, None)),
            "97687268d6ecccc0c07b25e25ecfe584\
             39312523a78662d5be7fcbcc98ebf5a8\
             4807efe836ee89a526730dbc2f7bc840\
             9dad8bbb96c4cdc03bc103e1a194bbd8"
        );
        assert_eq!(
            hex::encode(string_to_key("password", "ATHENA.MIT.EDUraeburn", 17, 1).unwrap()),
            "42263c6e89f4fc28b8df68ee09799f15"
        );
        assert_eq!(
            hex::encode(string_to_key("password", "ATHENA.MIT.EDUraeburn", 18, 1).unwrap()),
            "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161"
        );
        for key_len in [16usize, 32] {
            let key: Vec<u8> = (0..key_len).map(|index| index as u8).collect();
            for length in [17usize, 33, 48] {
                let plain: Vec<u8> = (0..length)
                    .map(|index| ((index * 7 + 1) & 0xFF) as u8)
                    .collect();
                let cipher = aes_cts_encrypt(&plain, &key, None);
                assert_eq!(cipher.len(), length);
                assert_eq!(aes_cts_decrypt(&cipher, &key, None), plain);
            }
        }
    }

    #[test]
    fn rc4_hmac_and_aes_hmac_roundtrip() {
        let key = nt_hash("Password123!");
        let cipher = rc4_hmac_encrypt(&key, 3, b"hello kerberos", Some(b"12345678"));
        let (plain, valid) = rc4_hmac_decrypt(&key, 3, &cipher);
        assert!(valid);
        assert_eq!(plain, b"hello kerberos");
        let mut bad = cipher.clone();
        bad[0] ^= 0xFF;
        assert!(!rc4_hmac_decrypt(&key, 3, &bad).1);

        let key: Vec<u8> = (0..32).map(|index| index as u8).collect();
        let cipher = aes_hmac_sha1_encrypt(&key, 3, b"encrypted part payload", Some(&[0u8; 16]));
        let (plain, valid) = aes_hmac_sha1_decrypt(&key, 3, &cipher);
        assert!(valid);
        assert_eq!(plain, b"encrypted part payload");
        let mut bad = cipher.clone();
        let len = bad.len();
        bad[len - 1] ^= 1;
        assert!(!aes_hmac_sha1_decrypt(&key, 3, &bad).1);
    }

    #[test]
    fn keytab_parsing() {
        let entry = |realm: &str, components: &[&str], etype: u16, key: &[u8], kvno8: u8, kvno32: u32| {
            let counted = |raw: &[u8]| -> Vec<u8> {
                let mut out = (raw.len() as u16).to_be_bytes().to_vec();
                out.extend_from_slice(raw);
                out
            };
            let mut body = (components.len() as u16).to_be_bytes().to_vec();
            body.extend_from_slice(&counted(realm.as_bytes()));
            for component in components {
                body.extend_from_slice(&counted(component.as_bytes()));
            }
            body.extend_from_slice(&1u32.to_be_bytes());
            body.extend_from_slice(&0u32.to_be_bytes());
            body.push(kvno8);
            body.extend_from_slice(&etype.to_be_bytes());
            body.extend_from_slice(&(key.len() as u16).to_be_bytes());
            body.extend_from_slice(key);
            if kvno32 != 0 {
                body.extend_from_slice(&kvno32.to_be_bytes());
            }
            let mut out = (body.len() as i32).to_be_bytes().to_vec();
            out.extend_from_slice(&body);
            out
        };
        let mut data = 0x0502u16.to_be_bytes().to_vec();
        data.extend_from_slice(&entry("EXAMPLE.COM", &["alice"], 23, &[1, 2, 3, 4], 1, 0));
        data.extend_from_slice(&entry("EXAMPLE.COM", &["alice"], 18, &[9; 32], 3, 7));
        let entries = parse_keytab(&data);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].principal, "alice@EXAMPLE.COM");
        assert_eq!(entries[1].kvno, 7);
        let keys = keytab_keys(&data);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].1.get(&23).unwrap(), &vec![1, 2, 3, 4]);
    }

    #[test]
    fn hashcat_lines_and_timeline() {
        let cipher = vec![0xAA; 72];
        let lines = hashcat_lines(11, "alice", "example.com", "", 23, &cipher);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("$krb5asrep$23$alice@EXAMPLE.COM:"));
        let lines = hashcat_lines(13, "alice", "EXAMPLE.COM", "cifs/host", 18, &cipher);
        assert!(lines[0].starts_with("$krb5tgs$18$*alice$EXAMPLE.COM$cifs/host*$"));
        assert!(hashcat_lines(10, "a", "B", "", 23, &cipher).is_empty());

        let events = vec![
            KerberosEvent {
                time: 2.0,
                frame: "5".into(),
                msg_type: 13,
                user: "alice".into(),
                realm: "EXAMPLE.COM".into(),
                ..Default::default()
            },
            KerberosEvent {
                time: 1.0,
                frame: "2".into(),
                msg_type: 10,
                user: "alice".into(),
                realm: "EXAMPLE.COM".into(),
                ..Default::default()
            },
        ];
        let timeline = build_timeline(&events);
        assert_eq!(timeline[0].frame, Some(2));
        assert_eq!(timeline[0].message, "AS-REQ");
        let summary = summarise_timeline(&events);
        assert_eq!(summary.count, 2);
        assert_eq!(summary.duration, 1.0);
        assert_eq!(summary.users[0], ("alice@EXAMPLE.COM".to_string(), 2));
    }

    #[test]
    fn parses_pac_sid_and_logon_info_bounds() {
        let mut blob = vec![0u8; 160];
        blob[96..98].copy_from_slice(&1u16.to_le_bytes());
        blob[100..104].copy_from_slice(&1001u32.to_le_bytes());
        let sid_offset = 148usize;
        blob[sid_offset] = 1;
        blob[sid_offset + 1] = 1;
        blob[sid_offset + 7] = 5;
        blob[sid_offset + 8..sid_offset + 12].copy_from_slice(&21u32.to_le_bytes());
        let mut data = vec![0u8; 20];
        data[0..4].copy_from_slice(&1u32.to_le_bytes());
        data[8..12].copy_from_slice(&1u32.to_le_bytes());
        data[12..16].copy_from_slice(&(blob.len() as u32).to_le_bytes());
        data[16..20].copy_from_slice(&20u32.to_le_bytes());
        data.extend_from_slice(&blob);
        let pac = parse_pac(&data);
        let logon = pac.logon_info.as_ref().unwrap();
        assert_eq!(logon.user_id, 1001);
        assert_eq!(logon.domain_sid, "S-1-5-21");
        assert_eq!(logon.user_sid, "S-1-5-21-1001");
        assert_eq!(pac.sids, vec!["S-1-5-21", "S-1-5-21-1001"]);
        let (sid, end) = parse_sid(&blob, sid_offset);
        assert_eq!(sid, "S-1-5-21");
        assert_eq!(end, sid_offset + 12);

        let pac_with_len = |len: usize| {
            let mut blob = vec![0u8; len];
            if len >= 100 {
                blob[96..98].copy_from_slice(&2u16.to_le_bytes());
                blob[98..100].copy_from_slice(&1u16.to_le_bytes());
            }
            let mut data = vec![0u8; 20];
            data[0..4].copy_from_slice(&1u32.to_le_bytes());
            data[8..12].copy_from_slice(&1u32.to_le_bytes());
            data[12..16].copy_from_slice(&(len as u32).to_le_bytes());
            data[16..20].copy_from_slice(&20u32.to_le_bytes());
            data.extend_from_slice(&blob);
            parse_pac(&data)
        };
        assert!(pac_with_len(95).logon_info.is_some());
        assert!(pac_with_len(96).logon_info.is_none());
        assert!(pac_with_len(99).logon_info.is_none());
        let info = pac_with_len(100).logon_info.unwrap();
        assert_eq!(info.logon_count, 2);
        assert_eq!(info.bad_password_count, 1);
    }

    #[test]
    fn keytab_handles_min_negative_hole() {
        let mut data = 0x0502u16.to_be_bytes().to_vec();
        data.extend_from_slice(&i32::MIN.to_be_bytes());
        data.extend_from_slice(&[0u8; 8]);
        assert!(parse_keytab(&data).is_empty());
    }

    #[test]
    fn plausible_unicode_rejects_nonprintable_separators() {
        let encode = |text: &str| -> Vec<u8> {
            text.encode_utf16().flat_map(|unit| unit.to_le_bytes()).collect()
        };
        assert_eq!(plausible_unicode(&encode("alice")), "alice");
        assert_eq!(plausible_unicode(&encode("a\tb\r\nc")), "a\tb\r\nc");
        assert_eq!(plausible_unicode(&encode("abc\u{00a0}def")), "");
        assert_eq!(plausible_unicode(&encode("abc\u{200b}def")), "");
    }

    #[test]
    fn encrypted_part_roundtrip_and_tamper() {
        let key: Vec<u8> = (0u8..16).collect();
        let enc = encrypt_encrypted_part(17, &key, 3, b"timestamps", Some(&[0u8; 16])).unwrap();
        assert_eq!(enc.etype, Some(17));
        assert_eq!(enc.kvno, Some(0));
        let result = decrypt_encrypted_part(enc.etype, &enc.cipher, &key, 3);
        assert!(result.ok);
        assert_eq!(result.plaintext, b"timestamps");
        let mut tampered = enc.clone();
        let last = tampered.cipher.len() - 1;
        tampered.cipher[last] ^= 1;
        let result = decrypt_encrypted_part(tampered.etype, &tampered.cipher, &key, 3);
        assert!(!result.ok);
        assert!(!result.checksum_ok);
        let rc4_key: Vec<u8> = (0u8..16).collect();
        let rc4 = encrypt_encrypted_part(23, &rc4_key, 3, b"flag", Some(&[0u8; 8])).unwrap();
        let result = decrypt_encrypted_part(rc4.etype, &rc4.cipher, &rc4_key, 3);
        assert!(result.ok);
        assert_eq!(result.plaintext, b"flag");
        assert!(encrypt_encrypted_part(99, &key, 3, b"x", None).is_none());
    }
}
