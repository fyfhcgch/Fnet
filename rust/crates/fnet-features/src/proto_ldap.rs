//! LDAP protocol analysis: binds, searches, entries and StartTLS.
//!
//! Port of ``fnet/utils/ldap.py`` and ``fnet/features/ldap.py``.

use std::collections::HashSet;

use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use fnet_core::pcap::{payload_text_bytes, printable_ratio};

use crate::common::clean_cell;
use crate::streams::{matched_streams, report_non_default};

pub const STARTTLS_OID: &str = "1.3.6.1.4.1.1466.20037";
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;
const MAX_LISTED_ENTRIES: usize = 60;

pub const SENSITIVE_ATTRIBUTES: &[&str] = &[
    "userpassword",
    "unicodepassword",
    "ms-mcs-admpwd",
    "ms-mcs-admpwdexpirationtime",
    "unixuserpassword",
    "userparameters",
    "supplementalcredentials",
];

fn op_name(tag: u8) -> String {
    match tag {
        0x42 => "UnbindRequest".into(),
        0x50 => "AbandonRequest".into(),
        0x60 => "BindRequest".into(),
        0x61 => "BindResponse".into(),
        0x63 => "SearchRequest".into(),
        0x64 => "SearchResultEntry".into(),
        0x65 => "SearchResultDone".into(),
        0x66 => "ModifyRequest".into(),
        0x67 => "ModifyResponse".into(),
        0x68 => "AddRequest".into(),
        0x69 => "AddResponse".into(),
        0x4A => "DeleteRequest".into(),
        0x6B => "DeleteResponse".into(),
        0x6C => "ModifyDNRequest".into(),
        0x6D => "ModifyDNResponse".into(),
        0x6E => "CompareRequest".into(),
        0x6F => "CompareResponse".into(),
        0x77 => "ExtendedRequest".into(),
        0x78 => "ExtendedResponse".into(),
        0x79 => "IntermediateResponse".into(),
        other => format!("OP_{other:#x}"),
    }
}

fn result_name(code: i64) -> String {
    if code < 0 {
        return String::new();
    }
    let name = match code {
        0 => "success",
        1 => "operationsError",
        2 => "protocolError",
        3 => "timeLimitExceeded",
        4 => "sizeLimitExceeded",
        5 => "compareFalse",
        6 => "compareTrue",
        7 => "authMethodNotSupported",
        8 => "strongerAuthRequired",
        16 => "noSuchAttribute",
        17 => "undefinedAttributeType",
        18 => "inappropriateMatching",
        19 => "constraintViolation",
        20 => "attributeOrValueExists",
        21 => "invalidAttributeSyntax",
        32 => "noSuchObject",
        33 => "aliasProblem",
        34 => "invalidDNSyntax",
        48 => "inappropriateAuthentication",
        49 => "invalidCredentials",
        50 => "insufficientAccessRights",
        51 => "busy",
        52 => "unavailable",
        53 => "unwillingToPerform",
        54 => "loopDetect",
        64 => "namingViolation",
        65 => "objectClassViolation",
        66 => "notAllowedOnNonLeaf",
        67 => "notAllowedOnRDN",
        68 => "entryAlreadyExists",
        69 => "objectClassModsProhibited",
        71 => "affectsMultipleDSAs",
        80 => "other",
        122 => "cancelled",
        123 => "noSuchOperation",
        _ => return code.to_string(),
    };
    name.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BerError(pub String);

pub fn read_tlv(data: &[u8], offset: usize) -> Result<(u8, Vec<u8>, usize), BerError> {
    if offset >= data.len() {
        return Err(BerError("truncated tag".into()));
    }
    let tag = data[offset];
    let mut cursor = offset + 1;
    if tag & 0x1F == 0x1F {
        return Err(BerError("unsupported high tag number".into()));
    }
    if cursor >= data.len() {
        return Err(BerError("truncated length".into()));
    }
    let first = data[cursor];
    cursor += 1;
    let length: usize;
    if first < 0x80 {
        length = first as usize;
    } else if first == 0x80 {
        return Err(BerError("indefinite length is not valid in LDAP".into()));
    } else {
        let count = (first & 0x7F) as usize;
        if count > 4 || cursor + count > data.len() {
            return Err(BerError("invalid length".into()));
        }
        let mut value = 0usize;
        for byte in &data[cursor..cursor + count] {
            value = (value << 8) | *byte as usize;
        }
        length = value;
        cursor += count;
    }
    if length > MAX_MESSAGE || cursor + length > data.len() {
        return Err(BerError("truncated value".into()));
    }
    Ok((tag, data[cursor..cursor + length].to_vec(), cursor + length))
}

fn children(data: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, BerError> {
    let mut items = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let (tag, value, next) = read_tlv(data, offset)?;
        items.push((tag, value));
        offset = next;
    }
    Ok(items)
}

fn decode_text(value: &[u8]) -> String {
    String::from_utf8_lossy(value).to_string()
}

fn signed_be(value: &[u8]) -> i64 {
    if value.is_empty() {
        return 0;
    }
    let negative = value[0] & 0x80 != 0;
    let mut number: i128 = if negative { -1 } else { 0 };
    for byte in value {
        number = (number << 8) | *byte as i128;
    }
    number as i64
}

#[derive(Debug, Clone, Default)]
pub struct LdapMessage {
    pub message_id: i64,
    pub op: String,
    pub offset: usize,
    pub frame: String,
    pub version: i64,
    pub bind_dn: String,
    pub password: String,
    pub sasl_mechanism: String,
    pub sasl_credentials: Vec<u8>,
    pub result_code: i64,
    pub diagnostic: String,
    pub matched_dn: String,
    pub referral: Vec<String>,
    pub base: String,
    pub scope: String,
    pub filter_text: String,
    pub attributes: Vec<String>,
    pub object_name: String,
    pub entry: Vec<(String, Vec<String>)>,
    pub request_name: String,
    pub request_value: Vec<u8>,
    pub response_name: String,
    pub response_value: Vec<u8>,
}

impl LdapMessage {
    pub fn new() -> Self {
        LdapMessage {
            result_code: -1,
            ..Default::default()
        }
    }

    pub fn result_name(&self) -> String {
        result_name(self.result_code)
    }

    pub fn is_starttls(&self) -> bool {
        self.request_name == STARTTLS_OID
    }

    pub fn sensitive_values(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (name, values) in &self.entry {
            if SENSITIVE_ATTRIBUTES.contains(&name.to_lowercase().as_str()) {
                for value in values {
                    out.push((name.clone(), value.clone()));
                }
            }
        }
        out
    }
}

fn parse_result(data: &[u8], message: &mut LdapMessage) -> Result<(), BerError> {
    let mut offset = 0usize;
    let (tag, value, next) = read_tlv(data, offset)?;
    offset = next;
    if tag == 0x0A {
        message.result_code = signed_be(&value);
    }
    let (tag, value, next) = read_tlv(data, offset)?;
    offset = next;
    if tag == 0x04 {
        message.matched_dn = decode_text(&value);
    }
    let (tag, value, next) = read_tlv(data, offset)?;
    offset = next;
    if tag == 0x04 {
        message.diagnostic = decode_text(&value);
    }
    while offset < data.len() {
        let (tag, value, next) = read_tlv(data, offset)?;
        offset = next;
        if tag == 0xA3 {
            for (ref_tag, ref_value) in children(&value)? {
                if ref_tag == 0x04 {
                    message.referral.push(decode_text(&ref_value));
                }
            }
        }
    }
    Ok(())
}

fn render_tlv(tag: u8, value: &[u8], depth: usize) -> String {
    if depth > 16 {
        return "…".to_string();
    }
    match tag {
        0xA0 => {
            let mut out = "(&".to_string();
            for (item_tag, item_value) in children(value).unwrap_or_default() {
                out.push_str(&render_tlv(item_tag, &item_value, depth + 1));
            }
            out.push(')');
            out
        }
        0xA1 => {
            let mut out = "(|".to_string();
            for (item_tag, item_value) in children(value).unwrap_or_default() {
                out.push_str(&render_tlv(item_tag, &item_value, depth + 1));
            }
            out.push(')');
            out
        }
        0xA2 => {
            let items = children(value).unwrap_or_default();
            let inner = items
                .first()
                .map(|(item_tag, item_value)| render_tlv(*item_tag, item_value, depth + 1))
                .unwrap_or_default();
            format!("(!{inner})")
        }
        0xA3 | 0xA5 | 0xA6 | 0xA8 => {
            let items = children(value).unwrap_or_default();
            if items.len() >= 2 {
                let attr = decode_text(&items[0].1);
                let assertion = decode_text(&items[1].1);
                let operator = match tag {
                    0xA3 => "=",
                    0xA5 => ">=",
                    0xA6 => "<=",
                    _ => "~=",
                };
                format!("({attr}{operator}{assertion})")
            } else {
                String::new()
            }
        }
        0xA4 => {
            let items = children(value).unwrap_or_default();
            if items.is_empty() {
                return String::new();
            }
            let attr = decode_text(&items[0].1);
            let mut pieces: Vec<String> = Vec::new();
            let mut first_tag = 0u8;
            let mut last_tag = 0u8;
            if items.len() > 1 {
                for (sub_tag, sub_value) in children(&items[1].1).unwrap_or_default() {
                    let kind = sub_tag & 0x1F;
                    if !matches!(kind, 0 | 1 | 2) {
                        continue;
                    }
                    if pieces.is_empty() {
                        first_tag = kind;
                    }
                    last_tag = kind;
                    pieces.push(decode_text(&sub_value));
                }
            }
            if pieces.is_empty() {
                return format!("({attr}=*)");
            }
            let mut part = pieces.join("*");
            if first_tag != 0 {
                part = format!("*{part}");
            }
            if last_tag != 2 {
                part.push('*');
            }
            format!("({attr}={part})")
        }
        0x87 => format!("({}=*)", decode_text(value)),
        0xA9 => {
            let mut attr = String::new();
            let mut matching_rule = String::new();
            let mut match_value = String::new();
            for (item_tag, item_value) in children(value).unwrap_or_default() {
                match item_tag {
                    0x81 => matching_rule = decode_text(&item_value),
                    0x82 => attr = decode_text(&item_value),
                    0x83 => match_value = decode_text(&item_value),
                    _ => {}
                }
            }
            let rule = if matching_rule.is_empty() {
                String::new()
            } else {
                format!(":{matching_rule}")
            };
            format!("({attr}{rule}={match_value})")
        }
        _ => String::new(),
    }
}

fn parse_bind(data: &[u8], message: &mut LdapMessage) -> Result<(), BerError> {
    let mut offset = 0usize;
    let (tag, value, next) = read_tlv(data, offset)?;
    offset = next;
    if tag == 0x02 {
        message.version = signed_be(&value);
    }
    let (tag, value, next) = read_tlv(data, offset)?;
    offset = next;
    if tag == 0x04 {
        message.bind_dn = decode_text(&value);
    }
    if offset >= data.len() {
        return Ok(());
    }
    let (tag, value, _next) = read_tlv(data, offset)?;
    if tag == 0x80 {
        message.password = decode_text(&value);
    } else if tag == 0xA3 {
        let items = children(&value)?;
        if let Some((first_tag, first_value)) = items.first() {
            if *first_tag == 0x04 {
                message.sasl_mechanism = decode_text(first_value);
            }
        }
        if items.len() > 1 {
            message.sasl_credentials = items[1].1.clone();
        }
    }
    Ok(())
}

fn parse_search(data: &[u8], message: &mut LdapMessage) -> Result<(), BerError> {
    let mut offset = 0usize;
    let (tag, value, next) = read_tlv(data, offset)?;
    offset = next;
    if tag == 0x04 {
        message.base = decode_text(&value);
    }
    let (tag, value, next) = read_tlv(data, offset)?;
    offset = next;
    if tag == 0x0A {
        message.scope = match signed_be(&value) {
            0 => "base".into(),
            1 => "one".into(),
            2 => "sub".into(),
            _ => String::new(),
        };
    }
    for _ in 0..4 {
        if offset >= data.len() {
            return Ok(());
        }
        let (_tag, _value, next) = read_tlv(data, offset)?;
        offset = next;
    }
    if offset >= data.len() {
        return Ok(());
    }
    let (filter_tag, filter_value, next) = read_tlv(data, offset)?;
    offset = next;
    message.filter_text = render_tlv(filter_tag, &filter_value, 0);
    if offset < data.len() {
        let (tag, value, _next) = read_tlv(data, offset)?;
        if tag == 0x30 {
            for (item_tag, item_value) in children(&value)? {
                if item_tag == 0x04 {
                    message.attributes.push(decode_text(&item_value));
                }
            }
        }
    }
    Ok(())
}

fn parse_entry(data: &[u8], message: &mut LdapMessage) -> Result<(), BerError> {
    let mut offset = 0usize;
    let (tag, value, next) = read_tlv(data, offset)?;
    offset = next;
    if tag == 0x04 {
        message.object_name = decode_text(&value);
    }
    if offset >= data.len() {
        return Ok(());
    }
    let (tag, value, _next) = read_tlv(data, offset)?;
    if tag != 0x30 {
        return Ok(());
    }
    for (item_tag, item_value) in children(&value)? {
        if item_tag != 0x30 {
            continue;
        }
        let parts = children(&item_value)?;
        if parts.len() < 2 || parts[0].0 != 0x04 {
            continue;
        }
        let name = decode_text(&parts[0].1);
        let mut values: Vec<String> = Vec::new();
        if parts[1].0 == 0x31 {
            for (value_tag, value_value) in children(&parts[1].1)? {
                if value_tag == 0x04 {
                    values.push(decode_text(&value_value));
                }
            }
        } else if parts[1].0 == 0x04 {
            values.push(decode_text(&parts[1].1));
        }
        if let Some((_, existing)) = message.entry.iter_mut().find(|(key, _)| *key == name) {
            existing.extend(values);
        } else {
            message.entry.push((name, values));
        }
    }
    Ok(())
}

fn parse_message(data: &[u8], offset: usize) -> Result<(LdapMessage, usize), BerError> {
    let start = offset;
    let (tag, value, end) = read_tlv(data, offset)?;
    if tag != 0x30 {
        return Err(BerError("LDAPMessage is not a SEQUENCE".into()));
    }
    let mut message = LdapMessage::new();
    message.offset = start;
    let mut inner = 0usize;
    let (id_tag, id_value, next) = read_tlv(&value, inner)?;
    inner = next;
    if id_tag != 0x02 {
        return Err(BerError("LDAPMessage without messageID".into()));
    }
    message.message_id = signed_be(&id_value);
    let (op_tag, op_value, _inner) = read_tlv(&value, inner)?;
    message.op = op_name(op_tag);
    let result = match op_tag {
        0x60 => parse_bind(&op_value, &mut message),
        0x61 => parse_result(&op_value, &mut message),
        0x63 => parse_search(&op_value, &mut message),
        0x64 => parse_entry(&op_value, &mut message),
        0x65 | 0x67 | 0x69 | 0x6B | 0x6D | 0x6F => parse_result(&op_value, &mut message),
        0x77 => {
            let mut res = Ok(());
            match children(&op_value) {
                Ok(parts) => {
                    if let Some((part_tag, part_value)) = parts.first() {
                        if *part_tag == 0x80 {
                            message.request_name = decode_text(part_value);
                        }
                    }
                    if parts.len() > 1 && parts[1].0 == 0x81 {
                        message.request_value = parts[1].1.clone();
                    }
                }
                Err(err) => res = Err(err),
            }
            res
        }
        0x78 => {
            let mut res = parse_result(&op_value, &mut message);
            if res.is_ok() {
                match children(&op_value) {
                    Ok(parts) => {
                        for (part_tag, part_value) in parts {
                            if part_tag == 0x8A {
                                message.response_name = decode_text(&part_value);
                            } else if part_tag == 0x8B {
                                message.response_value = part_value;
                            }
                        }
                    }
                    Err(err) => res = Err(err),
                }
            }
            res
        }
        _ => Ok(()),
    };
    let _ = result;
    Ok((message, end))
}

pub fn parse_messages(data: &[u8], max_messages: usize) -> Vec<LdapMessage> {
    let mut messages = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() && messages.len() < max_messages {
        match parse_message(data, offset) {
            Err(_) => {
                offset += 1;
                continue;
            }
            Ok((message, end)) => {
                if end <= offset {
                    break;
                }
                messages.push(message);
                offset = end;
            }
        }
    }
    messages
}

pub fn looks_like_ldap(data: &[u8]) -> bool {
    if data.len() < 8 || data[0] != 0x30 {
        return false;
    }
    match parse_message(data, 0) {
        Ok((_message, end)) => end > 0,
        Err(_) => false,
    }
}

pub fn entry_lines(message: &LdapMessage, limit: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for (name, values) in &message.entry {
        for value in values.iter().take(limit) {
            lines.push(format!("{name}: {value}"));
        }
    }
    lines
}

fn scan_flags(
    ctx: &mut FeatureContext,
    seen: &mut HashSet<(String, String)>,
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
    let streams = matched_streams(ctx, "ldap");
    if streams.is_empty() {
        ctx.report("没有发现 LDAP 流量", "warn");
        return;
    }
    report_non_default(ctx, &streams, "LDAP", "ldap");

    let mut queries: Vec<String> = Vec::new();
    let mut entries: Vec<String> = Vec::new();
    let mut binds = 0usize;
    let mut sasl = 0usize;
    let mut starttls = 0usize;
    let mut sensitive = 0usize;
    let mut listed = 0usize;
    let mut seen_flags: HashSet<(String, String)> = HashSet::new();
    let mut seen_creds: HashSet<(String, String)> = HashSet::new();
    let stream_count = streams.len();

    for (index, stream) in streams.iter().enumerate() {
        if ctx.check_cancel().is_err() {
            return;
        }
        ctx.set_progress((index as f64 / stream_count as f64 * 90.0) as i32);
        if stream.gaps > 0 {
            ctx.report(
                &format!(
                    "LDAP 流 {} 存在 {} 处序列空洞，解析结果可能不完整",
                    stream.stream, stream.gaps
                ),
                "warn",
            );
        }
        if stream.truncated {
            ctx.report(&format!("LDAP 流 {} 超出重组上限，已截断", stream.stream), "warn");
        }
        let direction = stream.direction();
        for message in parse_messages(&stream.data, 20_000) {
            if ctx.check_cancel().is_err() {
                return;
            }
            let frame = stream.frame_at(message.offset);
            match message.op.as_str() {
                "BindRequest" => {
                    if !message.sasl_mechanism.is_empty() {
                        sasl += 1;
                        let dn = if message.bind_dn.is_empty() {
                            "-"
                        } else {
                            message.bind_dn.as_str()
                        };
                        ctx.report(
                            &format!(
                                "帧 {frame} LDAP SASL 绑定 [{direction}] DN={dn} 机制={}",
                                message.sasl_mechanism
                            ),
                            "info",
                        );
                        let mut extra = std::collections::BTreeMap::new();
                        extra.insert("protocol".into(), "ldap".into());
                        extra.insert("mechanism".into(), message.sasl_mechanism.clone());
                        ctx.add_finding(
                            "protocol",
                            &format!("LDAP SASL 绑定 {dn} ({})", message.sasl_mechanism),
                            &frame,
                            "",
                            "info",
                            Some(extra),
                        );
                        if !message.sasl_credentials.is_empty()
                            && printable_ratio(&message.sasl_credentials) > 0.7
                        {
                            let text = payload_text_bytes(&message.sasl_credentials);
                            if !text.is_empty() {
                                let account = if message.bind_dn.is_empty() {
                                    "-".to_string()
                                } else {
                                    message.bind_dn.clone()
                                };
                                let summary = format!("LDAP SASL {account}:{text}");
                                ctx.report(&format!("凭据: {summary}"), "good");
                                let mut extra = std::collections::BTreeMap::new();
                                extra.insert("protocol".into(), "ldap".into());
                                extra.insert("account".into(), account.clone());
                                extra.insert("secret".into(), text.clone());
                                extra.insert("password".into(), text.clone());
                                ctx.add_finding(
                                    "credential",
                                    &summary,
                                    &frame,
                                    &message.sasl_mechanism,
                                    "good",
                                    Some(extra),
                                );
                            }
                        }
                    } else if !message.bind_dn.is_empty() || !message.password.is_empty() {
                        binds += 1;
                        ctx.report(
                            &format!(
                                "帧 {frame} LDAP 简单绑定 [{direction}] DN={}",
                                message.bind_dn
                            ),
                            "good",
                        );
                        if !message.password.is_empty() {
                            ctx.report(&format!("  绑定密码: {}", message.password), "good");
                            ctx.report(
                                &format!("凭据: LDAP {}:{}", message.bind_dn, message.password),
                                "good",
                            );
                        }
                        let key = (message.bind_dn.clone(), message.password.clone());
                        if seen_creds.insert(key) {
                            let mut extra = std::collections::BTreeMap::new();
                            extra.insert("protocol".into(), "ldap".into());
                            extra.insert("account".into(), message.bind_dn.clone());
                            extra.insert("secret".into(), message.password.clone());
                            extra.insert("password".into(), message.password.clone());
                            ctx.add_finding(
                                "credential",
                                &format!(
                                    "LDAP 绑定 {}:{}",
                                    message.bind_dn,
                                    if message.password.is_empty() {
                                        "-"
                                    } else {
                                        message.password.as_str()
                                    }
                                ),
                                &frame,
                                &format!(
                                    "DN={} password={}",
                                    message.bind_dn, message.password
                                ),
                                "good",
                                Some(extra),
                            );
                        }
                    } else {
                        ctx.report(
                            &format!(
                                "帧 {frame} LDAP 匿名/空密码绑定 {}",
                                if message.bind_dn.is_empty() {
                                    "-"
                                } else {
                                    message.bind_dn.as_str()
                                }
                            ),
                            "info",
                        );
                    }
                }
                "BindResponse" => {
                    if message.result_code != 0 && message.result_code != -1 {
                        ctx.report(
                            &format!(
                                "帧 {frame} LDAP 绑定失败 {} {}",
                                message.result_name(),
                                clean_cell(&message.diagnostic, 160)
                            ),
                            "warn",
                        );
                        let mut extra = std::collections::BTreeMap::new();
                        extra.insert("protocol".into(), "ldap".into());
                        ctx.add_finding(
                            "protocol",
                            &format!("LDAP 绑定失败 {}", message.result_name()),
                            &frame,
                            &clean_cell(&message.diagnostic, 300),
                            "warn",
                            Some(extra),
                        );
                    } else if message.result_code == 0 {
                        ctx.report(
                            &format!("帧 {frame} LDAP 绑定结果: {}", message.result_name()),
                            "good",
                        );
                    }
                }
                "SearchRequest" => {
                    let mut line = format!(
                        "帧 {frame} LDAP 查询 [{direction}] base={} scope={} filter={}",
                        if message.base.is_empty() { "-" } else { &message.base },
                        message.scope,
                        if message.filter_text.is_empty() {
                            "-"
                        } else {
                            &message.filter_text
                        }
                    );
                    if !message.attributes.is_empty() {
                        line.push_str(&format!(
                            " attrs={}",
                            message
                                .attributes
                                .iter()
                                .take(20)
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(",")
                        ));
                    }
                    ctx.report(&line, "info");
                    queries.push(line);
                    scan_flags(
                        ctx,
                        &mut seen_flags,
                        &message.filter_text,
                        &frame,
                        "LDAP 查询过滤器",
                    );
                }
                "SearchResultEntry" => {
                    let all_lines = entry_lines(&message, 40);
                    let values = entry_lines(&message, 30);
                    let head = format!(
                        "帧 {frame} LDAP 条目 [{direction}] DN={}",
                        message.object_name
                    );
                    ctx.report(&head, "info");
                    ctx.report(
                        &format!("[{frame}] LDAP 条目 {}", message.object_name),
                        "good",
                    );
                    for value in values.iter().take(8) {
                        ctx.report(&format!("  {}", clean_cell(value, 200)), "info");
                    }
                    let text = format!("{head}\n{}", values.join("\n"));
                    entries.push(text.clone());
                    if listed < MAX_LISTED_ENTRIES {
                        listed += 1;
                        let mut extra = std::collections::BTreeMap::new();
                        extra.insert("protocol".into(), "ldap".into());
                        extra.insert("dn".into(), message.object_name.clone());
                        ctx.add_finding(
                            "protocol",
                            &format!(
                                "LDAP 条目 {} ({} 个属性)",
                                message.object_name,
                                values.len()
                            ),
                            &frame,
                            &clean_cell(&text, 2000),
                            "info",
                            Some(extra),
                        );
                    }
                    for line in &all_lines {
                        scan_flags(
                            ctx,
                            &mut seen_flags,
                            line,
                            &frame,
                            &format!("LDAP 条目 {}", message.object_name),
                        );
                    }
                    let pairs = message.sensitive_values();
                    if !pairs.is_empty() {
                        sensitive += 1;
                        let detail = pairs
                            .iter()
                            .take(10)
                            .map(|(name, value)| format!("{name}={value}"))
                            .collect::<Vec<_>>()
                            .join("; ");
                        ctx.report(
                            &format!("  敏感属性: {}", clean_cell(&detail, 300)),
                            "good",
                        );
                        let mut extra = std::collections::BTreeMap::new();
                        extra.insert("protocol".into(), "ldap".into());
                        extra.insert("dn".into(), message.object_name.clone());
                        extra.insert("account".into(), message.object_name.clone());
                        extra.insert("secret".into(), pairs[0].1.clone());
                        ctx.add_finding(
                            "credential",
                            &format!("LDAP 敏感属性 {}", message.object_name),
                            &frame,
                            &detail,
                            "good",
                            Some(extra),
                        );
                        for (name, value) in &pairs {
                            ctx.report(
                                &format!("  敏感属性 {name}: {}", clean_cell(value, 120)),
                                "warn",
                            );
                            let mut extra = std::collections::BTreeMap::new();
                            extra.insert("protocol".into(), "ldap".into());
                            extra.insert("account".into(), message.object_name.clone());
                            extra.insert("secret".into(), value.clone());
                            extra.insert("password".into(), value.clone());
                            ctx.add_finding(
                                "credential",
                                &format!("LDAP {name} {value}"),
                                &frame,
                                &format!("DN {}", message.object_name),
                                "good",
                                Some(extra),
                            );
                        }
                    }
                }
                "SearchResultDone" => {
                    if message.result_code != 0 && message.result_code != -1 {
                        let mut text = format!(
                            "帧 {frame} LDAP 搜索结束: {}",
                            message.result_name()
                        );
                        if !message.diagnostic.is_empty() {
                            text.push_str(&format!(
                                " · {}",
                                clean_cell(&message.diagnostic, 160)
                            ));
                        }
                        ctx.report(&text, "warn");
                    }
                }
                "ExtendedRequest" if message.is_starttls() => {
                    starttls += 1;
                    ctx.report(
                        &format!(
                            "帧 {frame} 检测到 LDAP StartTLS 请求，后续流量为 TLS 加密，明文解析到此为止"
                        ),
                        "warn",
                    );
                    let mut extra = std::collections::BTreeMap::new();
                    extra.insert("protocol".into(), "ldap".into());
                    extra.insert("oid".into(), STARTTLS_OID.into());
                    ctx.add_finding(
                        "protocol",
                        "LDAP StartTLS 加密升级",
                        &frame,
                        "",
                        "warn",
                        Some(extra),
                    );
                }
                "ExtendedResponse" => {
                    if !message.response_name.is_empty() {
                        ctx.report(
                            &format!("帧 {frame} LDAP 扩展响应 {}", message.response_name),
                            "info",
                        );
                    }
                    if message.result_code != 0 && message.result_code != -1 {
                        ctx.report(
                            &format!(
                                "帧 {frame} LDAP 扩展操作失败: {}",
                                message.result_name()
                            ),
                            "warn",
                        );
                    }
                }
                "UnbindRequest" => {
                    ctx.report(&format!("帧 {frame} LDAP Unbind [{direction}]"), "debug");
                }
                _ => {}
            }
            for referral in &message.referral {
                ctx.report(
                    &format!("帧 {frame} LDAP 引用: {}", clean_cell(referral, 240)),
                    "info",
                );
            }
        }
    }

    ctx.report(
        &format!(
            "LDAP 消息统计: 绑定={binds} SASL={sasl} 查询={} 条目={} StartTLS={starttls}",
            queries.len(),
            entries.len()
        ),
        "info",
    );
    if sensitive > 0 {
        ctx.report(
            &format!("发现 {sensitive} 个含敏感属性的条目（userPassword/LAPS 等）"),
            "good",
        );
    }
    if !queries.is_empty() {
        let text = format!("{}\n", queries.join("\n"));
        let _ = ctx.write_output("ldap_searches.txt", text.as_bytes());
    }
    if !entries.is_empty() {
        let text = format!("{}\n", entries.join("\n\n"));
        let _ = ctx.write_output("ldap_entries.txt", text.as_bytes());
    }
    if starttls > 0 {
        ctx.report(
            "该抓包包含 StartTLS：如需解析 TLS 之后的 LDAP，请配合 TLS 流量解密功能",
            "info",
        );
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
            out.push(0x81);
            out.push(value.len() as u8);
        }
        out.extend_from_slice(value);
        out
    }

    fn int(value: i64) -> Vec<u8> {
        tlv(0x02, &[value as u8])
    }

    #[test]
    fn parses_simple_bind_and_entry() {
        let mut bind = int(3);
        bind.extend_from_slice(&tlv(0x04, b"cn=admin,dc=ctf,dc=local"));
        bind.extend_from_slice(&tlv(0x80, b"ldap_pass"));
        let mut msg = int(1);
        msg.extend_from_slice(&tlv(0x60, &bind));
        let data = tlv(0x30, &msg);
        let messages = parse_messages(&data, 100);
        assert_eq!(messages.len(), 1);
        let message = &messages[0];
        assert_eq!(message.op, "BindRequest");
        assert_eq!(message.bind_dn, "cn=admin,dc=ctf,dc=local");
        assert_eq!(message.password, "ldap_pass");

        let mut entry_body = tlv(0x04, b"cn=alice,dc=ctf,dc=local");
        let mut attrs = Vec::new();
        let mut attr = tlv(0x04, b"sAMAccountName");
        attr.extend_from_slice(&tlv(0x31, &tlv(0x04, b"alice")));
        attrs.extend_from_slice(&tlv(0x30, &attr));
        let mut attr2 = tlv(0x04, b"userPassword");
        attr2.extend_from_slice(&tlv(0x31, &tlv(0x04, b"P@ssw0rd")));
        attrs.extend_from_slice(&tlv(0x30, &attr2));
        entry_body.extend_from_slice(&tlv(0x30, &attrs));
        let mut msg = int(2);
        msg.extend_from_slice(&tlv(0x64, &entry_body));
        let data = tlv(0x30, &msg);
        let messages = parse_messages(&data, 100);
        assert_eq!(messages[0].op, "SearchResultEntry");
        assert_eq!(messages[0].object_name, "cn=alice,dc=ctf,dc=local");
        let lines = entry_lines(&messages[0], 40);
        assert!(lines.contains(&"userPassword: P@ssw0rd".to_string()));
        let sensitive = messages[0].sensitive_values();
        assert_eq!(sensitive.len(), 1);
    }

    #[test]
    fn renders_filters_and_starttls() {
        let eq = tlv(
            0xA3,
            &[tlv(0x04, b"objectClass"), tlv(0x04, b"person")].concat(),
        );
        assert_eq!(render_tlv(0xA3, &children(&eq).unwrap()[0].1, 0), "(objectClass=person)");
        let present = tlv(0x87, b"objectClass");
        assert_eq!(render_tlv(0x87, b"objectClass", 0), "(objectClass=*)");
        let _ = present;

        let mut ext = tlv(0x80, STARTTLS_OID.as_bytes());
        ext.extend_from_slice(&tlv(0x81, b""));
        let mut msg = int(3);
        msg.extend_from_slice(&tlv(0x77, &ext));
        let data = tlv(0x30, &msg);
        let messages = parse_messages(&data, 100);
        assert!(messages[0].is_starttls());
    }

    #[test]
    fn skips_garbage_and_truncated() {
        let data = b"\xff\xff\xff\x30\x05\x02\x01";
        let messages = parse_messages(data, 100);
        assert!(messages.is_empty());
    }
}
