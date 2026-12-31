//! Redis RESP2/RESP3 parsing and feature analysis.
//!
//! Port of ``fnet/utils/redis.py`` and ``fnet/features/redis.py``.

use std::collections::HashSet;
use std::sync::OnceLock;

use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use regex::Regex;

use crate::common::clean_cell;
use crate::streams::{matched_streams, report_non_default};

const MAX_LISTED_COMMANDS: usize = 400;

pub const COMMANDS: &[&str] = &[
    "AUTH", "HELLO", "SELECT", "GET", "SET", "SETEX", "PSETEX", "MSET", "MGET",
    "DEL", "EXISTS", "HGET", "HSET", "HGETALL", "LPUSH", "RPUSH", "LRANGE",
    "SADD", "SMEMBERS", "CONFIG", "INFO", "KEYS", "SCAN", "EVAL", "EVALSHA",
    "SCRIPT", "FLUSHALL", "FLUSHDB", "CLIENT", "ACL", "MONITOR", "SUBSCRIBE",
    "UNSUBSCRIBE", "PSUBSCRIBE", "PUNSUBSCRIBE", "PUBLISH", "PUBSUB", "PING",
    "COMMAND", "CLUSTER", "READONLY", "READWRITE", "ASKING", "MULTI", "EXEC",
    "DISCARD", "WATCH", "UNWATCH", "TTL", "EXPIRE", "TYPE", "DBSIZE", "SORT",
    "XADD", "XREAD", "XINFO",
];

pub const PUBSUB_COMMANDS: &[&str] = &[
    "SUBSCRIBE", "UNSUBSCRIBE", "PSUBSCRIBE", "PUNSUBSCRIBE", "PUBLISH", "PUBSUB",
    "SSUBSCRIBE", "SUNSUBSCRIBE",
];

const MAX_VALUE_DEPTH: usize = 32;

#[derive(Debug, Clone)]
pub enum RespValue {
    Simple(String),
    Error(String),
    Integer(i64),
    IntegerRaw(String),
    Double(f64),
    DoubleRaw(String),
    BigInt(String),
    Boolean(bool),
    Null,
    Bulk(String),
    Verbatim(String),
    Inline(String),
    Array(Vec<RespValue>),
    Set(Vec<RespValue>),
    Push(Vec<RespValue>),
    Map(Vec<(String, RespValue)>),
    Attribute(Vec<(String, RespValue)>),
    Raw(String),
}

impl RespValue {
    fn kind_name(&self) -> &'static str {
        match self {
            RespValue::Simple(_) => "simple",
            RespValue::Error(_) => "error",
            RespValue::Integer(_) => "integer",
            RespValue::IntegerRaw(_) => "integer",
            RespValue::Double(_) => "double",
            RespValue::DoubleRaw(_) => "double",
            RespValue::BigInt(_) => "bigint",
            RespValue::Boolean(_) => "boolean",
            RespValue::Null => "null",
            RespValue::Bulk(_) => "bulk",
            RespValue::Verbatim(_) => "verbatim",
            RespValue::Inline(_) => "inline",
            RespValue::Array(_) => "array",
            RespValue::Set(_) => "set",
            RespValue::Push(_) => "push",
            RespValue::Map(_) => "map",
            RespValue::Attribute(_) => "attribute",
            RespValue::Raw(_) => "raw",
        }
    }

    pub fn python_str(&self) -> String {
        match self {
            RespValue::Simple(text)
            | RespValue::Error(text)
            | RespValue::Bulk(text)
            | RespValue::Verbatim(text)
            | RespValue::Inline(text)
            | RespValue::BigInt(text)
            | RespValue::IntegerRaw(text)
            | RespValue::DoubleRaw(text)
            | RespValue::Raw(text) => text.clone(),
            RespValue::Integer(value) => value.to_string(),
            RespValue::Double(value) => python_float_str(*value),
            RespValue::Boolean(value) => {
                if *value { "True" } else { "False" }.to_string()
            }
            RespValue::Null => "None".to_string(),
            RespValue::Array(items) | RespValue::Set(items) | RespValue::Push(items) => {
                let parts: Vec<String> = items.iter().map(py_repr).collect();
                format!("[{}]", parts.join(", "))
            }
            RespValue::Map(pairs) | RespValue::Attribute(pairs) => {
                let parts: Vec<String> = pairs
                    .iter()
                    .map(|(key, value)| format!("{}: {}", py_repr_str(key), py_repr(value)))
                    .collect();
                format!("{{{}}}", parts.join(", "))
            }
        }
    }
}

fn python_float_str(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 { "inf" } else { "-inf" }.to_string();
    }
    if value.fract() == 0.0 {
        format!("{value:.1}")
    } else {
        value.to_string()
    }
}

fn py_repr_str(text: &str) -> String {
    let escaped = text.replace('\\', "\\\\").replace('\'', "\\'");
    format!("'{escaped}'")
}

fn py_repr(value: &RespValue) -> String {
    match value {
        RespValue::Simple(text)
        | RespValue::Error(text)
        | RespValue::Bulk(text)
        | RespValue::Verbatim(text)
        | RespValue::Inline(text)
        | RespValue::BigInt(text)
        | RespValue::IntegerRaw(text)
        | RespValue::DoubleRaw(text)
        | RespValue::Raw(text) => py_repr_str(text),
        other => other.python_str(),
    }
}

#[derive(Debug, Clone)]
pub struct RedisMessage {
    pub kind: String,
    pub name: String,
    pub args: Vec<String>,
    pub value: RespValue,
    pub offset: usize,
    pub frame: String,
    pub raw: Vec<u8>,
}

impl RedisMessage {
    pub fn command(&self) -> String {
        if let Some(first) = self.args.first() {
            first.to_uppercase()
        } else {
            self.name.to_uppercase()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RespError(pub String);

fn line(data: &[u8], index: usize) -> Result<(&[u8], usize), RespError> {
    let rest = data.get(index..).unwrap_or(&[]);
    if let Some(pos) = rest.windows(2).position(|window| window == b"\r\n") {
        Ok((&rest[..pos], index + pos + 2))
    } else {
        Err(RespError("unterminated RESP line".into()))
    }
}

fn parse_int_bytes(bytes: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    text.parse::<i64>().ok()
}

fn bulk(data: &[u8], index: usize) -> Result<(Vec<u8>, usize), RespError> {
    let (head, cursor) = line(data, index)?;
    let length = parse_int_bytes(head).ok_or_else(|| RespError("bad RESP bulk length".into()))?;
    if length < 0 {
        return Ok((Vec::new(), cursor));
    }
    let length = length as usize;
    let end = cursor.saturating_add(length);
    if end > data.len() {
        return Err(RespError("truncated RESP bulk string".into()));
    }
    let payload = data[cursor..end].to_vec();
    let next = if data.len() >= end + 2 && &data[end..end + 2] == b"\r\n" {
        end + 2
    } else {
        end
    };
    Ok((payload, next))
}

struct Parsed {
    value: RespValue,
    start: usize,
    end: usize,
}

fn parse_value(data: &[u8], index: usize, depth: usize) -> Result<Parsed, RespError> {
    if depth > MAX_VALUE_DEPTH {
        return Err(RespError("RESP nesting too deep".into()));
    }
    if index >= data.len() {
        return Err(RespError("empty RESP value".into()));
    }
    let marker = data[index];
    let start = index;
    if matches!(marker, b'*' | b'~' | b'>') {
        let (head, mut cursor) = line(data, index + 1)?;
        let count = parse_int_bytes(head)
            .ok_or_else(|| RespError("bad RESP aggregate length".into()))?;
        if count < 0 {
            return Ok(Parsed {
                value: RespValue::Array(Vec::new()),
                start,
                end: cursor,
            });
        }
        if count > 1_000_000 {
            return Err(RespError("RESP aggregate too large".into()));
        }
        let mut items = Vec::new();
        for _ in 0..count {
            let item = parse_value(data, cursor, depth + 1)?;
            items.push(item.value);
            cursor = item.end;
        }
        let value = match marker {
            b'*' => RespValue::Array(items),
            b'~' => RespValue::Set(items),
            _ => RespValue::Push(items),
        };
        return Ok(Parsed {
            value,
            start,
            end: cursor,
        });
    }
    if marker == b'%' {
        let (head, mut cursor) = line(data, index + 1)?;
        let count = if head.is_empty() {
            0
        } else {
            parse_int_bytes(head).ok_or_else(|| RespError("bad RESP map length".into()))?
        };
        let mut pairs_values: Vec<RespValue> = Vec::new();
        for _ in 0..(count.max(0) * 2) {
            let item = parse_value(data, cursor, depth + 1)?;
            pairs_values.push(item.value);
            cursor = item.end;
        }
        let mut pairs: Vec<(String, RespValue)> = Vec::new();
        let mut position = 0usize;
        while position + 1 < pairs_values.len() {
            let key = pairs_values[position].python_str();
            pairs.push((key, pairs_values[position + 1].clone()));
            position += 2;
        }
        return Ok(Parsed {
            value: RespValue::Map(pairs),
            start,
            end: cursor,
        });
    }
    if marker == b'|' {
        let (head, mut cursor) = line(data, index + 1)?;
        let count = if head.is_empty() {
            0
        } else {
            parse_int_bytes(head).ok_or_else(|| RespError("bad RESP attribute length".into()))?
        };
        for _ in 0..(count.max(0) * 2) {
            let item = parse_value(data, cursor, depth + 1)?;
            cursor = item.end;
        }
        return Ok(Parsed {
            value: RespValue::Attribute(Vec::new()),
            start,
            end: cursor,
        });
    }
    if matches!(marker, b'+' | b'-' | b':' | b',' | b'(' | b'#') {
        let (text_bytes, cursor) = line(data, index + 1)?;
        let text = String::from_utf8_lossy(text_bytes).to_string();
        let value = match marker {
            b'+' => RespValue::Simple(text),
            b'-' => RespValue::Error(text),
            b':' => match text.trim().parse::<i64>() {
                Ok(number) => RespValue::Integer(number),
                Err(_) => RespValue::IntegerRaw(text),
            },
            b',' => match text.trim().parse::<f64>() {
                Ok(number) => RespValue::Double(number),
                Err(_) => RespValue::DoubleRaw(text),
            },
            b'(' => RespValue::BigInt(text),
            _ => RespValue::Boolean(text == "t"),
        };
        return Ok(Parsed {
            value,
            start,
            end: cursor,
        });
    }
    if marker == b'_' {
        return Ok(Parsed {
            value: RespValue::Null,
            start,
            end: index + 2,
        });
    }
    if marker == b'$' || marker == b'!' {
        let (payload, cursor) = bulk(data, index + 1)?;
        let text = String::from_utf8_lossy(&payload).to_string();
        let value = if marker == b'$' {
            RespValue::Bulk(text)
        } else {
            RespValue::Error(text)
        };
        return Ok(Parsed {
            value,
            start,
            end: cursor,
        });
    }
    if marker == b'=' {
        let (payload, cursor) = bulk(data, index + 1)?;
        let text = if payload.len() >= 4 {
            String::from_utf8_lossy(&payload[4..]).to_string()
        } else {
            String::new()
        };
        return Ok(Parsed {
            value: RespValue::Verbatim(text),
            start,
            end: cursor,
        });
    }
    let (line_bytes, cursor) = line(data, index)?;
    let text = String::from_utf8_lossy(line_bytes).trim().to_string();
    Ok(Parsed {
        value: RespValue::Inline(text),
        start,
        end: cursor,
    })
}

fn strings_from_values(values: &[RespValue]) -> Vec<String> {
    values
        .iter()
        .map(|value| match value {
            RespValue::Simple(text)
            | RespValue::Bulk(text)
            | RespValue::Error(text)
            | RespValue::Verbatim(text)
            | RespValue::Inline(text)
            | RespValue::BigInt(text)
            | RespValue::IntegerRaw(text)
            | RespValue::DoubleRaw(text)
            | RespValue::Raw(text) => text.clone(),
            RespValue::Null => String::new(),
            RespValue::Boolean(flag) => if *flag { "1" } else { "0" }.to_string(),
            RespValue::Integer(number) => number.to_string(),
            RespValue::Double(number) => python_float_str(*number),
            other => other.python_str(),
        })
        .collect()
}

fn command_word_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z]{2,24}$").unwrap())
}

fn is_command_word(word: &str) -> bool {
    COMMANDS.contains(&word.to_uppercase().as_str()) || command_word_re().is_match(word)
}

pub fn parse_messages<F: Fn(usize) -> String>(data: &[u8], frame_lookup: Option<&F>) -> Vec<RedisMessage> {
    let mut messages = Vec::new();
    let mut index = 0usize;
    let size = data.len();
    while index < size {
        while index < size && matches!(data[index], b'\r' | b'\n' | b' ' | b'\t') {
            index += 1;
        }
        if index >= size {
            break;
        }
        let parsed = match parse_value(data, index, 0) {
            Ok(value) => value,
            Err(_) => break,
        };
        let frame = frame_lookup.map(|lookup| lookup(index)).unwrap_or_default();
        let end = parsed.end.min(size);
        let raw = data[parsed.start.min(size)..end].to_vec();
        match &parsed.value {
            RespValue::Array(items) | RespValue::Set(items) | RespValue::Push(items) => {
                let args = strings_from_values(items);
                let kind = if matches!(parsed.value, RespValue::Push(_)) {
                    "push"
                } else if !args.is_empty() && is_command_word(&args[0]) {
                    "command"
                } else {
                    "reply"
                };
                messages.push(RedisMessage {
                    kind: kind.to_string(),
                    name: args.first().cloned().unwrap_or_default(),
                    args,
                    value: parsed.value.clone(),
                    offset: parsed.start,
                    frame,
                    raw,
                });
            }
            RespValue::Inline(text) => {
                if !text.is_empty() {
                    let args: Vec<String> = text.split_whitespace().map(str::to_string).collect();
                    if !args.is_empty() {
                        let command = args[0].to_uppercase();
                        let kind = if is_command_word(&command) {
                            "command"
                        } else {
                            "inline"
                        };
                        messages.push(RedisMessage {
                            kind: kind.to_string(),
                            name: args[0].clone(),
                            args,
                            value: parsed.value.clone(),
                            offset: parsed.start,
                            frame,
                            raw,
                        });
                    }
                }
            }
            RespValue::Error(text) => {
                messages.push(RedisMessage {
                    kind: "error".to_string(),
                    name: text.clone(),
                    args: Vec::new(),
                    value: parsed.value.clone(),
                    offset: parsed.start,
                    frame,
                    raw,
                });
            }
            RespValue::Simple(_)
            | RespValue::Bulk(_)
            | RespValue::Verbatim(_)
            | RespValue::Integer(_)
            | RespValue::IntegerRaw(_)
            | RespValue::Double(_)
            | RespValue::DoubleRaw(_)
            | RespValue::Boolean(_)
            | RespValue::Null
            | RespValue::Map(_) => {
                let name = parsed.value.kind_name().to_string();
                messages.push(RedisMessage {
                    kind: "reply".to_string(),
                    name,
                    args: Vec::new(),
                    value: parsed.value.clone(),
                    offset: parsed.start,
                    frame,
                    raw,
                });
            }
            RespValue::Attribute(_) | RespValue::BigInt(_) | RespValue::Raw(_) => {}
        }
        if parsed.end <= index {
            break;
        }
        index = parsed.end;
    }
    messages
}

pub fn commands(messages: &[RedisMessage]) -> Vec<&RedisMessage> {
    messages
        .iter()
        .filter(|item| item.kind == "command")
        .collect()
}

pub fn command_counts(messages: &[RedisMessage]) -> Vec<(String, usize)> {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for item in commands(messages) {
        let name = item.command();
        if let Some((_, count)) = counts.iter_mut().find(|(key, _)| *key == name) {
            *count += 1;
        } else {
            counts.push((name, 1));
        }
    }
    counts
}

#[derive(Debug, Clone, Default)]
pub struct AuthEvent {
    pub kind: String,
    pub frame: String,
    pub account: String,
    pub secret: String,
    pub detail: String,
}

pub fn auth_events(messages: &[RedisMessage]) -> Vec<AuthEvent> {
    let mut events = Vec::new();
    for item in commands(messages) {
        let command = item.command();
        let args = &item.args;
        if command == "AUTH" && args.len() >= 2 {
            if args.len() >= 3 {
                events.push(AuthEvent {
                    kind: "auth".into(),
                    frame: item.frame.clone(),
                    account: args[1].clone(),
                    secret: args[2].clone(),
                    detail: "AUTH user password".into(),
                });
            } else {
                events.push(AuthEvent {
                    kind: "auth".into(),
                    frame: item.frame.clone(),
                    account: String::new(),
                    secret: args[1].clone(),
                    detail: "AUTH password".into(),
                });
            }
        } else if command == "HELLO" {
            if let Some(index) = args.iter().position(|value| value.to_uppercase() == "AUTH") {
                if args.len() > index + 1 {
                    if args.len() > index + 2 {
                        events.push(AuthEvent {
                            kind: "auth".into(),
                            frame: item.frame.clone(),
                            account: args[index + 1].clone(),
                            secret: args[index + 2].clone(),
                            detail: "HELLO AUTH".into(),
                        });
                    } else {
                        events.push(AuthEvent {
                            kind: "auth".into(),
                            frame: item.frame.clone(),
                            account: String::new(),
                            secret: args[index + 1].clone(),
                            detail: "HELLO AUTH".into(),
                        });
                    }
                }
            }
        } else if command == "CONFIG"
            && args.len() >= 4
            && args[1].to_lowercase() == "set"
            && args[2].to_lowercase().contains("requirepass")
        {
            events.push(AuthEvent {
                kind: "requirepass".into(),
                frame: item.frame.clone(),
                account: String::new(),
                secret: args[3].clone(),
                detail: "CONFIG SET requirepass".into(),
            });
        }
    }
    events
}

#[derive(Debug, Clone, Default)]
pub struct AclChange {
    pub frame: String,
    pub action: String,
    pub user: String,
    pub rules: Vec<String>,
    pub command: String,
}

pub fn acl_changes(messages: &[RedisMessage]) -> Vec<AclChange> {
    let mut changes = Vec::new();
    for item in commands(messages) {
        if item.command() != "ACL" || item.args.len() < 2 {
            continue;
        }
        let action = item.args[1].to_uppercase();
        if matches!(
            action.as_str(),
            "SETUSER" | "DELUSER" | "GETUSER" | "LIST" | "WHOAMI" | "USERS" | "CAT"
                | "GENPASS" | "LOG"
        ) {
            let target = item.args.get(2).cloned().unwrap_or_default();
            let rules = if action == "SETUSER" && item.args.len() > 3 {
                item.args[3..].to_vec()
            } else {
                Vec::new()
            };
            let command = item
                .args
                .iter()
                .take(12)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
            changes.push(AclChange {
                frame: item.frame.clone(),
                action,
                user: target,
                rules,
                command,
            });
        }
    }
    changes
}

#[derive(Debug, Clone, Default)]
pub struct ClusterRedirect {
    pub frame: String,
    pub kind: String,
    pub slot: i64,
    pub host: String,
    pub port: String,
}

fn redirect_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(MOVED|ASK)\s+(\d+)\s+(\S+)$").unwrap())
}

pub fn cluster_redirects(messages: &[RedisMessage]) -> Vec<ClusterRedirect> {
    let mut redirects = Vec::new();
    for item in messages {
        if item.kind != "error" {
            continue;
        }
        let text = item.value.python_str();
        let text = text.trim();
        let Some(caps) = redirect_re().captures(text) else {
            continue;
        };
        let target = &caps[3];
        let (host, port) = match target.rsplit_once(':') {
            Some((host, port)) => (host.to_string(), port.to_string()),
            None => (String::new(), target.to_string()),
        };
        redirects.push(ClusterRedirect {
            frame: item.frame.clone(),
            kind: caps[1].to_uppercase(),
            slot: caps[2].parse().unwrap_or(0),
            host,
            port,
        });
    }
    redirects
}

#[derive(Debug, Clone, Default)]
pub struct PubSubEvent {
    pub frame: String,
    pub kind: String,
    pub channel: String,
    pub payload: String,
}

pub fn pubsub_events(messages: &[RedisMessage]) -> Vec<PubSubEvent> {
    let mut events = Vec::new();
    for item in messages {
        let args = &item.args;
        if item.kind == "push" && !args.is_empty() {
            let head = args[0].to_lowercase();
            if matches!(
                head.as_str(),
                "message" | "pmessage" | "smessage" | "subscribe" | "unsubscribe"
                    | "psubscribe" | "punsubscribe"
            ) {
                events.push(PubSubEvent {
                    frame: item.frame.clone(),
                    kind: head,
                    channel: args.get(1).cloned().unwrap_or_default(),
                    payload: args.get(2).cloned().unwrap_or_default(),
                });
            }
            continue;
        }
        if item.kind == "command" && PUBSUB_COMMANDS.contains(&item.command().as_str()) {
            events.push(PubSubEvent {
                frame: item.frame.clone(),
                kind: item.command().to_lowercase(),
                channel: args.get(1).cloned().unwrap_or_default(),
                payload: args.get(2).cloned().unwrap_or_default(),
            });
        }
    }
    events
}

fn is_printable_text(text: &str) -> bool {
    text.chars().all(|ch| !ch.is_control())
}

pub fn decode_script(script: &str) -> (String, String) {
    let stripped = script.trim();
    if stripped.is_empty() {
        return (String::new(), String::new());
    }
    let hex_re = Regex::new(r"^[0-9a-fA-F]+$").unwrap();
    if hex_re.is_match(stripped) && stripped.len() % 2 == 0 && stripped.len() >= 16 {
        if let Ok(bytes) = hex::decode(stripped) {
            if let Ok(decoded) = String::from_utf8(bytes) {
                if is_printable_text(&decoded) || decoded.contains('\n') {
                    return (decoded, "hex".to_string());
                }
            }
        }
    }
    let b64_re = Regex::new(r"^[A-Za-z0-9+/=\s]+$").unwrap();
    if b64_re.is_match(stripped) && stripped.len() >= 16 {
        let compact: String = stripped.chars().filter(|ch| !ch.is_whitespace()).collect();
        let trimmed = compact.trim_end_matches('=');
        let mut padded = trimmed.to_string();
        let remainder = padded.len() % 4;
        if remainder != 0 {
            padded.extend(std::iter::repeat('=').take(4 - remainder));
        }
        use base64::Engine;
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&padded) {
            if let Ok(decoded) = String::from_utf8(bytes) {
                if is_printable_text(&decoded) || decoded.contains('\n') {
                    return (decoded, "base64".to_string());
                }
            }
        }
    }
    (stripped.to_string(), "plain".to_string())
}

#[derive(Debug, Clone, Default)]
pub struct EvalScript {
    pub frame: String,
    pub command: String,
    pub script: String,
    pub encoding: String,
    pub numkeys: i64,
    pub keys: Vec<String>,
    pub args: Vec<String>,
    pub raw: String,
}

pub fn eval_scripts(messages: &[RedisMessage]) -> Vec<EvalScript> {
    let mut scripts = Vec::new();
    for item in commands(messages) {
        let command = item.command();
        if command != "EVAL" && command != "EVALSHA" {
            continue;
        }
        let args = &item.args;
        let script = args.get(1).cloned().unwrap_or_default();
        let numkeys = args
            .get(2)
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(0)
            .max(0) as usize;
        let keys_end = (3 + numkeys).min(args.len());
        let keys = if 3 <= args.len() {
            args[3..keys_end].to_vec()
        } else {
            Vec::new()
        };
        let argv = if keys_end <= args.len() {
            args[keys_end..].to_vec()
        } else {
            Vec::new()
        };
        let (text, encoding) = if command == "EVAL" {
            decode_script(&script)
        } else {
            (script.clone(), "sha1".to_string())
        };
        scripts.push(EvalScript {
            frame: item.frame.clone(),
            command,
            script: text,
            encoding,
            numkeys: numkeys as i64,
            keys,
            args: argv,
            raw: script,
        });
    }
    scripts
}

fn sensitive_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(pass|pwd|token|secret|flag|key|credential)").unwrap())
}

#[derive(Debug, Clone, Default)]
pub struct SensitiveRead {
    pub frame: String,
    pub command: String,
    pub key: String,
}

pub fn sensitive_reads(messages: &[RedisMessage]) -> Vec<SensitiveRead> {
    let mut reads = Vec::new();
    for item in commands(messages) {
        let command = item.command();
        if !matches!(
            command.as_str(),
            "GET" | "HGET" | "MGET" | "HMGET" | "SCAN" | "KEYS" | "LRANGE"
        ) {
            continue;
        }
        for key in item.args.iter().skip(1) {
            if sensitive_re().is_match(key) {
                reads.push(SensitiveRead {
                    frame: item.frame.clone(),
                    command: command.clone(),
                    key: key.clone(),
                });
                break;
            }
        }
    }
    reads
}

pub fn value_flags(messages: &[RedisMessage]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for item in commands(messages) {
        let command = item.command();
        if !matches!(
            command.as_str(),
            "SET" | "SETEX" | "PSETEX" | "MSET" | "HSET" | "HMSET" | "LPUSH" | "RPUSH"
                | "PUBLISH"
        ) {
            continue;
        }
        if item.args.len() < 3 {
            continue;
        }
        let text = if command == "MSET" {
            item.args[2..].join(" ")
        } else {
            item.args.last().cloned().unwrap_or_default()
        };
        found.push((item.frame.clone(), text));
    }
    found
}

fn scan_flags(
    ctx: &mut FeatureContext,
    seen: &mut HashSet<(String, String)>,
    text: &str,
    frame: &str,
    label: &str,
) {
    for flag in find_flags(text) {
        let key = (frame.to_string(), flag.clone());
        if !seen.insert(key) {
            continue;
        }
        ctx.report(&format!("发现 flag: {flag}"), "good");
        ctx.add_finding("flag", &flag, frame, label, "good", None);
    }
}

pub fn analyze(ctx: &mut FeatureContext) {
    let streams = matched_streams(ctx, "redis");
    if streams.is_empty() {
        ctx.report("没有发现 Redis 流量", "warn");
        return;
    }
    report_non_default(ctx, &streams, "Redis", "redis");

    let mut command_lines: Vec<String> = Vec::new();
    let mut seen_flags: HashSet<(String, String)> = HashSet::new();
    let stream_count = streams.len();

    for (index, stream) in streams.iter().enumerate() {
        if ctx.check_cancel().is_err() {
            return;
        }
        ctx.set_progress((index as f64 / stream_count as f64 * 90.0) as i32);
        if stream.gaps > 0 || stream.truncated {
            ctx.report(
                &format!(
                    "Redis 流 {} 存在 {} 处序列空洞，解析结果可能不完整",
                    stream.stream, stream.gaps
                ),
                "warn",
            );
        }
        let lookup = |offset: usize| stream.frame_at(offset);
        let messages = parse_messages(&stream.data, Some(&lookup));
        let commands_list = commands(&messages);
        let direction = stream.direction();

        let counts = command_counts(&messages);
        if !counts.is_empty() {
            let mut sorted = counts.clone();
            sorted.sort_by(|a, b| b.1.cmp(&a.1));
            let summary = sorted
                .iter()
                .take(15)
                .map(|(name, count)| format!("{name}={count}"))
                .collect::<Vec<_>>()
                .join(", ");
            ctx.report(
                &format!("Redis 流 {} 命令统计: {summary}", stream.stream),
                "info",
            );
        }

        for item in commands_list.iter().take(MAX_LISTED_COMMANDS) {
            if ctx.check_cancel().is_err() {
                return;
            }
            let args = item
                .args
                .iter()
                .take(20)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
            ctx.report(
                &format!(
                    "帧 {} Redis [{direction}] {}",
                    item.frame,
                    clean_cell(&args, 240)
                ),
                "info",
            );
            command_lines.push(format!("{}\t{args}", item.frame));
        }

        for message in &messages {
            if message.kind == "command" {
                scan_flags(
                    ctx,
                    &mut seen_flags,
                    &message.args.join(" "),
                    &message.frame,
                    &format!("Redis {}", message.command()),
                );
            } else {
                let text = if !message.args.is_empty() {
                    message.args.join(" ")
                } else {
                    message.value.python_str()
                };
                scan_flags(ctx, &mut seen_flags, &text, &message.frame, "Redis 响应/推送");
            }
        }

        for event in auth_events(&messages) {
            if ctx.check_cancel().is_err() {
                return;
            }
            let account = if event.account.is_empty() {
                "-".to_string()
            } else {
                event.account.clone()
            };
            ctx.report(
                &format!(
                    "帧 {} Redis 认证 [{}] 用户={account} 密码={}",
                    event.frame, event.detail, event.secret
                ),
                "good",
            );
            let summary = if event.kind == "requirepass" {
                format!("Redis requirepass {}", event.secret)
            } else if !event.account.is_empty() {
                format!("Redis AUTH {}:{}", event.account, event.secret)
            } else {
                format!("Redis AUTH {}", event.secret)
            };
            ctx.report(&format!("凭据: {summary}"), "good");
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "redis".into());
            extra.insert("secret".into(), event.secret.clone());
            extra.insert("password".into(), event.secret.clone());
            if !event.account.is_empty() {
                extra.insert("account".into(), event.account.clone());
            }
            ctx.add_finding(
                "credential",
                &summary,
                &event.frame,
                &format!("凭据来源: {}", event.detail),
                "good",
                Some(extra),
            );
        }

        for change in acl_changes(&messages) {
            if ctx.check_cancel().is_err() {
                return;
            }
            let rules = change.rules.join(" ");
            ctx.report(
                &format!(
                    "帧 {} Redis ACL {} {} {}",
                    change.frame,
                    change.action,
                    if change.user.is_empty() { "-" } else { &change.user },
                    clean_cell(&rules, 160)
                ),
                "info",
            );
            if change.action == "SETUSER" || change.action == "DELUSER" {
                let mut extra = std::collections::BTreeMap::new();
                extra.insert("protocol".into(), "redis".into());
                ctx.add_finding(
                    "protocol",
                    &format!(
                        "Redis ACL {} {}",
                        change.action,
                        if change.user.is_empty() { "-" } else { &change.user }
                    ),
                    &change.frame,
                    &clean_cell(&change.command, 300),
                    "warn",
                    Some(extra),
                );
            }
            if change.action == "SETUSER" {
                for rule in &change.rules {
                    let Some(secret) = rule.strip_prefix('>') else {
                        continue;
                    };
                    let account = if change.user.is_empty() {
                        "-".to_string()
                    } else {
                        change.user.clone()
                    };
                    let summary = format!("Redis ACL 密码 {account}:{secret}");
                    ctx.report(&format!("凭据: {summary}"), "good");
                    let mut extra = std::collections::BTreeMap::new();
                    extra.insert("protocol".into(), "redis".into());
                    extra.insert("account".into(), account);
                    extra.insert("secret".into(), secret.to_string());
                    extra.insert("password".into(), secret.to_string());
                    ctx.add_finding(
                        "credential",
                        &summary,
                        &change.frame,
                        &change.command,
                        "good",
                        Some(extra),
                    );
                }
            }
        }

        for redirect in cluster_redirects(&messages) {
            let target = format!("{}:{}", redirect.host, redirect.port);
            ctx.report(
                &format!(
                    "帧 {} Redis 集群重定向 {} slot {} -> {target}",
                    redirect.frame, redirect.kind, redirect.slot
                ),
                "warn",
            );
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "redis".into());
            extra.insert("host".into(), redirect.host.clone());
            extra.insert("port".into(), redirect.port.clone());
            ctx.add_finding(
                "protocol",
                &format!("Redis 集群重定向 {} slot {}", redirect.kind, redirect.slot),
                &redirect.frame,
                &format!("目标节点 {target}"),
                "warn",
                Some(extra),
            );
        }

        for script in eval_scripts(&messages) {
            if ctx.check_cancel().is_err() {
                return;
            }
            ctx.report(
                &format!(
                    "帧 {} Redis {} 脚本 [{}]: {}",
                    script.frame,
                    script.command,
                    if script.encoding.is_empty() {
                        "明文"
                    } else {
                        &script.encoding
                    },
                    clean_cell(&script.script, 300)
                ),
                "info",
            );
            ctx.report(
                &format!(
                    "帧 {} Redis {} numkeys={} keys={}",
                    script.frame,
                    script.command,
                    script.numkeys,
                    if script.keys.is_empty() {
                        "-".to_string()
                    } else {
                        script.keys.join(",")
                    }
                ),
                "warn",
            );
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "redis".into());
            ctx.add_finding(
                "protocol",
                &format!("Redis {} Lua 脚本", script.command),
                &script.frame,
                &clean_cell(&script.script, 1000),
                "warn",
                Some(extra),
            );
            let mut values: Vec<String> = vec![script.script.clone()];
            values.extend(script.keys.iter().cloned());
            values.extend(script.args.iter().cloned());
            for value in values {
                scan_flags(
                    ctx,
                    &mut seen_flags,
                    &value,
                    &script.frame,
                    &format!("Redis {}", script.command),
                );
            }
        }

        for read in sensitive_reads(&messages) {
            ctx.report(
                &format!(
                    "帧 {} Redis 敏感键读取 {} {}",
                    read.frame, read.command, read.key
                ),
                "warn",
            );
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "redis".into());
            extra.insert("key".into(), read.key.clone());
            ctx.add_finding(
                "protocol",
                &format!("Redis 读取敏感键 {}", clean_cell(&read.key, 120)),
                &read.frame,
                &format!("命令: {} {}", read.command, read.key),
                "warn",
                Some(extra),
            );
        }

        for (frame, text) in value_flags(&messages) {
            ctx.report(
                &format!("帧 {frame} Redis 写入值: {}", clean_cell(&text, 240)),
                "good",
            );
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "redis".into());
            ctx.add_finding(
                "protocol",
                "Redis 写入值",
                &frame,
                &clean_cell(&text, 600),
                "info",
                Some(extra),
            );
        }

        for event in pubsub_events(&messages) {
            let payload = event.payload.clone();
            ctx.report(
                &format!(
                    "帧 {} Redis Pub/Sub {} {} {}",
                    event.frame,
                    event.kind,
                    event.channel,
                    clean_cell(&payload, 200)
                ),
                "info",
            );
            if !payload.is_empty() {
                scan_flags(ctx, &mut seen_flags, &payload, &event.frame, "Redis Pub/Sub");
            }
        }
    }

    if !command_lines.is_empty() {
        let text = format!("{}\n", command_lines.join("\n"));
        let _ = ctx.write_output("redis_session.txt", text.as_bytes());
        ctx.report(
            &format!(
                "Redis 命令 {} 条，已写入 redis_session.txt",
                command_lines.len()
            ),
            "info",
        );
    } else {
        ctx.report("没有解析出 Redis 命令", "warn");
    }
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_resp_commands_and_auth() {
        let data = b"*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n*1\r\n$4\r\nPING\r\n+OK\r\n";
        let messages = parse_messages(data, None::<&fn(usize) -> String>);
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0].kind, "command");
        assert_eq!(messages[0].command(), "AUTH");
        assert_eq!(messages[1].command(), "PING");
        assert_eq!(messages[2].kind, "reply");
        let events = auth_events(&messages);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].secret, "secret");
        assert_eq!(events[0].detail, "AUTH password");
    }

    #[test]
    fn parses_resp3_push_and_redirects() {
        let data = b">3\r\n$7\r\nmessage\r\n$4\r\nnews\r\n$17\r\nflag{redis_resp3}\r\n-ASK 3999 10.0.0.1:6381\r\n";
        let messages = parse_messages(data, None::<&fn(usize) -> String>);
        assert_eq!(messages[0].kind, "push");
        let events = pubsub_events(&messages);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].payload, "flag{redis_resp3}");
        let redirects = cluster_redirects(&messages);
        assert_eq!(redirects.len(), 1);
        assert_eq!(redirects[0].kind, "ASK");
        assert_eq!(redirects[0].host, "10.0.0.1");
        assert_eq!(redirects[0].port, "6381");
    }

    #[test]
    fn extracts_acl_and_scripts() {
        let data = b"*5\r\n$3\r\nACL\r\n$7\r\nSETUSER\r\n$5\r\nalice\r\n$5\r\n>pass\r\n$2\r\non\r\n";
        let messages = parse_messages(data, None::<&fn(usize) -> String>);
        let changes = acl_changes(&messages);
        assert_eq!(changes[0].action, "SETUSER");
        assert_eq!(changes[0].rules, vec![">pass", "on"]);

        let data = b"*4\r\n$4\r\nEVAL\r\n$6\r\nreturn\r\n$1\r\n1\r\n$3\r\nkey\r\n";
        let messages = parse_messages(data, None::<&fn(usize) -> String>);
        let scripts = eval_scripts(&messages);
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].numkeys, 1);
        assert_eq!(scripts[0].keys, vec!["key"]);
        assert_eq!(scripts[0].encoding, "plain");
    }
}
