//! SMTP, IMAP, POP3 and MIME helpers for mail traffic analysis.
//!
//! Port of ``fnet/utils/mail.py`` with a small stdlib-only MIME parser:
//! tokenises the protocol transcripts, extracts credentials and embedded
//! MIME messages, and exposes attachment metadata and decoded bodies.

use std::sync::OnceLock;

use md5::Md5;
use regex::Regex;
use sha2::{Digest, Sha256};

use crate::codec::{b64decode_forgiving, b64decode_strict, unquote_to_bytes};
use crate::tunnel::latin1_encode_replace;

pub const MAX_MESSAGE: usize = 8 * 1024 * 1024;
pub const MAX_ATTACHMENTS: usize = 32;
pub const MAX_ATTACHMENT_BYTES: usize = 4 * 1024 * 1024;

fn collapse(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn latin1_decode(data: &[u8]) -> String {
    data.iter().map(|&b| b as char).collect()
}

fn decode_bytes(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(text) => text.to_string(),
        Err(_) => latin1_decode(raw),
    }
}

fn decode_charset(raw: &[u8], charset: &str) -> String {
    let name = charset.trim().to_lowercase();
    match name.as_str() {
        "utf-8" | "utf8" | "us-ascii" | "ascii" => String::from_utf8_lossy(raw).to_string(),
        "gbk" | "gb2312" | "gb18030" => {
            if let Some(text) = encoding_rs::GBK.decode_without_bom_handling_and_without_replacement(raw) {
                text.into_owned()
            } else {
                latin1_decode(raw)
            }
        }
        "big5" => {
            if let Some(text) = encoding_rs::BIG5.decode_without_bom_handling_and_without_replacement(raw) {
                text.into_owned()
            } else {
                latin1_decode(raw)
            }
        }
        "iso-8859-1" | "latin-1" | "latin1" => latin1_decode(raw),
        _ => match std::str::from_utf8(raw) {
            Ok(text) => text.to_string(),
            Err(_) => {
                if let Some(text) = encoding_rs::GBK.decode_without_bom_handling_and_without_replacement(raw) {
                    text.into_owned()
                } else {
                    latin1_decode(raw)
                }
            }
        },
    }
}

fn strip_ws_bytes(data: &[u8]) -> Vec<u8> {
    data.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect()
}

fn b64_bytes(value: &str) -> Vec<u8> {
    let cleaned: Vec<u8> = value
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Vec::new();
    }
    let mut padded = cleaned.clone();
    let pad = (4 - padded.len() % 4) % 4;
    padded.extend(std::iter::repeat(b'=').take(pad));
    let text = String::from_utf8_lossy(&padded);
    if let Ok(raw) = b64decode_strict(&text) {
        return raw;
    }
    if let Ok(raw) = b64decode_forgiving(&text) {
        return raw;
    }
    latin1_encode_replace(value)
}

fn b64_text(value: &str) -> String {
    let text = decode_bytes(&b64_bytes(value));
    if !text.is_empty()
        && text
            .chars()
            .all(|ch| ch == '\t' || (ch as u32) >= 32)
    {
        return text;
    }
    value.trim().to_string()
}

fn plain_credentials(token: &str) -> (String, String) {
    let raw = b64_bytes(token);
    let parts: Vec<&[u8]> = raw.split(|b| *b == 0).collect();
    if parts.len() >= 3 {
        return (
            decode_bytes(parts[parts.len() - 2]),
            decode_bytes(parts[parts.len() - 1]),
        );
    }
    if parts.len() == 2 {
        return (decode_bytes(parts[0]), decode_bytes(parts[1]));
    }
    (decode_bytes(&raw), String::new())
}

fn encoded_word_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"=\?([^?]+)\?([bBqQ])\?([^?]*)\?=").unwrap())
}

fn decode_words(value: &str) -> String {
    if !value.contains("=?") {
        return value.to_string();
    }
    let mut out = String::new();
    let mut last = 0usize;
    let mut prev_encoded = false;
    for caps in encoded_word_re().captures_iter(value) {
        let mat = caps.get(0).unwrap();
        let between = &value[last..mat.start()];
        let is_encoded = true;
        if !(prev_encoded && is_encoded && between.chars().all(|ch| ch.is_whitespace())) {
            out.push_str(between);
        }
        let charset = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let encoding = caps.get(2).map(|m| m.as_str()).unwrap_or("").to_lowercase();
        let payload = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let decoded = if encoding == "b" {
            decode_charset(&b64_bytes(payload), charset)
        } else {
            let mut bytes: Vec<u8> = Vec::with_capacity(payload.len());
            let raw = payload.as_bytes();
            let mut i = 0usize;
            while i < raw.len() {
                if raw[i] == b'_' {
                    bytes.push(b' ');
                    i += 1;
                } else if raw[i] == b'=' && i + 2 < raw.len() {
                    let hi = (raw[i + 1] as char).to_digit(16);
                    let lo = (raw[i + 2] as char).to_digit(16);
                    if let (Some(hi), Some(lo)) = (hi, lo) {
                        bytes.push(((hi << 4) | lo) as u8);
                        i += 3;
                        continue;
                    }
                    bytes.push(raw[i]);
                    i += 1;
                } else {
                    bytes.push(raw[i]);
                    i += 1;
                }
            }
            decode_charset(&bytes, charset)
        };
        out.push_str(&decoded);
        last = mat.end();
        prev_encoded = true;
    }
    out.push_str(&value[last..]);
    out
}

#[derive(Debug, Clone, Default)]
pub struct Message {
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub parts: Vec<Message>,
    pub content_type: String,
    pub content_type_params: Vec<(String, String)>,
    pub disposition: String,
    pub disposition_params: Vec<(String, String)>,
    pub transfer_encoding: String,
    pub raw: Vec<u8>,
}

fn header_value(message: &Message, name: &str) -> Option<String> {
    message
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
}

fn header_values_raw(message: &Message, name: &str) -> Vec<String> {
    message
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
        .collect()
}

fn unquote_param(value: &str) -> String {
    let text = value.trim();
    if text.len() >= 2 && text.starts_with('"') && text.ends_with('"') {
        let inner = &text[1..text.len() - 1];
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        text.to_string()
    }
}

fn decode_rfc2231(value: &str) -> String {
    let parts: Vec<&str> = value.splitn(3, '\'').collect();
    if parts.len() == 3 {
        let charset = parts[0];
        let encoded = parts[2];
        let bytes = unquote_to_bytes(encoded);
        decode_charset(&bytes, charset)
    } else {
        let bytes = unquote_to_bytes(value);
        decode_bytes(&bytes)
    }
}

fn parse_params(segments: &[&str]) -> Vec<(String, String)> {
    let mut params: Vec<(String, String)> = Vec::new();
    for segment in segments {
        let text = segment.trim();
        if text.is_empty() {
            continue;
        }
        let Some((key_raw, value_raw)) = text.split_once('=') else {
            params.push((text.to_lowercase(), String::new()));
            continue;
        };
        let mut key = key_raw.trim().to_lowercase();
        let value = value_raw.trim();
        let mut decoded = unquote_param(value);
        if key.ends_with('*') {
            key.pop();
            decoded = decode_rfc2231(&decoded);
        }
        params.push((key, decoded));
    }
    params
}

fn parse_content_type(value: &str) -> (String, Vec<(String, String)>) {
    let mut segments = value.split(';');
    let first = segments.next().unwrap_or("").trim().to_lowercase();
    let content_type = if first.is_empty() {
        "text/plain".to_string()
    } else {
        first
    };
    let rest: Vec<&str> = segments.collect();
    (content_type, parse_params(&rest))
}

fn parse_disposition(value: &str) -> (String, Vec<(String, String)>) {
    let mut segments = value.split(';');
    let first = segments.next().unwrap_or("").trim().to_lowercase();
    let rest: Vec<&str> = segments.collect();
    (first, parse_params(&rest))
}

fn split_headers_body(data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut best: Option<(usize, usize)> = None;
    for (needle, len) in [(b"\r\n\r\n".as_slice(), 4usize), (b"\n\n".as_slice(), 2usize)] {
        if let Some(pos) = find_subslice(data, needle) {
            if best.map(|(p, _)| pos < p).unwrap_or(true) {
                best = Some((pos, len));
            }
        }
    }
    if let Some((pos, len)) = best {
        return (data[..pos].to_vec(), data[pos + len..].to_vec());
    }
    // No blank line: treat the whole input as headers when the first line
    // looks like one, otherwise as a body.
    if let Some(colon) = data.iter().position(|b| *b == b':') {
        let line_end = data.iter().position(|b| *b == b'\n').unwrap_or(data.len());
        if colon < line_end && colon > 0 {
            return (data.to_vec(), Vec::new());
        }
    }
    (Vec::new(), data.to_vec())
}

fn find_subslice(data: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > data.len() {
        return None;
    }
    data.windows(needle.len()).position(|window| window == needle)
}

fn parse_headers(header_bytes: &[u8]) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = Vec::new();
    let text = latin1_decode(header_bytes);
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if (line.starts_with(' ') || line.starts_with('\t')) && !headers.is_empty() {
            let value = line.trim_start();
            if let Some(last) = headers.last_mut() {
                if !value.is_empty() {
                    if !last.1.is_empty() {
                        last.1.push(' ');
                    }
                    last.1.push_str(value);
                }
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    headers
}

fn multipart_delimiters(body: &[u8], boundary: &str) -> Vec<(usize, usize, bool)> {
    // Returns (line_start, after_line_end, is_closing).
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let closing = format!("--{boundary}--");
    let closing_bytes = closing.as_bytes();
    let mut out: Vec<(usize, usize, bool)> = Vec::new();
    let mut pos = 0usize;
    while pos <= body.len() {
        let line_end = body[pos..]
            .iter()
            .position(|b| *b == b'\n')
            .map(|i| pos + i)
            .unwrap_or(body.len());
        let next_pos = if line_end < body.len() { line_end + 1 } else { body.len() + 1 };
        let mut content_end = line_end;
        if content_end > pos && body[content_end - 1] == b'\r' {
            content_end -= 1;
        }
        let content = &body[pos..content_end];
        let trimmed = trim_ascii_ws(content);
        if trimmed == delim_bytes {
            out.push((pos, next_pos.min(body.len()), false));
        } else if trimmed == closing_bytes || trimmed.starts_with(closing_bytes) {
            // A closing delimiter may carry trailing whitespace.
            if trimmed == closing_bytes || trimmed.iter().all(|b| b.is_ascii_whitespace()) {
                out.push((pos, next_pos.min(body.len()), true));
            } else if trimmed.starts_with(closing_bytes)
                && trimmed[closing_bytes.len()..]
                    .iter()
                    .all(|b| b.is_ascii_whitespace())
            {
                out.push((pos, next_pos.min(body.len()), true));
            }
        }
        if line_end >= body.len() {
            break;
        }
        pos = next_pos;
    }
    out
}

fn trim_ascii_ws(data: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = data.len();
    while start < end && data[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && data[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &data[start..end]
}

fn parse_message_bytes(raw: &[u8]) -> Message {
    let (header_bytes, body) = split_headers_body(raw);
    let headers = parse_headers(&header_bytes);
    let mut message = Message {
        headers,
        body: body.clone(),
        raw: raw.to_vec(),
        content_type: "text/plain".to_string(),
        ..Default::default()
    };
    if let Some(value) = header_value(&message, "content-type") {
        let (content_type, params) = parse_content_type(&value);
        message.content_type = content_type;
        message.content_type_params = params;
    }
    if let Some(value) = header_value(&message, "content-disposition") {
        let (disposition, params) = parse_disposition(&value);
        message.disposition = disposition;
        message.disposition_params = params;
    }
    if let Some(value) = header_value(&message, "content-transfer-encoding") {
        message.transfer_encoding = value
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_lowercase();
    }
    if message.content_type.starts_with("multipart/") {
        let boundary = message
            .content_type_params
            .iter()
            .find(|(key, _)| key == "boundary")
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        if !boundary.is_empty() {
            let delimiters = multipart_delimiters(&body, &boundary);
            for index in 0..delimiters.len() {
                let (_, after, closing) = delimiters[index];
                if closing {
                    break;
                }
                let next_start = delimiters
                    .get(index + 1)
                    .map(|(start, _, _)| *start)
                    .unwrap_or(body.len());
                if after > next_start || after > body.len() {
                    continue;
                }
                let mut end = next_start;
                if end >= after + 2 && &body[end - 2..end] == b"\r\n" {
                    end -= 2;
                } else if end > after && body[end - 1] == b'\n' {
                    end -= 1;
                }
                let part_raw = &body[after..end];
                let part = parse_message_bytes(part_raw);
                message.parts.push(part);
            }
        }
    } else if message.content_type == "message/rfc822" {
        // Nested message: keep the parsed child for walking attachments.
        let child = parse_message_bytes(&body);
        message.parts.push(child);
    }
    message
}

pub fn parse_message(raw: &[u8]) -> Message {
    let data = &raw[..raw.len().min(MAX_MESSAGE)];
    parse_message_bytes(data)
}

impl Message {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn is_multipart(&self) -> bool {
        !self.parts.is_empty() && self.content_type.starts_with("multipart/")
    }

    pub fn maintype(&self) -> String {
        self.content_type
            .split('/')
            .next()
            .unwrap_or("text")
            .to_lowercase()
    }

    pub fn content_type(&self) -> String {
        let text = collapse(&self.content_type).to_lowercase();
        if text.is_empty() {
            "application/octet-stream".to_string()
        } else {
            text
        }
    }

    pub fn disposition(&self) -> String {
        self.disposition.trim().to_lowercase()
    }

    pub fn filename(&self) -> String {
        let mut name = String::new();
        if let Some((_, value)) = self
            .disposition_params
            .iter()
            .find(|(key, _)| key == "filename")
        {
            name = value.clone();
        }
        if name.is_empty() {
            if let Some((_, value)) = self
                .content_type_params
                .iter()
                .find(|(key, _)| key == "name")
            {
                name = value.clone();
            }
        }
        if name.is_empty() {
            name = self.filename_from_headers();
        }
        collapse(&decode_words(&name))
    }

    fn filename_from_headers(&self) -> String {
        let re = filename_header_re();
        for header in ["Content-Disposition", "Content-Type"] {
            let Some(raw) = self.header(header) else {
                continue;
            };
            if raw.is_empty() {
                continue;
            }
            if let Some(caps) = re.captures(raw) {
                let value = caps.get(1).map(|m| m.as_str()).unwrap_or("").trim();
                let value = value.trim_matches('"');
                let bytes = unquote_to_bytes(value);
                return decode_bytes(&bytes);
            }
        }
        String::new()
    }

    pub fn payload(&self) -> Vec<u8> {
        match self.transfer_encoding.as_str() {
            "base64" => {
                let cleaned = strip_ws_bytes(&self.body);
                if cleaned.is_empty() {
                    return Vec::new();
                }
                let mut padded = cleaned;
                let pad = (4 - padded.len() % 4) % 4;
                padded.extend(std::iter::repeat(b'=').take(pad));
                let text = String::from_utf8_lossy(&padded);
                b64decode_forgiving(&text).unwrap_or_default()
            }
            "quoted-printable" => decode_quoted_printable(&self.body),
            _ => {
                if self.content_type == "message/rfc822" && !self.parts.is_empty() {
                    self.parts[0].raw.clone()
                } else {
                    self.body.clone()
                }
            }
        }
    }

    pub fn walk<'a>(&'a self, out: &mut Vec<&'a Message>) {
        out.push(self);
        for part in &self.parts {
            part.walk(out);
        }
    }
}

fn filename_header_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:filename|name)\*\s*=\s*(?:[^'\s;]*'[^']*')?([^;\r\n]+)").unwrap()
    })
}

fn decode_quoted_printable(data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        let byte = data[i];
        if byte == b'=' {
            if i + 2 < data.len() && data[i + 1] == b'\r' && data[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 1 < data.len() && data[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < data.len() {
                let hi = (data[i + 1] as char).to_digit(16);
                let lo = (data[i + 2] as char).to_digit(16);
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push(((hi << 4) | lo) as u8);
                    i += 3;
                    continue;
                }
            }
            out.push(byte);
            i += 1;
        } else {
            out.push(byte);
            i += 1;
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct AttachmentEntry {
    pub filename: String,
    pub content_type: String,
    pub size: usize,
    pub md5: String,
    pub sha256: String,
    pub data: Vec<u8>,
    pub inline: bool,
}

#[derive(Debug, Clone, Default)]
pub struct AttachmentMeta {
    pub filename: String,
    pub content_type: String,
    pub size: usize,
    pub md5: String,
    pub sha256: String,
    pub inline: bool,
}

fn is_attachment(part: &Message) -> bool {
    if part.is_multipart() {
        return false;
    }
    let maintype = part.maintype();
    if maintype == "multipart" {
        return false;
    }
    if part.disposition() == "attachment" {
        return true;
    }
    if !part.filename().is_empty() {
        return true;
    }
    maintype != "text" && maintype != "message"
}

fn attachment_entry(part: &Message) -> AttachmentEntry {
    let full = part.payload();
    let md5 = hex::encode(Md5::digest(&full));
    let sha256 = hex::encode(Sha256::digest(&full));
    AttachmentEntry {
        filename: part.filename(),
        content_type: part.content_type(),
        size: full.len(),
        md5,
        sha256,
        data: full[..full.len().min(MAX_ATTACHMENT_BYTES)].to_vec(),
        inline: part.disposition() == "inline",
    }
}

pub fn attachment_entries(message: Option<&Message>) -> Vec<AttachmentEntry> {
    let Some(message) = message else {
        return Vec::new();
    };
    let mut parts: Vec<&Message> = Vec::new();
    message.walk(&mut parts);
    let mut entries: Vec<AttachmentEntry> = Vec::new();
    for part in parts {
        if entries.len() >= MAX_ATTACHMENTS {
            break;
        }
        if !is_attachment(part) {
            continue;
        }
        entries.push(attachment_entry(part));
    }
    entries
}

pub fn attachment_meta(entries: &[AttachmentEntry]) -> Vec<AttachmentMeta> {
    entries
        .iter()
        .map(|item| AttachmentMeta {
            filename: item.filename.clone(),
            content_type: item.content_type.clone(),
            size: item.size,
            md5: item.md5.clone(),
            sha256: item.sha256.clone(),
            inline: item.inline,
        })
        .collect()
}

fn header_text(value: &str) -> String {
    let decoded = decode_words(value);
    let cleaned: String = decoded
        .chars()
        .map(|ch| if (ch as u32) < 32 && ch != '\t' { ' ' } else { ch })
        .collect();
    collapse(&cleaned)
}

fn header_values(message: &Message, name: &str) -> Vec<String> {
    header_values_raw(message, name)
        .into_iter()
        .map(|value| header_text(&value))
        .filter(|value| !value.is_empty())
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct HeaderSummary {
    pub from: String,
    pub to: String,
    pub cc: String,
    pub subject: String,
    pub date: String,
    pub message_id: String,
    pub reply_to: String,
    pub return_path: String,
}

impl HeaderSummary {
    pub fn get(&self, name: &str) -> String {
        match name {
            "From" => self.from.clone(),
            "To" => self.to.clone(),
            "Cc" => self.cc.clone(),
            "Subject" => self.subject.clone(),
            "Date" => self.date.clone(),
            "Message-ID" => self.message_id.clone(),
            "Reply-To" => self.reply_to.clone(),
            "Return-Path" => self.return_path.clone(),
            _ => String::new(),
        }
    }

    fn set(&mut self, name: &str, value: String) {
        match name {
            "From" => self.from = value,
            "To" => self.to = value,
            "Cc" => self.cc = value,
            "Subject" => self.subject = value,
            "Date" => self.date = value,
            "Message-ID" => self.message_id = value,
            "Reply-To" => self.reply_to = value,
            "Return-Path" => self.return_path = value,
            _ => {}
        }
    }
}

pub fn header_summary(message: Option<&Message>) -> HeaderSummary {
    let mut summary = HeaderSummary::default();
    let Some(message) = message else {
        return summary;
    };
    for name in [
        "From",
        "To",
        "Cc",
        "Subject",
        "Date",
        "Message-ID",
        "Reply-To",
        "Return-Path",
    ] {
        let values = header_values(message, name);
        if !values.is_empty() {
            summary.set(name, values.join(", "));
        }
    }
    summary
}

#[derive(Debug, Clone, Default)]
pub struct ReceivedHop {
    pub from: String,
    pub by: String,
    pub with: String,
    pub id: String,
    pub r#for: String,
    pub date: String,
}

fn received_keyword_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(from|by|with|id|for)\s+").unwrap())
}

fn parse_received(value: &str) -> ReceivedHop {
    let mut entry = ReceivedHop::default();
    let text = collapse(value);
    let (head, date) = match text.rfind(';') {
        Some(pos) => (text[..pos].to_string(), text[pos + 1..].to_string()),
        None => (text.clone(), String::new()),
    };
    entry.date = collapse(&date);
    let matches: Vec<(usize, usize, String)> = received_keyword_re()
        .captures_iter(&head)
        .map(|caps| {
            let mat = caps.get(0).unwrap();
            (
                mat.start(),
                mat.end(),
                caps.get(1).unwrap().as_str().to_lowercase(),
            )
        })
        .collect();
    for (index, (_, end, key)) in matches.iter().enumerate() {
        let value_end = matches
            .get(index + 1)
            .map(|(start, _, _)| *start)
            .unwrap_or(head.len());
        let value = head[*end..value_end].trim().to_string();
        let slot = match key.as_str() {
            "from" => &mut entry.from,
            "by" => &mut entry.by,
            "with" => &mut entry.with,
            "id" => &mut entry.id,
            "for" => &mut entry.r#for,
            _ => continue,
        };
        if slot.is_empty() {
            *slot = value;
        }
    }
    entry
}

pub fn delivery_chain(message: Option<&Message>) -> Vec<ReceivedHop> {
    let Some(message) = message else {
        return Vec::new();
    };
    header_values(message, "Received")
        .into_iter()
        .map(|value| parse_received(&value))
        .collect()
}

// ---------------------------------------------------------------------------
// Transcript helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct Credential {
    pub protocol: String,
    pub mechanism: String,
    pub username: String,
    pub password: String,
    pub raw: Option<String>,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Command {
    pub tag: Option<String>,
    pub command: String,
    pub argument: Option<String>,
    pub arguments: Option<String>,
    pub literals: Option<Vec<usize>>,
}

#[derive(Debug, Clone, Default)]
pub struct UidEntry {
    pub message: String,
    pub uid: String,
}

#[derive(Debug, Clone, Default)]
pub struct MessageEntry {
    pub protocol: String,
    pub source: String,
    pub mailbox: String,
    pub size: usize,
    pub summary: HeaderSummary,
    pub attachments: Vec<AttachmentMeta>,
    pub message: Message,
    pub mail_from: Option<String>,
    pub rcpt_to: Option<Vec<String>>,
    pub message_number: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct MailSummary {
    pub protocol: String,
    pub commands: Vec<Command>,
    pub credentials: Vec<Credential>,
    pub mail_from: Vec<String>,
    pub rcpt_to: Vec<String>,
    pub mailboxes: Vec<String>,
    pub uids: Vec<UidEntry>,
    pub messages: Vec<MessageEntry>,
}

fn lines(raw: &[u8]) -> Vec<Vec<u8>> {
    raw.split(|b| *b == b'\n')
        .map(|line| {
            if line.last() == Some(&b'\r') {
                line[..line.len() - 1].to_vec()
            } else {
                line.to_vec()
            }
        })
        .collect()
}

fn empty_summary(protocol: &str) -> MailSummary {
    MailSummary {
        protocol: protocol.to_string(),
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn message_entry(
    raw: &[u8],
    protocol: &str,
    mailbox: &str,
    source: &str,
    mail_from: Option<String>,
    rcpt_to: Option<Vec<String>>,
    message_number: Option<String>,
) -> MessageEntry {
    let data = &raw[..raw.len().min(MAX_MESSAGE)];
    let message = parse_message(data);
    let entries = attachment_entries(Some(&message));
    let summary = header_summary(Some(&message));
    MessageEntry {
        protocol: protocol.to_string(),
        source: source.to_string(),
        mailbox: mailbox.to_string(),
        size: raw.len(),
        summary,
        attachments: attachment_meta(&entries),
        message,
        mail_from,
        rcpt_to,
        message_number,
    }
}

fn smtp_reply(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 3 || !bytes[0..3].iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    bytes.len() == 3 || bytes[3] == b' ' || bytes[3] == b'-'
}

fn smtp_command(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > 16 || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn smtp_address(argument: &str) -> String {
    let re = smtp_address_re();
    if let Some(caps) = re.captures(argument) {
        return caps.get(1).map(|m| m.as_str()).unwrap_or("").trim().to_string();
    }
    let tokens: Vec<&str> = argument.split_whitespace().collect();
    if tokens.is_empty() {
        return String::new();
    }
    let mut value = tokens[0];
    if let Some((_, rest)) = value.split_once(':') {
        value = rest;
    }
    value.trim().trim_matches(|ch| ch == '<' || ch == '>').to_string()
}

fn smtp_address_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"<([^<>]*)>").unwrap())
}

fn smtp_data(lines: &[Vec<u8>], mut index: usize) -> (Vec<Vec<u8>>, usize) {
    let mut body: Vec<Vec<u8>> = Vec::new();
    while index < lines.len() {
        let mut line = lines[index].clone();
        index += 1;
        if line == b"." {
            break;
        }
        if body.is_empty() && smtp_reply(&latin1_decode(&line)) {
            continue;
        }
        if line.starts_with(b".") {
            line = line[1..].to_vec();
        }
        body.push(line);
    }
    (body, index)
}

fn smtp_plain(result: &mut MailSummary, token: &str) {
    let (username, password) = plain_credentials(token);
    if username.is_empty() && password.is_empty() {
        return;
    }
    result.credentials.push(Credential {
        protocol: "smtp".into(),
        mechanism: "PLAIN".into(),
        username,
        password,
        raw: Some(token.to_string()),
        ..Default::default()
    });
}

pub fn smtp_transcript(data: &[u8]) -> MailSummary {
    let mut result = empty_summary("smtp");
    let raw = &data[..data.len().min(MAX_MESSAGE)];
    let lines = lines(raw);
    let mut index = 0usize;
    let mut sender = String::new();
    let mut recipients: Vec<String> = Vec::new();
    let mut state = String::new();
    let mut auth_user = String::new();
    while index < lines.len() {
        let line = lines[index].clone();
        index += 1;
        let text = collapse(&latin1_decode(&line));
        if text.is_empty() {
            continue;
        }
        if !state.is_empty() {
            if smtp_reply(&text) {
                continue;
            }
            let token = text;
            if state == "plain" {
                smtp_plain(&mut result, &token);
                state.clear();
            } else if state == "login_user" {
                auth_user = b64_text(&token);
                state = "login_password".into();
            } else {
                result.credentials.push(Credential {
                    protocol: "smtp".into(),
                    mechanism: "LOGIN".into(),
                    username: auth_user.clone(),
                    password: b64_text(&token),
                    raw: Some(token),
                    ..Default::default()
                });
                auth_user.clear();
                state.clear();
            }
            continue;
        }
        if smtp_reply(&text) {
            continue;
        }
        let (command_raw, argument_raw) = match text.split_once(' ') {
            Some((cmd, arg)) => (cmd, arg),
            None => (text.as_str(), ""),
        };
        let command = command_raw.to_uppercase();
        let argument = argument_raw.trim().to_string();
        if !smtp_command(&command) {
            continue;
        }
        result.commands.push(Command {
            command: command.clone(),
            argument: Some(argument.clone()),
            ..Default::default()
        });
        if command == "AUTH" {
            let (mechanism_raw, initial_raw) = match argument.split_once(' ') {
                Some((m, i)) => (m, i),
                None => (argument.as_str(), ""),
            };
            let mechanism = mechanism_raw.to_uppercase();
            let initial = initial_raw.trim().to_string();
            if mechanism == "PLAIN" {
                if !initial.is_empty() {
                    smtp_plain(&mut result, &initial);
                } else {
                    state = "plain".into();
                }
            } else if mechanism == "LOGIN" {
                if !initial.is_empty() {
                    auth_user = b64_text(&initial);
                    state = "login_password".into();
                } else {
                    state = "login_user".into();
                }
            } else if !initial.is_empty() {
                result.credentials.push(Credential {
                    protocol: "smtp".into(),
                    mechanism,
                    username: String::new(),
                    password: String::new(),
                    raw: Some(initial),
                    ..Default::default()
                });
            }
        } else if command == "MAIL" {
            sender = smtp_address(&argument);
            recipients.clear();
            if !sender.is_empty() {
                result.mail_from.push(sender.clone());
            }
        } else if command == "RCPT" {
            let recipient = smtp_address(&argument);
            if !recipient.is_empty() {
                result.rcpt_to.push(recipient.clone());
                recipients.push(recipient);
            }
        } else if command == "RSET" {
            sender.clear();
            recipients.clear();
        } else if command == "DATA" {
            let (body, next) = smtp_data(&lines, index);
            index = next;
            let mut raw_message: Vec<u8> = Vec::new();
            for (i, item) in body.iter().enumerate() {
                if i > 0 {
                    raw_message.extend_from_slice(b"\r\n");
                }
                raw_message.extend_from_slice(item);
            }
            if !body.is_empty() {
                raw_message.extend_from_slice(b"\r\n");
            }
            result.messages.push(message_entry(
                &raw_message,
                "smtp",
                "",
                "DATA",
                Some(sender.clone()),
                Some(recipients.clone()),
                None,
            ));
            sender.clear();
            recipients.clear();
        }
    }
    result
}

// ---------------------------------------------------------------------------
// IMAP
// ---------------------------------------------------------------------------

fn imap_tag_ok(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 || !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn imap_command_ok(command: &str) -> bool {
    let bytes = command.as_bytes();
    if bytes.is_empty() || bytes.len() > 16 || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..].iter().all(|b| b.is_ascii_alphanumeric())
}

fn imap_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#""((?:[^"\\]|\\.)*)"|(\S+)"#).unwrap())
}

fn imap_literal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\{(\d+)\+?\}$").unwrap())
}

fn imap_unescape(quoted: &str) -> String {
    let mut out = String::new();
    let mut chars = quoted.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn imap_args(text: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    for caps in imap_token_re().captures_iter(text) {
        if let Some(quoted) = caps.get(1) {
            tokens.push(imap_unescape(quoted.as_str()));
        } else {
            tokens.push(caps.get(2).map(|m| m.as_str()).unwrap_or("").to_string());
        }
    }
    tokens
}

fn looks_like_message(raw: &[u8]) -> bool {
    if raw.is_empty() {
        return false;
    }
    let head = &raw[..raw.len().min(8192)];
    if head.starts_with(b"From ") {
        return true;
    }
    for line in head.split(|b| *b == b'\n') {
        let line = if line.last() == Some(&b'\r') {
            &line[..line.len() - 1]
        } else {
            line
        };
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        if colon == 0 || colon + 1 >= line.len() {
            continue;
        }
        if !matches!(line[colon + 1], b' ' | b'\t') {
            continue;
        }
        if line[..colon]
            .iter()
            .all(|b| (0x21..=0x39).contains(b) || (0x3b..=0x7e).contains(b))
        {
            return true;
        }
    }
    false
}

fn read_line(raw: &[u8], position: usize) -> (Vec<u8>, usize) {
    if position >= raw.len() {
        return (Vec::new(), raw.len());
    }
    match raw[position..].iter().position(|b| *b == b'\n') {
        Some(rel) => {
            let end = position + rel;
            (raw[position..end].to_vec(), end + 1)
        }
        None => (raw[position..].to_vec(), raw.len()),
    }
}

fn read_imap_line(raw: &[u8], mut position: usize) -> (String, Vec<Vec<u8>>, usize) {
    let mut parts: Vec<String> = Vec::new();
    let mut literals: Vec<Vec<u8>> = Vec::new();
    let (line, next) = read_line(raw, position);
    position = next;
    let strip_cr = |data: &[u8]| -> Vec<u8> {
        let mut end = data.len();
        while end > 0 && data[end - 1] == b'\r' {
            end -= 1;
        }
        data[..end].to_vec()
    };
    let mut text = latin1_decode(&strip_cr(&line));
    loop {
        let caps = imap_literal_re().captures(&text);
        let (Some(caps), true) = (caps, position < raw.len()) else {
            parts.push(text);
            break;
        };
        let size = caps
            .get(1)
            .and_then(|m| m.as_str().parse::<usize>().ok())
            .unwrap_or(0)
            .min(MAX_MESSAGE);
        let start = caps.get(0).unwrap().start();
        parts.push(text[..start].to_string());
        let end = position.saturating_add(size).min(raw.len());
        literals.push(raw[position.min(raw.len())..end].to_vec());
        position = position.saturating_add(size);
        let (line, next) = read_line(raw, position);
        position = next;
        text = latin1_decode(&strip_cr(&line));
    }
    (parts.join(""), literals, position)
}

fn add_mailbox(result: &mut MailSummary, name: &str) {
    if !name.is_empty() && !result.mailboxes.iter().any(|item| item == name) {
        result.mailboxes.push(name.to_string());
    }
}

fn imap_record_plain(result: &mut MailSummary, token: &str, mechanism: &str) {
    let (username, password) = plain_credentials(token);
    if username.is_empty() && password.is_empty() {
        return;
    }
    result.credentials.push(Credential {
        protocol: "imap".into(),
        mechanism: mechanism.to_string(),
        username,
        password,
        raw: Some(token.to_string()),
        ..Default::default()
    });
}

fn split_max_two(text: &str) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && parts.len() < 2 {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        parts.push(text[start..i].to_string());
    }
    if parts.len() == 2 {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() {
            parts.push(text[i..].to_string());
        }
    }
    parts
}

pub fn imap_transcript(data: &[u8]) -> MailSummary {
    let mut result = empty_summary("imap");
    let raw = &data[..data.len().min(MAX_MESSAGE)];
    let mut position = 0usize;
    let mut selected = String::new();
    while position < raw.len() {
        let (text_raw, literals, next) = read_imap_line(raw, position);
        position = next;
        let text = text_raw.trim().to_string();
        if text.is_empty() {
            continue;
        }
        if text.starts_with('*') {
            if !literals.is_empty() && text.to_uppercase().contains("FETCH") {
                for literal in &literals {
                    if looks_like_message(literal) {
                        result.messages.push(message_entry(
                            literal,
                            "imap",
                            &selected,
                            "FETCH",
                            None,
                            None,
                            None,
                        ));
                    }
                }
            }
            continue;
        }
        if text.starts_with('+') {
            continue;
        }
        let parts = split_max_two(&text);
        if parts.len() < 2 {
            continue;
        }
        let tag = parts[0].clone();
        let command = parts[1].to_uppercase();
        let arguments = parts.get(2).cloned().unwrap_or_default();
        if !imap_tag_ok(&tag) || !imap_command_ok(&command) {
            continue;
        }
        if matches!(command.as_str(), "OK" | "NO" | "BAD" | "BYE" | "PREAUTH") {
            continue;
        }
        result.commands.push(Command {
            tag: Some(tag.clone()),
            command: command.clone(),
            arguments: Some(arguments.clone()),
            literals: Some(literals.iter().map(|item| item.len()).collect()),
            ..Default::default()
        });
        if command == "LOGIN" {
            let tokens = imap_args(&arguments);
            let username = tokens.first().cloned().unwrap_or_default();
            let password = tokens.get(1).cloned().unwrap_or_default();
            if !username.is_empty() || !password.is_empty() {
                result.credentials.push(Credential {
                    protocol: "imap".into(),
                    mechanism: "LOGIN".into(),
                    username,
                    password,
                    tag: Some(tag.clone()),
                    ..Default::default()
                });
            }
        } else if command == "AUTHENTICATE" {
            let tokens = imap_args(&arguments);
            let mechanism = tokens
                .first()
                .map(|item| item.to_uppercase())
                .unwrap_or_default();
            let mut initial = tokens.get(1).cloned().unwrap_or_default();
            if let Some(first) = literals.first() {
                initial = latin1_decode(first);
            }
            if mechanism == "PLAIN" && !initial.is_empty() {
                imap_record_plain(&mut result, &initial, "PLAIN");
            } else if !mechanism.is_empty() {
                result.credentials.push(Credential {
                    protocol: "imap".into(),
                    mechanism,
                    username: String::new(),
                    password: String::new(),
                    raw: Some(initial),
                    tag: Some(tag.clone()),
                    ..Default::default()
                });
            }
        } else if command == "SELECT" || command == "EXAMINE" {
            let tokens = imap_args(&arguments);
            if let Some(first) = tokens.first() {
                selected = first.clone();
                add_mailbox(&mut result, first);
            }
        } else if command == "APPEND" {
            let tokens = imap_args(&arguments);
            let mailbox = tokens
                .first()
                .cloned()
                .unwrap_or_else(|| selected.clone());
            add_mailbox(&mut result, &mailbox);
            for literal in &literals {
                result.messages.push(message_entry(
                    literal,
                    "imap",
                    &mailbox,
                    "APPEND",
                    None,
                    None,
                    None,
                ));
            }
        } else if matches!(command.as_str(), "CREATE" | "DELETE" | "STATUS" | "RENAME") {
            let tokens = imap_args(&arguments);
            if let Some(first) = tokens.first() {
                add_mailbox(&mut result, first);
            }
        } else if command == "FETCH" {
            for literal in &literals {
                if looks_like_message(literal) {
                    result.messages.push(message_entry(
                        literal,
                        "imap",
                        &selected,
                        "FETCH",
                        None,
                        None,
                        None,
                    ));
                }
            }
        }
    }
    result
}

// ---------------------------------------------------------------------------
// POP3
// ---------------------------------------------------------------------------

fn pop3_reply(text: &str) -> bool {
    let upper = text.to_uppercase();
    upper.starts_with("+OK") || upper.starts_with("-ERR")
}

fn pop3_command_ok(command: &str) -> bool {
    let bytes = command.as_bytes();
    if bytes.len() < 2 || bytes.len() > 8 || !bytes[0].is_ascii_uppercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn pop3_body(lines: &[Vec<u8>], mut index: usize) -> (Vec<Vec<u8>>, usize) {
    let mut body: Vec<Vec<u8>> = Vec::new();
    while index < lines.len() {
        let mut line = lines[index].clone();
        index += 1;
        if line == b"." {
            break;
        }
        if line.starts_with(b".") {
            line = line[1..].to_vec();
        }
        if body.is_empty() && pop3_reply(&latin1_decode(&line)) {
            continue;
        }
        body.push(line);
    }
    (body, index)
}

pub fn pop3_transcript(data: &[u8]) -> MailSummary {
    let mut result = empty_summary("pop3");
    let raw = &data[..data.len().min(MAX_MESSAGE)];
    let lines = lines(raw);
    let mut index = 0usize;
    let mut user = String::new();
    while index < lines.len() {
        let text = collapse(&latin1_decode(&lines[index]));
        index += 1;
        if text.is_empty() {
            continue;
        }
        if pop3_reply(&text) || text.starts_with('+') {
            continue;
        }
        let (command_raw, argument_raw) = match text.split_once(' ') {
            Some((cmd, arg)) => (cmd, arg),
            None => (text.as_str(), ""),
        };
        let command = command_raw.to_uppercase();
        let argument = argument_raw.trim().to_string();
        if !pop3_command_ok(&command) {
            continue;
        }
        result.commands.push(Command {
            command: command.clone(),
            argument: Some(argument.clone()),
            ..Default::default()
        });
        if command == "USER" {
            user = argument;
        } else if command == "PASS" {
            result.credentials.push(Credential {
                protocol: "pop3".into(),
                mechanism: "USER".into(),
                username: user.clone(),
                password: argument,
                ..Default::default()
            });
        } else if command == "APOP" {
            let (account, digest) = match argument.split_once(' ') {
                Some((a, d)) => (a.to_string(), d.to_string()),
                None => (argument.clone(), String::new()),
            };
            if !account.is_empty() || !digest.is_empty() {
                result.credentials.push(Credential {
                    protocol: "pop3".into(),
                    mechanism: "APOP".into(),
                    username: account,
                    password: digest.clone(),
                    digest: Some(digest),
                    ..Default::default()
                });
            }
        } else if command == "RETR" || command == "TOP" {
            let (body, next) = pop3_body(&lines, index);
            index = next;
            if !body.is_empty() {
                let mut raw_message: Vec<u8> = Vec::new();
                for (i, item) in body.iter().enumerate() {
                    if i > 0 {
                        raw_message.extend_from_slice(b"\r\n");
                    }
                    raw_message.extend_from_slice(item);
                }
                raw_message.extend_from_slice(b"\r\n");
                let number = argument
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_string();
                result.messages.push(message_entry(
                    &raw_message,
                    "pop3",
                    "",
                    &command,
                    None,
                    None,
                    Some(number),
                ));
            }
        } else if command == "UIDL" {
            let (body, next) = pop3_body(&lines, index);
            index = next;
            for line in &body {
                let fields = split_max_two(&latin1_decode(line));
                if fields.len() == 2 {
                    result.uids.push(UidEntry {
                        message: fields[0].clone(),
                        uid: fields[1].trim().to_string(),
                    });
                }
            }
            if !argument.is_empty() && body.is_empty() {
                let fields = split_max_two(&argument);
                if fields.len() == 2 {
                    result.uids.push(UidEntry {
                        message: fields[0].clone(),
                        uid: fields[1].trim().to_string(),
                    });
                }
            }
        }
    }
    result
}

// ---------------------------------------------------------------------------
// Dispatcher
// ---------------------------------------------------------------------------

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|window| window == needle)
}

fn ascii_upper(data: &[u8]) -> Vec<u8> {
    data.iter().map(|b| b.to_ascii_uppercase()).collect()
}

fn sniff_protocol(raw: &[u8]) -> String {
    let head = &raw[..raw.len().min(8192)];
    let upper = ascii_upper(head);
    if contains_bytes(&upper, b"EHLO ")
        || contains_bytes(&upper, b"HELO ")
        || contains_bytes(&upper, b"MAIL FROM:")
        || contains_bytes(&upper, b"AUTH PLAIN")
    {
        return "smtp".into();
    }
    if contains_bytes(&upper, b"+OK")
        && (contains_bytes(&upper, b"USER ")
            || contains_bytes(&upper, b"PASS ")
            || contains_bytes(&upper, b"RETR")
            || contains_bytes(&upper, b"APOP "))
    {
        return "pop3".into();
    }
    let imap_re = imap_sniff_re();
    if imap_re.is_match(head) || imap_sniff_upper_re().is_match(&upper) {
        return "imap".into();
    }
    String::new()
}

fn imap_sniff_re() -> &'static regex::bytes::Regex {
    static RE: OnceLock<regex::bytes::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::bytes::Regex::new(r"(?m)^\* OK").unwrap())
}

fn imap_sniff_upper_re() -> &'static regex::bytes::Regex {
    static RE: OnceLock<regex::bytes::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::bytes::Regex::new(r"(?m)^\S+ (?:LOGIN|FETCH|APPEND|SELECT)\b").unwrap()
    })
}

pub fn mail_summary(protocol: &str, data: &[u8]) -> MailSummary {
    let mut name = collapse(protocol).to_lowercase();
    let kind = match name.as_str() {
        "smtp" | "esmtp" | "submission" => Some("smtp"),
        "imap" | "imap4" => Some("imap"),
        "pop3" | "pop" => Some("pop3"),
        _ => None,
    };
    let kind = match kind {
        Some(kind) => kind,
        None => {
            let head = &data[..data.len().min(8192)];
            name = sniff_protocol(head);
            match name.as_str() {
                "smtp" => "smtp",
                "imap" => "imap",
                "pop3" => "pop3",
                _ => {
                    let fallback = if name.is_empty() { "mail" } else { name.as_str() };
                    return empty_summary(fallback);
                }
            }
        }
    };
    match kind {
        "smtp" => smtp_transcript(data),
        "imap" => imap_transcript(data),
        _ => pop3_transcript(data),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mime_attachments_and_hashes() {
        let flag = b"flag{mail_attachment}";
        let mut raw: Vec<u8> = Vec::new();
        raw.extend_from_slice(
            b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: =?utf-8?B?5rWL6K+V6YKu5Lu2?=\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"fnet-mail-boundary\"\r\n\r\n",
        );
        raw.extend_from_slice(
            b"--fnet-mail-boundary\r\nContent-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: quoted-printable\r\nContent-Disposition: inline; filename=\"body.txt\"\r\n\r\ncaf=C3=A9 quoted printable\r\n\r\n",
        );
        raw.extend_from_slice(
            b"--fnet-mail-boundary\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"flag.txt\"\r\n\r\n",
        );
        raw.extend_from_slice(crate::codec::b64_encode(flag).as_bytes());
        raw.extend_from_slice(b"\r\n\r\n--fnet-mail-boundary--\r\n");
        let message = parse_message(&raw);
        let entries = attachment_entries(Some(&message));
        assert_eq!(entries.len(), 2);
        let flag_entry = entries.iter().find(|e| e.filename == "flag.txt").unwrap();
        assert_eq!(flag_entry.content_type, "application/octet-stream");
        assert_eq!(flag_entry.data, flag);
        assert_eq!(flag_entry.md5, hex::encode(Md5::digest(flag)));
        assert_eq!(flag_entry.sha256, hex::encode(Sha256::digest(flag)));
        assert!(!flag_entry.inline);
        let body_entry = entries.iter().find(|e| e.filename == "body.txt").unwrap();
        assert!(body_entry.inline);
        assert_eq!(
            String::from_utf8_lossy(&body_entry.data).trim(),
            "café quoted printable"
        );
        let summary = header_summary(Some(&message));
        assert_eq!(summary.subject, "测试邮件");
        assert_eq!(summary.from, "Alice <alice@example.com>");
    }

    #[test]
    fn smtp_transcript_auth_and_data() {
        let token = crate::codec::b64_encode(b"\x00alice\x00s3cret");
        let mut raw = String::new();
        raw.push_str("220 mx.example ESMTP ready\r\n");
        raw.push_str("EHLO client.example\r\n");
        raw.push_str("250-mx.example\r\n");
        raw.push_str("250 AUTH PLAIN LOGIN\r\n");
        raw.push_str(&format!("AUTH PLAIN {token}\r\n"));
        raw.push_str("235 2.7.0 Authentication successful\r\n");
        raw.push_str("MAIL FROM:<alice@example.com>\r\n250 OK\r\n");
        raw.push_str("RCPT TO:<bob@example.com>\r\n250 OK\r\n");
        raw.push_str("DATA\r\n354 End data\r\n");
        raw.push_str("From: alice@example.com\r\nTo: bob@example.com\r\nSubject: hi\r\n\r\nbody\r\n.\r\n");
        raw.push_str("250 OK queued\r\nQUIT\r\n221 Bye\r\n");
        let result = smtp_transcript(raw.as_bytes());
        assert_eq!(result.mail_from, vec!["alice@example.com"]);
        assert_eq!(result.rcpt_to, vec!["bob@example.com"]);
        assert_eq!(result.credentials.len(), 1);
        assert_eq!(result.credentials[0].mechanism, "PLAIN");
        assert_eq!(result.credentials[0].username, "alice");
        assert_eq!(result.credentials[0].password, "s3cret");
        assert_eq!(result.messages.len(), 1);
        assert_eq!(result.messages[0].summary.subject, "hi");
        assert_eq!(result.messages[0].summary.from, "alice@example.com");
        assert_eq!(
            String::from_utf8_lossy(&result.messages[0].message.payload())
                .trim(),
            "body"
        );
        let commands: Vec<&str> = result.commands.iter().map(|c| c.command.as_str()).collect();
        for expected in ["EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"] {
            assert!(commands.contains(&expected));
        }
    }

    #[test]
    fn smtp_trailing_newline_produces_empty_data_message() {
        let raw = b"EHLO test\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<d@e.f>\r\nDATA\r\n";
        let result = smtp_transcript(raw);
        assert_eq!(result.messages.len(), 1);
        assert_eq!(result.messages[0].size, 2);
        assert_eq!(result.messages[0].summary.subject, "");
    }

    #[test]
    fn imap_login_select_and_fetch_literal() {
        let inner = b"From: a@example.com\r\nTo: b@example.com\r\nSubject: imap\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nimap body\r\n";
        let mut raw: Vec<u8> = Vec::new();
        raw.extend_from_slice(b"* OK IMAP4rev1 ready\r\na1 LOGIN alice s3cret\r\na1 OK LOGIN completed\r\na2 SELECT \"INBOX\"\r\n* 3 EXISTS\r\na2 OK [READ-WRITE] SELECT completed\r\na3 FETCH 1 BODY[]\r\n");
        raw.extend_from_slice(format!("* 1 FETCH (BODY[] {{{}}}\r\n", inner.len()).as_bytes());
        raw.extend_from_slice(inner);
        raw.extend_from_slice(b")\r\na3 OK FETCH completed\r\n");
        let result = imap_transcript(&raw);
        assert_eq!(result.credentials[0].username, "alice");
        assert_eq!(result.credentials[0].password, "s3cret");
        assert!(result.mailboxes.contains(&"INBOX".to_string()));
        assert_eq!(result.messages.len(), 1);
        assert_eq!(result.messages[0].mailbox, "INBOX");
        assert_eq!(result.messages[0].summary.subject, "imap");
        let commands: Vec<&str> = result.commands.iter().map(|c| c.command.as_str()).collect();
        assert_eq!(commands, vec!["LOGIN", "SELECT", "FETCH"]);
    }

    #[test]
    fn pop3_user_pass_retr_and_uidl() {
        let raw = b"+OK POP3 server ready\r\nUSER alice\r\n+OK user accepted\r\nPASS s3cret\r\n+OK logged in\r\nUIDL\r\n+OK unique-id listing follows\r\n1 ABC123\r\n.\r\nRETR 1\r\n+OK 120 octets\r\nFrom: a@example.com\r\nSubject: pop\r\n\r\nhello pop\r\n.\r\nQUIT\r\n+OK bye\r\n";
        let result = pop3_transcript(raw);
        assert_eq!(result.credentials[0].username, "alice");
        assert_eq!(result.credentials[0].password, "s3cret");
        assert_eq!(result.uids.len(), 1);
        assert_eq!(result.uids[0].uid, "ABC123");
        assert_eq!(result.messages.len(), 1);
        assert_eq!(result.messages[0].summary.subject, "pop");
        assert_eq!(
            String::from_utf8_lossy(&result.messages[0].message.payload()).trim(),
            "hello pop"
        );
        let commands: Vec<&str> = result.commands.iter().map(|c| c.command.as_str()).collect();
        assert!(commands.contains(&"RETR"));
        assert!(!commands.contains(&"+OK"));
    }

    #[test]
    fn garbage_and_truncated_transcripts_are_safe() {
        let garbage = b"\x00\xff\x01 garbage \x02\r\n\x03\x04";
        for parser in [smtp_transcript, imap_transcript, pop3_transcript] {
            let result = parser(garbage);
            assert!(result.commands.is_empty());
            assert!(result.credentials.is_empty());
            assert!(result.messages.is_empty());
        }
        assert_eq!(mail_summary("pop3", garbage).messages.len(), 0);
        assert_eq!(mail_summary("nope", garbage).protocol, "mail");
        let truncated: &[&[u8]] = &[
            b"MAIL FROM:<a@example.com>\r\nDATA\r\nSubject: x\r\n",
            b"a1 APPEND INBOX {500}\r\nshort",
            b"* 1 FETCH (BODY[] {400}\r\nSubject: x",
            b"RETR 1\r\nSubject: x\r\n",
        ];
        for data in truncated {
            let _ = smtp_transcript(data);
            let _ = imap_transcript(data);
            let _ = pop3_transcript(data);
            let _ = mail_summary("imap", data);
        }
    }

    #[test]
    fn header_summary_decodes_rfc2047_words() {
        let raw = b"From: =?utf-8?B?5byg5LiJ?= <zs@example.com>\r\nTo: =?utf-8?B?5p2O5Zub?= <ls@example.com>\r\nCc: =?utf-8?B?546L5LqU?= <ww@example.com>\r\nSubject: =?utf-8?B?5rWL6K+V6YKu5Lu2?=\r\nDate: Mon, 01 Jan 2024 10:00:00 +0000\r\nMessage-ID: <id@example.com>\r\nReply-To: reply@example.com\r\nReturn-Path: <bounce@example.com>\r\n\r\nbody\r\n";
        let message = parse_message(raw);
        let summary = header_summary(Some(&message));
        assert_eq!(summary.subject, "测试邮件");
        assert!(summary.from.contains("张三"));
        assert!(summary.from.contains("zs@example.com"));
        assert!(summary.to.contains("李四"));
        assert!(summary.cc.contains("王五"));
        assert_eq!(summary.message_id, "<id@example.com>");
        assert_eq!(summary.reply_to, "reply@example.com");
        assert_eq!(summary.return_path, "<bounce@example.com>");
        assert!(summary.date.starts_with("Mon, 01 Jan 2024"));
    }

    #[test]
    fn delivery_chain_parses_hops() {
        let raw = b"Received: from mail.example (mail.example [10.0.0.1]) by mx1.example with ESMTP id ABC123 for <bob@example.com>; Mon, 1 Jan 2024 10:00:00 +0000\r\nReceived: from client.example (client.example [10.0.0.2]) by mail.example with ESMTPS id XYZ789; Mon, 1 Jan 2024 09:59:00 +0000\r\nSubject: hops\r\n\r\nbody\r\n";
        let message = parse_message(raw);
        let chain = delivery_chain(Some(&message));
        assert_eq!(chain.len(), 2);
        assert!(chain[0].from.starts_with("mail.example"));
        assert_eq!(chain[0].by, "mx1.example");
        assert_eq!(chain[0].with, "ESMTP");
        assert_eq!(chain[0].id, "ABC123");
        assert_eq!(chain[0].r#for, "<bob@example.com>");
        assert!(chain[0].date.starts_with("Mon, 1 Jan 2024"));
        assert_eq!(chain[1].by, "mail.example");
        assert_eq!(chain[1].with, "ESMTPS");
        assert_eq!(chain[1].id, "XYZ789");
    }
}
