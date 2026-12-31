//! WebSocket raw-stream parsing and the ``protocols.websocket`` handler.
//!
//! Port of ``fnet/utils/websocket.py`` and the WebSocket section of
//! ``fnet/features/protocols.py``.

use std::io::Read;

use flate2::read::DeflateDecoder;
use fnet_core::context::FeatureContext;
use fnet_core::pcap::{hex_to_bytes, payload_text_bytes, printable_ratio};

use crate::common::{clean_cell, table, tshark_rows};
use crate::protocols::{
    col_names, decoded_candidates, py_str_value, report_flags, MAX_LINES, MAX_RAW,
};
use crate::pyutil::py_splitlines;
use crate::streams::{reassemble_rows, STREAM_FIELDS};

pub const OP_CONTINUATION: u8 = 0;
pub const OP_TEXT: u8 = 1;
pub const OP_BINARY: u8 = 2;
pub const OP_CLOSE: u8 = 8;
pub const OP_PING: u8 = 9;
pub const OP_PONG: u8 = 10;

pub const MAX_FRAME: usize = 64 * 1024 * 1024;
pub const MAX_MESSAGE: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
    pub masked: bool,
    pub rsv1: bool,
    pub frame: String,
}

impl Frame {
    pub fn name(&self) -> String {
        opcode_name(self.opcode)
    }

    pub fn control(&self) -> bool {
        matches!(self.opcode, OP_CLOSE | OP_PING | OP_PONG)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub opcode: u8,
    pub payload: Vec<u8>,
    pub frames: Vec<String>,
    pub compressed: bool,
    pub control: bool,
}

impl Message {
    pub fn name(&self) -> String {
        opcode_name(self.opcode)
    }

    pub fn binary(&self) -> bool {
        self.opcode == OP_BINARY
    }
}

pub fn opcode_name(opcode: u8) -> String {
    match opcode {
        OP_CONTINUATION => "continuation".to_string(),
        OP_TEXT => "text".to_string(),
        OP_BINARY => "binary".to_string(),
        OP_CLOSE => "close".to_string(),
        OP_PING => "ping".to_string(),
        OP_PONG => "pong".to_string(),
        other => format!("opcode-{other}"),
    }
}

fn protocol_opcode_name(opcode: u8) -> Option<&'static str> {
    match opcode {
        OP_TEXT => Some("text"),
        OP_BINARY => Some("binary"),
        OP_CLOSE => Some("close"),
        OP_PING => Some("ping"),
        OP_PONG => Some("pong"),
        _ => None,
    }
}

fn find_crlfcrlf(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|window| window == b"\r\n\r\n")
}

pub fn strip_http_handshake(data: &[u8]) -> (Vec<u8>, bool) {
    let Some(index) = find_crlfcrlf(data) else {
        return (data.to_vec(), false);
    };
    let head = &data[..index];
    let rest = &data[index + 4..];
    let lowered = head.to_ascii_lowercase();
    let contains = |needle: &[u8]| {
        lowered
            .windows(needle.len())
            .any(|window| window == needle)
    };
    if contains(b"http/1.")
        || contains(b"get ")
        || contains(b"post ")
        || contains(b"sec-websocket")
        || contains(b"upgrade: websocket")
    {
        (rest.to_vec(), true)
    } else {
        (data.to_vec(), false)
    }
}

pub fn unmask(payload: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return payload.to_vec();
    }
    payload
        .iter()
        .enumerate()
        .map(|(index, byte)| byte ^ key[index % 4])
        .collect()
}

fn parse_one(buffer: &mut Vec<u8>, frame_hint: &str) -> Option<Frame> {
    if buffer.len() < 2 {
        return None;
    }
    let first = buffer[0];
    let second = buffer[1];
    let fin = first & 0x80 != 0;
    let rsv1 = first & 0x40 != 0;
    let opcode = first & 0x0F;
    let masked = second & 0x80 != 0;
    let mut length = (second & 0x7F) as u64;
    let mut offset = 2usize;
    if length == 126 {
        if buffer.len() < 4 {
            return None;
        }
        length = u16::from_be_bytes([buffer[2], buffer[3]]) as u64;
        offset = 4;
    } else if length == 127 {
        if buffer.len() < 10 {
            return None;
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&buffer[2..10]);
        length = u64::from_be_bytes(bytes);
        offset = 10;
    }
    if length > MAX_FRAME as u64 {
        buffer.remove(0);
        return None;
    }
    let length = length as usize;
    let mut key: Vec<u8> = Vec::new();
    if masked {
        if buffer.len() < offset + 4 {
            return None;
        }
        key = buffer[offset..offset + 4].to_vec();
        offset += 4;
    }
    let total = offset + length;
    if buffer.len() < total {
        return None;
    }
    let payload = buffer[offset..total].to_vec();
    let payload = if masked {
        unmask(&payload, &key)
    } else {
        payload
    };
    buffer.drain(..total);
    Some(Frame {
        fin,
        opcode,
        payload,
        masked,
        rsv1,
        frame: frame_hint.to_string(),
    })
}

#[derive(Debug, Clone, Default)]
pub struct FrameParser {
    pub buffer: Vec<u8>,
    pub handshake_done: bool,
    frame_hint: String,
}

impl FrameParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, data: &[u8], frame: &str) -> Vec<Frame> {
        if data.is_empty() {
            return Vec::new();
        }
        if self.buffer.is_empty() && !frame.is_empty() {
            self.frame_hint = frame.to_string();
        }
        let prepared: Vec<u8>;
        let current: &[u8] = if !self.handshake_done {
            let (stripped, done) = strip_http_handshake(data);
            if done {
                self.handshake_done = true;
                prepared = stripped;
                &prepared
            } else {
                self.buffer.extend_from_slice(data);
                if find_crlfcrlf(&self.buffer).is_none() {
                    return Vec::new();
                }
                let (stripped, done) = strip_http_handshake(&self.buffer);
                self.handshake_done = true;
                prepared = if done {
                    stripped
                } else {
                    self.buffer.clone()
                };
                self.buffer.clear();
                &prepared
            }
        } else {
            data
        };
        self.buffer.extend_from_slice(current);
        let mut frames: Vec<Frame> = Vec::new();
        loop {
            let hint = if self.frame_hint.is_empty() {
                frame.to_string()
            } else {
                self.frame_hint.clone()
            };
            let Some(frame_obj) = parse_one(&mut self.buffer, &hint) else {
                break;
            };
            frames.push(frame_obj);
            self.frame_hint = if !self.buffer.is_empty() {
                frame.to_string()
            } else {
                String::new()
            };
        }
        frames
    }
}

pub fn parse_frames(data: &[u8], frame: &str) -> Vec<Frame> {
    let mut parser = FrameParser::new();
    parser.handshake_done = true;
    parser.feed(data, frame)
}

pub fn inflate_message(payload: &[u8], max_size: usize) -> Vec<u8> {
    if payload.is_empty() {
        return Vec::new();
    }
    let mut data = payload.to_vec();
    if !data.ends_with(b"\x00\x00\xff\xff") {
        data.extend_from_slice(b"\x00\x00\xff\xff");
    }
    let decoder = DeflateDecoder::new(&data[..]);
    let mut limited = decoder.take(max_size as u64);
    let mut out: Vec<u8> = Vec::new();
    match limited.read_to_end(&mut out) {
        Ok(_) => out,
        Err(_) => Vec::new(),
    }
}

fn finish_message(current: &mut Option<Message>, inflate: bool, messages: &mut Vec<Message>) {
    let Some(mut message) = current.take() else {
        return;
    };
    if inflate && message.compressed {
        let plain = inflate_message(&message.payload, MAX_MESSAGE);
        if !plain.is_empty() {
            message.payload = plain;
        }
    }
    messages.push(message);
}

pub fn reassemble(frames: &[Frame], inflate: bool) -> Vec<Message> {
    let mut messages: Vec<Message> = Vec::new();
    let mut current: Option<Message> = None;
    for frame in frames {
        if frame.control() {
            messages.push(Message {
                opcode: frame.opcode,
                payload: frame.payload.clone(),
                frames: vec![frame.frame.clone()],
                compressed: false,
                control: true,
            });
            continue;
        }
        if frame.opcode == OP_TEXT || frame.opcode == OP_BINARY {
            finish_message(&mut current, inflate, &mut messages);
            current = Some(Message {
                opcode: frame.opcode,
                payload: frame.payload.clone(),
                frames: vec![frame.frame.clone()],
                compressed: frame.rsv1,
                control: false,
            });
        } else if frame.opcode == OP_CONTINUATION {
            match current.as_mut() {
                None => {
                    current = Some(Message {
                        opcode: OP_BINARY,
                        payload: frame.payload.clone(),
                        frames: vec![frame.frame.clone()],
                        compressed: false,
                        control: false,
                    });
                }
                Some(message) => {
                    message.payload.extend_from_slice(&frame.payload);
                    message.frames.push(frame.frame.clone());
                }
            }
        } else {
            finish_message(&mut current, inflate, &mut messages);
            messages.push(Message {
                opcode: frame.opcode,
                payload: frame.payload.clone(),
                frames: vec![frame.frame.clone()],
                compressed: false,
                control: true,
            });
            continue;
        }
        if frame.fin {
            finish_message(&mut current, inflate, &mut messages);
        }
        if let Some(message) = current.as_mut() {
            if message.payload.len() > MAX_MESSAGE {
                message.payload.truncate(MAX_MESSAGE);
                finish_message(&mut current, inflate, &mut messages);
            }
        }
    }
    finish_message(&mut current, inflate, &mut messages);
    messages
}

pub fn parse_messages(data: &[u8], inflate: bool) -> Vec<Message> {
    reassemble(&parse_frames(data, ""), inflate)
}

pub fn looks_like_frame(data: &[u8]) -> bool {
    if data.len() < 2 {
        return false;
    }
    let opcode = data[0] & 0x0F;
    opcode <= 10 && (data[0] & 0x30) == 0
}

fn lstrip_ascii_ws(data: &[u8]) -> &[u8] {
    let mut index = 0usize;
    while index < data.len() && matches!(data[index], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        index += 1;
    }
    &data[index..]
}

fn ws_stream_ids(ctx: &FeatureContext) -> Vec<String> {
    let fields = vec!["tcp.stream".to_string()];
    let rows = tshark_rows(ctx, &fields, "websocket", MAX_RAW, None);
    let mut streams: Vec<String> = Vec::new();
    for row in rows {
        let value = row.first().cloned().unwrap_or_default();
        if !value.is_empty() && !streams.contains(&value) {
            streams.push(value);
        }
    }
    streams
}

fn ws_raw_messages(
    ctx: &mut FeatureContext,
    streams: &[String],
    inflate: bool,
) -> Vec<(String, String, Message)> {
    if streams.is_empty() {
        return Vec::new();
    }
    let clauses: Vec<String> = streams
        .iter()
        .map(|stream| format!("tcp.stream == {stream}"))
        .collect();
    let fields = col_names(STREAM_FIELDS);
    let rows = tshark_rows(ctx, &fields, &clauses.join(" || "), MAX_RAW, None);
    let mut messages: Vec<(String, String, Message)> = Vec::new();
    for item in reassemble_rows(&rows) {
        if ctx.check_cancel().is_err() {
            return messages;
        }
        if item.gaps > 0 || item.truncated {
            ctx.report(
                &format!(
                    "WebSocket stream {} 存在丢包/截断，部分消息可能不完整",
                    item.stream
                ),
                "warn",
            );
        }
        let mut parser = FrameParser::new();
        let stripped = lstrip_ascii_ws(&item.data);
        if !stripped.is_empty()
            && !stripped.starts_with(b"GET ")
            && !stripped.starts_with(b"POST ")
            && !stripped.starts_with(b"HTTP/")
            && looks_like_frame(stripped)
        {
            parser.handshake_done = true;
        }
        let mut frames: Vec<Frame> = Vec::new();
        for (start, end, frame) in &item.segments {
            frames.extend(parser.feed(&item.data[*start..*end], frame));
        }
        for message in reassemble(&frames, inflate) {
            messages.push((item.stream.clone(), item.src.clone(), message));
        }
    }
    messages
}

fn ws_opcode_for_tshark(opcode: &str) -> String {
    if !opcode.is_empty() && opcode.chars().all(|ch| ch.is_ascii_digit()) {
        if let Ok(number) = opcode.parse::<u64>() {
            if let Ok(small) = u8::try_from(number) {
                if let Some(name) = protocol_opcode_name(small) {
                    return name.to_string();
                }
            }
        }
    }
    if opcode.is_empty() {
        "-".to_string()
    } else {
        opcode.to_string()
    }
}

fn websocket_inflate_value(value: Option<&serde_json::Value>) -> bool {
    let raw = match value {
        Some(value) => py_str_value(value),
        None => "1".to_string(),
    };
    let lowered = raw.to_lowercase();
    !matches!(lowered.as_str(), "0" | "false" | "no" | "off")
}

pub fn websocket(ctx: &mut FeatureContext) {
    let inflate = websocket_inflate_value(ctx.param("websocket_deflate"));
    let streams = ws_stream_ids(ctx);
    let raw_messages = ws_raw_messages(ctx, &streams, inflate);
    let fields = col_names(&[
        "frame.number",
        "tcp.stream",
        "websocket.opcode",
        "websocket.payload.text",
        "websocket.payload",
    ]);
    let rows = tshark_rows(ctx, &fields, "websocket", MAX_RAW, None);
    if rows.is_empty() && raw_messages.is_empty() {
        ctx.report("===== WebSocket =====", "good");
        ctx.report("没有发现 WebSocket 消息", "warn");
        return;
    }
    ctx.report("===== WebSocket 消息 =====", "good");
    let mut summary: Vec<Vec<String>> = Vec::new();
    let mut count = 0usize;
    if !raw_messages.is_empty() {
        ctx.report(
            &format!(
                "消息级还原：{} 条（含分片与控制帧）",
                raw_messages.len()
            ),
            "good",
        );
        for (stream, src, message) in raw_messages {
            let joined = message
                .frames
                .iter()
                .take(8)
                .cloned()
                .collect::<Vec<_>>()
                .join(",");
            let frames = if joined.is_empty() {
                "-".to_string()
            } else {
                joined
            };
            let op_name = message.name();
            let data = message.payload;
            let text = if data.is_empty() {
                String::new()
            } else {
                payload_text_bytes(&data)
            };
            let printable = !data.is_empty() && printable_ratio(&data) >= 0.6;
            if message.control {
                ctx.report(
                    &format!(
                        "[{frames}] {op_name} stream {stream} {} ({} 字节)",
                        if src.is_empty() { "-" } else { src.as_str() },
                        data.len()
                    ),
                    "debug",
                );
                continue;
            }
            count += 1;
            let suffix = if message.compressed { " [deflate]" } else { "" };
            if !text.is_empty() && printable {
                for line in py_splitlines(&text).into_iter().take(20) {
                    if !line.trim().is_empty() {
                        ctx.report(
                            &format!(
                                "[{frames}] {op_name}{suffix}: {}",
                                clean_cell(line, 260)
                            ),
                            "info",
                        );
                    }
                }
            } else {
                ctx.report(
                    &format!(
                        "[{frames}] {op_name}{suffix} stream {stream} {} ({} 字节二进制)",
                        if src.is_empty() { "-" } else { src.as_str() },
                        data.len()
                    ),
                    "info",
                );
                let first = message
                    .frames
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "0".to_string());
                let filename = format!("ws_bin_{first}_{stream}.bin");
                let _ = ctx.write_output(&filename, &data);
            }
            let content = if printable {
                clean_cell(&text, 120)
            } else {
                "<binary>".to_string()
            };
            summary.push(vec![
                frames.clone(),
                stream.clone(),
                format!("{op_name}{suffix}"),
                content,
            ]);
            report_flags(ctx, &text, &frames, &format!("WebSocket {op_name}"));
            if printable {
                for (method, value) in decoded_candidates(&text) {
                    ctx.report(
                        &format!("[{frames}] {method} 解码: {}", clean_cell(&value, 200)),
                        "good",
                    );
                    report_flags(ctx, &value, &frames, &format!("WebSocket {method} 解码"));
                }
            }
            if ctx.check_cancel().is_err() {
                return;
            }
        }
    } else {
        for row in rows {
            let mut values = row.clone();
            values.resize(fields.len(), String::new());
            let frame = values[0].clone();
            let stream = values[1].clone();
            let opcode = values[2].clone();
            let text_value = values[3].clone();
            let raw = values[4].clone();
            let data = hex_to_bytes(&raw);
            let text = if !text_value.is_empty() {
                text_value
            } else {
                payload_text_bytes(&data)
            };
            let op_name = ws_opcode_for_tshark(&opcode);
            if text.is_empty() {
                summary.push(vec![frame, stream, op_name, String::new()]);
                continue;
            }
            count += 1;
            for line in py_splitlines(&text).into_iter().take(20) {
                if !line.trim().is_empty() {
                    ctx.report(
                        &format!("[{frame}] {op_name}: {}", clean_cell(line, 260)),
                        "info",
                    );
                }
            }
            summary.push(vec![
                frame.clone(),
                stream,
                op_name.clone(),
                clean_cell(&text, 120),
            ]);
            report_flags(ctx, &text, &frame, &format!("WebSocket {op_name}"));
            for (method, value) in decoded_candidates(&text) {
                ctx.report(
                    &format!("[{frame}] {method} 解码: {}", clean_cell(&value, 200)),
                    "good",
                );
                report_flags(ctx, &value, &frame, &format!("WebSocket {method} 解码"));
            }
            if ctx.check_cancel().is_err() {
                return;
            }
        }
    }
    table(
        ctx,
        "WebSocket 摘要",
        &col_names(&["帧", "流", "类型", "内容"]),
        &summary,
        MAX_LINES,
        160,
    );
    if count > 0 {
        ctx.report(&format!("共解析 {count} 条可读 WebSocket 消息"), "good");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn frame_bytes(opcode: u8, payload: &[u8], fin: bool, rsv1: bool, mask: Option<&[u8]>) -> Vec<u8> {
        let first = (if fin { 0x80 } else { 0 }) | (if rsv1 { 0x40 } else { 0 }) | opcode;
        let length = payload.len();
        let mut head: Vec<u8> = Vec::new();
        if length < 126 {
            head.push(if mask.is_some() { 0x80 | length as u8 } else { length as u8 });
        } else if length < 65536 {
            head.push(if mask.is_some() { 0x80 | 126 } else { 126 });
            head.extend_from_slice(&(length as u16).to_be_bytes());
        } else {
            head.push(if mask.is_some() { 0x80 | 127 } else { 127 });
            head.extend_from_slice(&(length as u64).to_be_bytes());
        }
        let mut out = vec![first];
        out.extend_from_slice(&head);
        if let Some(key) = mask {
            out.extend_from_slice(key);
            out.extend(unmask(payload, key));
        } else {
            out.extend_from_slice(payload);
        }
        out
    }

    fn deflate_raw(payload: &[u8]) -> Vec<u8> {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(payload).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn masked_and_unmasked_frames() {
        let data = frame_bytes(OP_TEXT, b"hello", true, false, Some(b"abcd"));
        let frames = parse_frames(&data, "1");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].opcode, OP_TEXT);
        assert!(frames[0].masked);
        assert_eq!(frames[0].payload, b"hello");
        assert_eq!(frames[0].frame, "1");

        let data = frame_bytes(OP_TEXT, b"world", true, false, None);
        let frames = parse_frames(&data, "2");
        assert_eq!(frames[0].payload, b"world");
        assert!(!frames[0].masked);
    }

    #[test]
    fn incremental_parse_and_frame_hint() {
        let data = frame_bytes(OP_TEXT, b"split", true, false, Some(b"1234"));
        let mut parser = FrameParser::new();
        parser.handshake_done = true;
        assert!(parser.feed(&data[..3], "1").is_empty());
        let frames = parser.feed(&data[3..], "2");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload, b"split");
        assert_eq!(frames[0].frame, "1");
    }

    #[test]
    fn multiple_frames_in_one_payload() {
        let mut data = frame_bytes(OP_TEXT, b"one", true, false, None);
        data.extend(frame_bytes(OP_TEXT, b"two", true, false, None));
        let payloads: Vec<Vec<u8>> = parse_frames(&data, "")
            .into_iter()
            .map(|item| item.payload)
            .collect();
        assert_eq!(payloads, vec![b"one".to_vec(), b"two".to_vec()]);
    }

    #[test]
    fn handshake_is_skipped() {
        let mut data = b"GET /chat HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n".to_vec();
        data.extend(frame_bytes(OP_TEXT, b"after", true, false, None));
        let mut parser = FrameParser::new();
        let frames = parser.feed(&data, "1");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload, b"after");
        assert!(parser.handshake_done);
    }

    #[test]
    fn fragmented_message_and_control_frame() {
        let frames = vec![
            Frame { fin: false, opcode: OP_TEXT, payload: b"Hello ".to_vec(), masked: false, rsv1: false, frame: "1".into() },
            Frame { fin: true, opcode: OP_PING, payload: b"p".to_vec(), masked: false, rsv1: false, frame: "2".into() },
            Frame { fin: false, opcode: OP_CONTINUATION, payload: b"frag".to_vec(), masked: false, rsv1: false, frame: "3".into() },
            Frame { fin: true, opcode: OP_CONTINUATION, payload: b"mented".to_vec(), masked: false, rsv1: false, frame: "4".into() },
        ];
        let messages = reassemble(&frames, true);
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].name(), "ping");
        assert!(messages[0].control);
        assert_eq!(messages[1].name(), "text");
        assert_eq!(messages[1].payload, b"Hello fragmented");
        assert_eq!(messages[1].frames, vec!["1", "3", "4"]);
    }

    #[test]
    fn orphan_continuation_becomes_binary() {
        let frames = vec![Frame {
            fin: true,
            opcode: OP_CONTINUATION,
            payload: b"orphan".to_vec(),
            masked: false,
            rsv1: false,
            frame: "5".into(),
        }];
        let messages = reassemble(&frames, true);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].opcode, OP_BINARY);
        assert_eq!(messages[0].payload, b"orphan");
    }

    #[test]
    fn permessage_deflate_and_garbage() {
        let payload = b"flag{deflated}".repeat(10);
        let compressed = deflate_raw(&payload);
        let frames = vec![Frame {
            fin: true,
            opcode: OP_BINARY,
            payload: compressed,
            masked: false,
            rsv1: true,
            frame: "1".into(),
        }];
        let messages = reassemble(&frames, true);
        assert_eq!(messages[0].payload, payload);
        assert!(messages[0].compressed);
        assert!(inflate_message(b"not deflate", MAX_MESSAGE).is_empty());
        assert!(inflate_message(&[], MAX_MESSAGE).is_empty());
    }

    fn make_ctx(
        dir: &std::path::Path,
    ) -> (FeatureContext, std::sync::Arc<fnet_core::logger::JobLog>) {
        use fnet_core::config::Config;
        use fnet_core::context::CancelToken;
        use fnet_core::logger::JobLog;
        use serde_json::Map;
        use std::sync::Arc;

        let config = Arc::new(Config::new(Some(dir.join("config.ini"))));
        let log = Arc::new(JobLog::new("test", 1000));
        let sink: Arc<dyn fnet_core::logger::LogSink> = log.clone();
        let ctx = FeatureContext::new(
            config,
            sink,
            None,
            String::new(),
            Map::new(),
            None,
            CancelToken::new(),
            dir.to_path_buf(),
            "pcap".into(),
        );
        (ctx, log)
    }

    #[test]
    fn deflate_parameter_follows_python_truthiness() {
        assert!(websocket_inflate_value(None));
        assert!(!websocket_inflate_value(Some(&serde_json::json!("0"))));
        assert!(!websocket_inflate_value(Some(&serde_json::json!("FALSE"))));
        assert!(!websocket_inflate_value(Some(&serde_json::json!("no"))));
        assert!(!websocket_inflate_value(Some(&serde_json::json!("off"))));
        assert!(!websocket_inflate_value(Some(&serde_json::json!(false))));
        assert!(websocket_inflate_value(Some(&serde_json::json!("1"))));
        assert!(websocket_inflate_value(Some(&serde_json::Value::Null)));
    }

    #[test]
    fn websocket_handler_reports_no_messages_without_tshark() {
        let dir = tempfile::tempdir().unwrap();
        let (mut ctx, log) = make_ctx(dir.path());
        websocket(&mut ctx);
        let texts: Vec<String> = log.records().into_iter().map(|item| item.text).collect();
        assert!(texts.contains(&"===== WebSocket =====".to_string()));
        assert!(texts.contains(&"没有发现 WebSocket 消息".to_string()));
        assert!(ctx.findings.is_empty());
    }

    #[test]
    fn helpers_strip_handshake_and_look_like_frame() {
        let data = b"GET / HTTP/1.1\r\nUpgrade: websocket\r\n\r\nbody";
        let (stripped, done) = strip_http_handshake(data);
        assert!(done);
        assert_eq!(stripped, b"body");
        let payload = b"\x81\x02hi";
        assert_eq!(strip_http_handshake(payload), (payload.to_vec(), false));
        assert!(looks_like_frame(b"\x81\x02hi"));
        assert!(!looks_like_frame(b""));
        assert!(!looks_like_frame(b"\xb1\x02hi"));
        assert!(!looks_like_frame(b"\x8b\x00"));
        assert_eq!(ws_opcode_for_tshark("1"), "text");
        assert_eq!(ws_opcode_for_tshark(""), "-");
        assert_eq!(ws_opcode_for_tshark("99"), "99");
    }
}
