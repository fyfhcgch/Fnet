//! HTTP/2 framing, HPACK decoding and the ``protocols.http2`` handler.
//!
//! Port of ``fnet/utils/http2.py`` and the HTTP/2 section of
//! ``fnet/features/protocols.py``.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use fnet_core::context::FeatureContext;
use fnet_core::pcap::{file_magic_bytes, payload_text_bytes, printable_ratio};
use regex::Regex;

use crate::common::{clean_cell, table, tshark_rows};
use crate::crypto_w1e::md5_hex;
use crate::protocols::{
    col_names, decode_basic, detected, report_credential, report_flags, safe_name, text_from_hex,
    Detection, MAX_LINES, MAX_RAW,
};
use crate::protocols_hpack::{HUFFMAN_CODES, HUFFMAN_LENGTHS, STATIC_TABLE};
use crate::pyutil::{is_printable_char, py_splitlines};
use crate::streams::{default_ports, reassemble_rows, StreamData, STREAM_FIELDS};

pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub const MAX_FRAME: usize = 16_777_215;
pub const MAX_HEADER_BLOCK: usize = 4 * 1024 * 1024;
pub const MAX_BODY: usize = 8 * 1024 * 1024;
pub const MAX_FRAMES: usize = 200_000;

pub fn frame_type_name(frame_type: u8) -> String {
    match frame_type {
        0 => "DATA".to_string(),
        1 => "HEADERS".to_string(),
        2 => "PRIORITY".to_string(),
        3 => "RST_STREAM".to_string(),
        4 => "SETTINGS".to_string(),
        5 => "PUSH_PROMISE".to_string(),
        6 => "PING".to_string(),
        7 => "GOAWAY".to_string(),
        8 => "WINDOW_UPDATE".to_string(),
        9 => "CONTINUATION".to_string(),
        other => format!("TYPE_{other}"),
    }
}

pub fn error_code_name(code: u32) -> String {
    let name = match code {
        0 => "NO_ERROR",
        1 => "PROTOCOL_ERROR",
        2 => "INTERNAL_ERROR",
        3 => "FLOW_CONTROL_ERROR",
        4 => "SETTINGS_TIMEOUT",
        5 => "STREAM_CLOSED",
        6 => "FRAME_SIZE_ERROR",
        7 => "REFUSED_STREAM",
        8 => "CANCEL",
        9 => "COMPRESSION_ERROR",
        10 => "CONNECT_ERROR",
        11 => "ENHANCE_YOUR_CALM",
        12 => "INADEQUATE_SECURITY",
        13 => "HTTP_1_1_REQUIRED",
        other => return other.to_string(),
    };
    name.to_string()
}

pub fn setting_name(key: u16) -> String {
    let name = match key {
        1 => "HEADER_TABLE_SIZE",
        2 => "ENABLE_PUSH",
        3 => "MAX_CONCURRENT_STREAMS",
        4 => "INITIAL_WINDOW_SIZE",
        5 => "MAX_FRAME_SIZE",
        6 => "MAX_HEADER_LIST_SIZE",
        other => return other.to_string(),
    };
    name.to_string()
}

fn flag_names(name: &str, flags: u8) -> Vec<&'static str> {
    let table: &[(u8, &'static str)] = match name {
        "DATA" => &[(0x1, "END_STREAM"), (0x8, "PADDED")],
        "HEADERS" => &[
            (0x1, "END_STREAM"),
            (0x4, "END_HEADERS"),
            (0x8, "PADDED"),
            (0x20, "PRIORITY"),
        ],
        "CONTINUATION" => &[(0x4, "END_HEADERS")],
        "SETTINGS" => &[(0x1, "ACK")],
        "PUSH_PROMISE" => &[(0x4, "END_HEADERS"), (0x8, "PADDED")],
        "PING" => &[(0x1, "ACK")],
        _ => &[],
    };
    table
        .iter()
        .filter(|(bit, _)| flags & *bit != 0)
        .map(|(_, label)| *label)
        .collect()
}

// ---------------------------------------------------------------------------
// HPACK
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct HuffNode {
    child: [i32; 2],
    symbol: Option<u16>,
}

fn huffman_tree() -> &'static Vec<HuffNode> {
    static TREE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    TREE.get_or_init(|| {
        let mut nodes: Vec<HuffNode> = vec![HuffNode {
            child: [-1, -1],
            symbol: None,
        }];
        for (symbol, (&code, &length)) in HUFFMAN_CODES
            .iter()
            .zip(HUFFMAN_LENGTHS.iter())
            .enumerate()
        {
            let mut node = 0usize;
            for bit_index in (0..length).rev() {
                let bit = ((code >> bit_index) & 1) as usize;
                if nodes[node].child[bit] == -1 {
                    let next = nodes.len();
                    nodes.push(HuffNode {
                        child: [-1, -1],
                        symbol: None,
                    });
                    nodes[node].child[bit] = next as i32;
                }
                node = nodes[node].child[bit] as usize;
            }
            nodes[node].symbol = Some(symbol as u16);
        }
        nodes
    })
}

pub fn huffman_decode(data: &[u8]) -> Result<String, String> {
    let tree = huffman_tree();
    let mut out: Vec<u8> = Vec::new();
    let mut node = 0usize;
    let mut bits_seen = 0usize;
    for &byte in data {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            let next = tree[node].child[bit];
            if next < 0 {
                return Err("invalid Huffman code".to_string());
            }
            node = next as usize;
            bits_seen += 1;
            if let Some(symbol) = tree[node].symbol {
                if symbol == 256 {
                    return Err("EOS symbol in Huffman string".to_string());
                }
                out.push(symbol as u8);
                node = 0;
                bits_seen = 0;
            }
        }
    }
    if node != 0 {
        if bits_seen >= 8 {
            return Err("invalid Huffman padding".to_string());
        }
        let mut probe = node;
        while tree[probe].symbol.is_none() {
            let zero = tree[probe].child[0];
            let one = tree[probe].child[1];
            if zero < 0 || one < 0 {
                break;
            }
            probe = one as usize;
        }
        if tree[probe].symbol != Some(256) {
            return Err("invalid Huffman padding".to_string());
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

pub fn decode_integer(data: &[u8], offset: usize, prefix: u8) -> Result<(u128, usize), String> {
    if offset >= data.len() {
        return Err("truncated integer".to_string());
    }
    let mask: u128 = (1u128 << prefix) - 1;
    let mut value = (data[offset] as u128) & mask;
    let mut pos = offset + 1;
    if value < mask {
        return Ok((value, pos));
    }
    let mut shift: u32 = 0;
    loop {
        if pos >= data.len() {
            return Err("truncated integer".to_string());
        }
        let byte = data[pos];
        pos += 1;
        value += ((byte & 0x7F) as u128) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return Ok((value, pos));
        }
        if shift > 63 {
            return Err("integer overflow".to_string());
        }
    }
}

fn decode_string(data: &[u8], offset: usize) -> Result<(String, usize), String> {
    if offset >= data.len() {
        return Err("truncated string".to_string());
    }
    let huffman = data[offset] & 0x80 != 0;
    let (length_value, mut pos) = decode_integer(data, offset, 7)?;
    let length = usize::try_from(length_value).map_err(|_| "truncated string".to_string())?;
    if pos.checked_add(length).map(|end| end > data.len()).unwrap_or(true) {
        return Err("truncated string".to_string());
    }
    let raw = &data[pos..pos + length];
    pos += length;
    if huffman {
        Ok((huffman_decode(raw)?, pos))
    } else {
        Ok((String::from_utf8_lossy(raw).into_owned(), pos))
    }
}

#[derive(Debug, Clone)]
pub struct HpackDecoder {
    pub max_table_size: usize,
    pub dynamic: Vec<(String, String)>,
    pub size_updates: Vec<u128>,
    pub indexed_hits: usize,
    pub literal_count: usize,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl HpackDecoder {
    pub fn new(max_table_size: usize) -> Self {
        HpackDecoder {
            max_table_size,
            dynamic: Vec::new(),
            size_updates: Vec::new(),
            indexed_hits: 0,
            literal_count: 0,
        }
    }

    fn size(&self) -> usize {
        self.dynamic
            .iter()
            .map(|(name, value)| name.chars().count() + value.chars().count() + 32)
            .sum()
    }

    fn evict(&mut self) {
        while !self.dynamic.is_empty() && self.size() > self.max_table_size {
            self.dynamic.pop();
        }
    }

    fn add(&mut self, name: String, value: String) {
        if name.chars().count() + value.chars().count() + 32 > self.max_table_size {
            return;
        }
        self.dynamic.insert(0, (name, value));
        self.evict();
    }

    fn lookup(&self, index: u128) -> Result<(String, String), String> {
        if index == 0 {
            return Err(format!("invalid header index {index}"));
        }
        let static_len = STATIC_TABLE.len() as u128;
        if index <= static_len {
            let (name, value) = STATIC_TABLE[(index - 1) as usize];
            return Ok((name.to_string(), value.to_string()));
        }
        let position = (index - static_len - 1) as usize;
        if position >= self.dynamic.len() {
            return Err(format!("header index {index} outside dynamic table"));
        }
        Ok(self.dynamic[position].clone())
    }

    pub fn decode(&mut self, data: &[u8]) -> Result<Vec<(String, String)>, String> {
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut offset = 0usize;
        while offset < data.len() {
            let first = data[offset];
            if first & 0x80 != 0 {
                let (index, next) = decode_integer(data, offset, 7)?;
                offset = next;
                headers.push(self.lookup(index)?);
                self.indexed_hits += 1;
                continue;
            }
            if first & 0x40 != 0 {
                let (index, mut next) = decode_integer(data, offset, 6)?;
                let name = if index != 0 {
                    self.lookup(index)?.0
                } else {
                    let (name, after) = decode_string(data, next)?;
                    next = after;
                    name
                };
                let (value, after) = decode_string(data, next)?;
                offset = after;
                headers.push((name.clone(), value.clone()));
                self.add(name, value);
                self.literal_count += 1;
                continue;
            }
            if first & 0x20 != 0 {
                let (size, next) = decode_integer(data, offset, 5)?;
                offset = next;
                if let Ok(size_value) = usize::try_from(size) {
                    if size_value < self.max_table_size {
                        self.max_table_size = size_value;
                    }
                }
                self.evict();
                self.size_updates.push(size);
                continue;
            }
            let _never = first & 0x10 != 0;
            let (index, mut next) = decode_integer(data, offset, 4)?;
            let name = if index != 0 {
                self.lookup(index)?.0
            } else {
                let (name, after) = decode_string(data, next)?;
                next = after;
                name
            };
            let (value, after) = decode_string(data, next)?;
            offset = after;
            headers.push((name, value));
            self.literal_count += 1;
        }
        Ok(headers)
    }
}

// ---------------------------------------------------------------------------
// Frames and streams
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2Frame {
    pub type_: u8,
    pub flags: u8,
    pub stream: u32,
    pub payload: Vec<u8>,
    pub offset: usize,
    pub frame: String,
}

impl H2Frame {
    pub fn name(&self) -> String {
        frame_type_name(self.type_)
    }

    pub fn flag_names(&self) -> Vec<&'static str> {
        flag_names(&self.name(), self.flags)
    }

    pub fn describe(&self) -> String {
        let flags = self.flag_names().join(",");
        if flags.is_empty() {
            format!("{} stream={}", self.name(), self.stream)
        } else {
            format!("{} stream={} [{flags}]", self.name(), self.stream)
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct H2Stream {
    pub stream: u32,
    pub headers: Vec<(String, String)>,
    pub trailers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub frames: Vec<String>,
    pub ended: bool,
    pub padding: usize,
}

impl H2Stream {
    pub fn header(&self, name: &str, default: &str) -> String {
        let lowered = name.to_lowercase();
        for (key, value) in self.headers.iter().chain(self.trailers.iter()) {
            if key.to_lowercase() == lowered {
                return value.clone();
            }
        }
        default.to_string()
    }

    pub fn headers_dict(&self) -> BTreeMap<String, String> {
        let mut out: BTreeMap<String, String> = BTreeMap::new();
        for (key, value) in &self.headers {
            out.entry(key.to_lowercase()).or_insert_with(|| value.clone());
        }
        out
    }

    pub fn body_bytes(&self) -> &[u8] {
        &self.body
    }

    pub fn truncated(&self) -> bool {
        self.body.len() >= MAX_BODY
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2SettingEntry {
    pub id: u16,
    pub name: String,
    pub value: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2Settings {
    pub frame: String,
    pub entries: Vec<H2SettingEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2Priority {
    pub dependency: u32,
    pub exclusive: bool,
    pub weight: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2Goaway {
    pub last_stream: u32,
    pub code: u32,
    pub name: String,
    pub debug: String,
    pub frame: String,
}

#[derive(Debug, Clone, Default)]
pub struct H2Side {
    pub streams: HashMap<u32, H2Stream>,
    pub settings: Vec<H2Settings>,
    /// Ordered map mirroring Python's insertion-ordered dict.
    pub priorities: Vec<(u32, H2Priority)>,
    /// Ordered map mirroring Python's insertion-ordered dict.
    pub resets: Vec<(u32, u32)>,
    pub goaway: Option<H2Goaway>,
    pub pings: usize,
    pub window_updates: usize,
    pub pushes: Vec<u32>,
    pub frame_count: usize,
    pub truncated: bool,
    pub decode_errors: usize,
}

impl H2Side {
    pub fn stream_mut(&mut self, number: u32) -> &mut H2Stream {
        self.streams.entry(number).or_insert_with(|| H2Stream {
            stream: number,
            ..Default::default()
        })
    }

    pub fn stream(&self, number: u32) -> Option<&H2Stream> {
        self.streams.get(&number)
    }

    fn set_priority(&mut self, stream: u32, priority: H2Priority) {
        if let Some(entry) = self.priorities.iter_mut().find(|(key, _)| *key == stream) {
            entry.1 = priority;
        } else {
            self.priorities.push((stream, priority));
        }
    }

    fn set_reset(&mut self, stream: u32, code: u32) {
        if let Some(entry) = self.resets.iter_mut().find(|(key, _)| *key == stream) {
            entry.1 = code;
        } else {
            self.resets.push((stream, code));
        }
    }
}

pub fn parse_frames(
    data: &[u8],
    frame_at: Option<&dyn Fn(usize) -> String>,
    max_frames: usize,
) -> (Vec<H2Frame>, bool) {
    let mut offset = 0usize;
    let length = data.len();
    if data.starts_with(PREFACE) {
        offset = PREFACE.len();
    }
    let mut frames: Vec<H2Frame> = Vec::new();
    let mut truncated = false;
    while offset + 9 <= length {
        let header = &data[offset..offset + 9];
        let frame_length =
            ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize;
        let frame_type = header[3];
        let flags = header[4];
        let stream = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7FFF_FFFF;
        if frame_length > MAX_FRAME {
            truncated = true;
            break;
        }
        if offset + 9 + frame_length > length {
            truncated = true;
            break;
        }
        let payload = data[offset + 9..offset + 9 + frame_length].to_vec();
        let frame_number = frame_at.map(|lookup| lookup(offset)).unwrap_or_default();
        frames.push(H2Frame {
            type_: frame_type,
            flags,
            stream,
            payload,
            offset,
            frame: frame_number,
        });
        offset += 9 + frame_length;
        if frames.len() >= max_frames {
            truncated = true;
            break;
        }
    }
    (frames, truncated)
}

fn strip_padding(payload: &[u8], padded: bool) -> Result<(Vec<u8>, usize), String> {
    if !padded {
        return Ok((payload.to_vec(), 0));
    }
    if payload.is_empty() {
        return Err("padded frame without pad length".to_string());
    }
    let pad = payload[0] as usize;
    if pad + 1 > payload.len() {
        return Err("invalid frame padding".to_string());
    }
    let end = payload.len() - pad;
    Ok((payload[1..end].to_vec(), pad))
}

#[derive(Debug, Default)]
struct PendingState {
    block: Vec<u8>,
    end_stream: bool,
}

pub fn parse_direction(
    data: &[u8],
    frame_at: Option<&dyn Fn(usize) -> String>,
    max_body: usize,
) -> H2Side {
    let mut side = H2Side::default();
    let (frames, truncated) = parse_frames(data, frame_at, MAX_FRAMES);
    side.frame_count = frames.len();
    side.truncated = truncated;
    let mut decoder = HpackDecoder::new(4096);
    let mut pending: HashMap<u32, PendingState> = HashMap::new();
    for frame in &frames {
        side.stream_mut(frame.stream);
        if apply_frame(&mut side, frame, &mut decoder, &mut pending, max_body).is_err() {
            side.decode_errors += 1;
        }
    }
    if !pending.is_empty() {
        side.truncated = true;
    }
    side
}

fn apply_frame(
    side: &mut H2Side,
    frame: &H2Frame,
    decoder: &mut HpackDecoder,
    pending: &mut HashMap<u32, PendingState>,
    max_body: usize,
) -> Result<(), String> {
    let name = frame.name();
    match name.as_str() {
        "SETTINGS" => {
            if frame.flags & 0x1 != 0 || frame.stream != 0 {
                return Ok(());
            }
            let mut entries: Vec<H2SettingEntry> = Vec::new();
            let payload = &frame.payload;
            let mut offset = 0usize;
            while offset + 6 <= payload.len() {
                let key = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
                let value = u32::from_be_bytes([
                    payload[offset + 2],
                    payload[offset + 3],
                    payload[offset + 4],
                    payload[offset + 5],
                ]);
                entries.push(H2SettingEntry {
                    id: key,
                    name: setting_name(key),
                    value,
                });
                offset += 6;
            }
            side.settings.push(H2Settings {
                frame: frame.frame.clone(),
                entries,
            });
            return Ok(());
        }
        "PING" => {
            side.pings += 1;
            return Ok(());
        }
        "GOAWAY" => {
            if frame.payload.len() >= 8 {
                let last = u32::from_be_bytes([
                    frame.payload[0],
                    frame.payload[1],
                    frame.payload[2],
                    frame.payload[3],
                ]) & 0x7FFF_FFFF;
                let code = u32::from_be_bytes([
                    frame.payload[4],
                    frame.payload[5],
                    frame.payload[6],
                    frame.payload[7],
                ]);
                let debug = String::from_utf8_lossy(&frame.payload[8..]).into_owned();
                let debug: String = debug.chars().take(400).collect();
                side.goaway = Some(H2Goaway {
                    last_stream: last,
                    code,
                    name: error_code_name(code),
                    debug,
                    frame: frame.frame.clone(),
                });
            }
            return Ok(());
        }
        "WINDOW_UPDATE" => {
            side.window_updates += 1;
            return Ok(());
        }
        "PRIORITY" => {
            if frame.payload.len() >= 5 {
                let dependency = u32::from_be_bytes([
                    frame.payload[0],
                    frame.payload[1],
                    frame.payload[2],
                    frame.payload[3],
                ]);
                side.set_priority(
                    frame.stream,
                    H2Priority {
                        dependency: dependency & 0x7FFF_FFFF,
                        exclusive: dependency & 0x8000_0000 != 0,
                        weight: frame.payload[4] as u32 + 1,
                    },
                );
            }
            return Ok(());
        }
        "RST_STREAM" => {
            if frame.payload.len() >= 4 {
                let code = u32::from_be_bytes([
                    frame.payload[0],
                    frame.payload[1],
                    frame.payload[2],
                    frame.payload[3],
                ]);
                side.set_reset(frame.stream, code);
                side.stream_mut(frame.stream).ended = true;
            }
            return Ok(());
        }
        "HEADERS" | "PUSH_PROMISE" => {
            side.stream_mut(frame.stream).frames.push(frame.frame.clone());
            if name == "PUSH_PROMISE" {
                if frame.payload.len() < 4 {
                    return Err("short push promise".to_string());
                }
                let promised = u32::from_be_bytes([
                    frame.payload[0],
                    frame.payload[1],
                    frame.payload[2],
                    frame.payload[3],
                ]) & 0x7FFF_FFFF;
                side.pushes.push(promised);
                let rest = &frame.payload[4..];
                let padded = frame.flags & 0x8 != 0;
                let (payload, _pad) = strip_padding(rest, padded)?;
                let state = pending.entry(promised).or_default();
                state.block.extend_from_slice(&payload);
                if frame.flags & 0x4 != 0 {
                    let state = pending.remove(&promised).unwrap_or_default();
                    let block = state.block;
                    side.stream_mut(promised);
                    let headers =
                        decoder.decode(&block[..block.len().min(MAX_HEADER_BLOCK)])?;
                    side.stream_mut(promised).headers.extend(headers);
                }
                return Ok(());
            }
            let mut payload = frame.payload.clone();
            if frame.flags & 0x8 != 0 {
                let (stripped, pad) = strip_padding(&payload, true)?;
                payload = stripped;
                side.stream_mut(frame.stream).padding += pad;
            }
            if frame.flags & 0x20 != 0 {
                if payload.len() < 5 {
                    return Err("short priority block".to_string());
                }
                let dependency =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                side.set_priority(
                    frame.stream,
                    H2Priority {
                        dependency: dependency & 0x7FFF_FFFF,
                        exclusive: dependency & 0x8000_0000 != 0,
                        weight: payload[4] as u32 + 1,
                    },
                );
                payload = payload[5..].to_vec();
            }
            let state = pending.entry(frame.stream).or_default();
            state.block.extend_from_slice(&payload);
            state.end_stream = frame.flags & 0x1 != 0;
            if frame.flags & 0x4 != 0 {
                let state = pending.remove(&frame.stream).unwrap_or_default();
                let block = state.block;
                let end_stream = state.end_stream;
                let headers = decoder.decode(&block[..block.len().min(MAX_HEADER_BLOCK)])?;
                let stream = side.stream_mut(frame.stream);
                if !stream.headers.is_empty() {
                    stream.trailers.extend(headers);
                } else {
                    stream.headers.extend(headers);
                }
                if end_stream {
                    stream.ended = true;
                }
            }
            return Ok(());
        }
        "CONTINUATION" => {
            let Some(state) = pending.get_mut(&frame.stream) else {
                return Err("continuation without a pending header block".to_string());
            };
            state.block.extend_from_slice(&frame.payload);
            if frame.flags & 0x4 != 0 {
                let state = pending.remove(&frame.stream).unwrap_or_default();
                let block = state.block;
                let end_stream = state.end_stream;
                let headers = decoder.decode(&block[..block.len().min(MAX_HEADER_BLOCK)])?;
                let stream = side.stream_mut(frame.stream);
                if !stream.headers.is_empty() {
                    stream.trailers.extend(headers);
                } else {
                    stream.headers.extend(headers);
                }
                if end_stream {
                    stream.ended = true;
                }
            }
            return Ok(());
        }
        "DATA" => {
            side.stream_mut(frame.stream);
            let (payload, pad) = strip_padding(&frame.payload, frame.flags & 0x8 != 0)?;
            let overflow;
            {
                let stream = side.stream_mut(frame.stream);
                stream.padding += pad;
                stream.frames.push(frame.frame.clone());
                let room = max_body.saturating_sub(stream.body.len());
                overflow = payload.len() > room;
                let take = room.min(payload.len());
                stream.body.extend_from_slice(&payload[..take]);
            }
            if overflow {
                side.truncated = true;
            }
            if frame.flags & 0x1 != 0 {
                side.stream_mut(frame.stream).ended = true;
            }
            return Ok(());
        }
        _ => return Ok(()),
    }
}

// ---------------------------------------------------------------------------
// gRPC / Protobuf
// ---------------------------------------------------------------------------

pub fn grpc_messages(body: &[u8], max_messages: usize) -> Vec<(bool, Vec<u8>)> {
    let mut messages: Vec<(bool, Vec<u8>)> = Vec::new();
    let mut offset = 0usize;
    while offset + 5 <= body.len() && messages.len() < max_messages {
        let compressed = body[offset] & 0x1 != 0;
        let length = u32::from_be_bytes([
            body[offset + 1],
            body[offset + 2],
            body[offset + 3],
            body[offset + 4],
        ]) as usize;
        if offset + 5 + length > body.len() {
            break;
        }
        messages.push((
            compressed,
            body[offset + 5..offset + 5 + length].to_vec(),
        ));
        offset += 5 + length;
    }
    messages
}

fn read_varint(data: &[u8], offset: usize) -> Result<(u128, usize), ()> {
    let mut value: u128 = 0;
    let mut shift: u32 = 0;
    let mut pos = offset;
    while pos < data.len() {
        let byte = data[pos];
        pos += 1;
        value |= ((byte & 0x7F) as u128) << shift;
        if byte & 0x80 == 0 {
            return Ok((value, pos));
        }
        shift += 7;
        if shift > 63 {
            break;
        }
    }
    Err(())
}

fn utf8ish(chunk: &[u8]) -> bool {
    if chunk.is_empty() {
        return false;
    }
    if std::str::from_utf8(chunk).is_err() {
        return false;
    }
    chunk
        .iter()
        .all(|&byte| (32..127).contains(&byte) || matches!(byte, 9 | 10 | 13) || byte > 127)
}

pub fn protobuf_fields(data: &[u8], depth: usize, max_fields: usize) -> Vec<String> {
    if depth > 3 || data.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<String> = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() && lines.len() < max_fields {
        let Ok((key, next)) = read_varint(data, offset) else {
            break;
        };
        offset = next;
        let number = key >> 3;
        let wire = (key & 0x7) as u32;
        if number == 0 {
            break;
        }
        match wire {
            0 => {
                let Ok((value, next)) = read_varint(data, offset) else {
                    break;
                };
                offset = next;
                lines.push(format!("#{number} varint={value}"));
            }
            1 => {
                if offset + 8 > data.len() {
                    break;
                }
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&data[offset..offset + 8]);
                let value = u64::from_le_bytes(bytes);
                lines.push(format!("#{number} fixed64={value}"));
                offset += 8;
            }
            2 => {
                let Ok((length_value, next)) = read_varint(data, offset) else {
                    break;
                };
                offset = next;
                let Ok(length) = usize::try_from(length_value) else {
                    break;
                };
                if offset.checked_add(length).map(|end| end > data.len()).unwrap_or(true) {
                    break;
                }
                let chunk = &data[offset..offset + length];
                offset += length;
                let text = if utf8ish(chunk) {
                    String::from_utf8(chunk.to_vec()).ok()
                } else {
                    None
                };
                let printable = text
                    .as_deref()
                    .map(|value| !value.is_empty() && value.chars().all(is_printable_char))
                    .unwrap_or(false);
                if printable {
                    let shown: String = text
                        .as_deref()
                        .unwrap_or("")
                        .chars()
                        .take(200)
                        .collect();
                    lines.push(format!("#{number} string={shown}"));
                } else if !chunk.is_empty() {
                    let remaining = max_fields.saturating_sub(lines.len());
                    let nested = protobuf_fields(chunk, depth + 1, remaining);
                    if !nested.is_empty() {
                        lines.push(format!("#{number} message:"));
                        for item in nested {
                            lines.push(format!("  {item}"));
                        }
                    } else {
                        let hex_part: String = chunk
                            .iter()
                            .take(32)
                            .map(|byte| format!("{byte:02x}"))
                            .collect();
                        let suffix = if chunk.len() > 32 { "…" } else { "" };
                        lines.push(format!("#{number} bytes={hex_part}{suffix}"));
                    }
                }
            }
            5 => {
                if offset + 4 > data.len() {
                    break;
                }
                let value = u32::from_le_bytes([
                    data[offset],
                    data[offset + 1],
                    data[offset + 2],
                    data[offset + 3],
                ]);
                lines.push(format!("#{number} fixed32={value}"));
                offset += 4;
            }
            _ => break,
        }
    }
    lines
}

pub fn is_grpc(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .any(|(key, value)| key.to_lowercase() == "content-type" && value.to_lowercase().contains("grpc"))
}

pub fn looks_like_http2(data: &[u8], min_frames: usize) -> bool {
    if data.is_empty() {
        return false;
    }
    if data.starts_with(PREFACE) {
        return true;
    }
    let (frames, _truncated) = parse_frames(data, None, MAX_FRAMES);
    frames.len() >= min_frames && frames.iter().take(min_frames).all(|frame| frame.type_ <= 9)
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

fn h2_side_kind(side: &H2Side) -> &'static str {
    let methods = side
        .streams
        .values()
        .filter(|item| {
            !item.header(":method", "").is_empty() || !item.header(":path", "").is_empty()
        })
        .count();
    let statuses = side
        .streams
        .values()
        .filter(|item| !item.header(":status", "").is_empty())
        .count();
    if methods > 0 && statuses == 0 {
        "request"
    } else if statuses > 0 && methods == 0 {
        "response"
    } else if methods > 0 && statuses > 0 {
        "mixed"
    } else {
        "unknown"
    }
}

fn is_client_to_server(dport: &str, server_ports: &[i64]) -> bool {
    match dport.trim().parse::<i64>() {
        Ok(port) => server_ports.contains(&port),
        Err(_) => false,
    }
}

fn h2_pick_sides<'a>(
    first: &'a H2Side,
    second: &'a H2Side,
    first_dport: &str,
    second_dport: &str,
    server_ports: &[i64],
) -> (&'a H2Side, &'a H2Side) {
    let kind_first = h2_side_kind(first);
    let kind_second = h2_side_kind(second);
    if kind_first == "request" && kind_second != "request" {
        return (first, second);
    }
    if kind_second == "request" && kind_first != "request" {
        return (second, first);
    }
    if is_client_to_server(first_dport, server_ports)
        && !is_client_to_server(second_dport, server_ports)
    {
        return (first, second);
    }
    (second, first)
}

const INTERESTING_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "content-type",
    "user-agent",
    "x-api-key",
    "x-auth-token",
    "grpc-status",
    "grpc-message",
    "te",
    "referer",
    "origin",
];

fn h2_header_text(headers: &[(String, String)]) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for (name, value) in headers {
        let lowered = name.to_lowercase();
        if lowered.starts_with(':') || INTERESTING_HEADERS.contains(&lowered.as_str()) {
            lines.push(format!("{name}: {}", clean_cell(value, 400)));
        }
    }
    lines
}

fn h2_body_summary(body: &[u8], headers: &[(String, String)]) -> Vec<String> {
    if body.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<String> = Vec::new();
    if is_grpc(headers) {
        let messages = grpc_messages(body, 1000);
        lines.push(format!("gRPC 消息 {} 条", messages.len()));
        for (index, (compressed, payload)) in messages.iter().take(10).enumerate() {
            let suffix = if *compressed { " (压缩)" } else { "" };
            lines.push(format!("  #{}{} {} 字节", index + 1, suffix, payload.len()));
            for field in protobuf_fields(payload, 0, 200).iter().take(20) {
                lines.push(format!("    {field}"));
            }
        }
        return lines;
    }
    if printable_ratio(body) >= 0.7 {
        let text = payload_text_bytes(body);
        for line in py_splitlines(&text).into_iter().take(30) {
            if !line.trim().is_empty() {
                lines.push(clean_cell(line, 300));
            }
        }
    } else {
        lines.push(format!("二进制正文 {} 字节，已导出", body.len()));
    }
    lines
}

fn streams_for_clauses(ctx: &FeatureContext, clauses: &[String]) -> Vec<StreamData> {
    if clauses.is_empty() {
        return Vec::new();
    }
    let fields = col_names(STREAM_FIELDS);
    let rows = tshark_rows(ctx, &fields, &clauses.join(" || "), MAX_RAW, None);
    reassemble_rows(&rows)
}

fn merge_ordered<V: Clone>(first: &[(u32, V)], second: &[(u32, V)]) -> Vec<(u32, V)> {
    let mut out: Vec<(u32, V)> = first.to_vec();
    for (key, value) in second {
        if let Some(entry) = out.iter_mut().find(|(item, _)| item == key) {
            entry.1 = value.clone();
        } else {
            out.push((*key, value.clone()));
        }
    }
    out
}

fn cookie_sensitive_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(session|token|auth|jwt|remember)").unwrap())
}

fn http2_raw(ctx: &mut FeatureContext, detections: &[Detection]) -> Result<usize, String> {
    let mut clauses: Vec<String> = vec!["http2".to_string()];
    if !detections.is_empty() {
        let filter = detections
            .iter()
            .map(|item| format!("tcp.stream == {}", item.stream))
            .collect::<Vec<_>>()
            .join(" || ");
        clauses.push(filter);
    }
    let streams = streams_for_clauses(ctx, &clauses);
    if streams.is_empty() {
        return Ok(0);
    }
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for (index, item) in streams.iter().enumerate() {
        if let Some((_, list)) = groups.iter_mut().find(|(sid, _)| sid == &item.stream) {
            list.push(index);
        } else {
            groups.push((item.stream.clone(), vec![index]));
        }
    }
    let mut server_ports: Vec<i64> = default_ports("http2")
        .iter()
        .map(|port| *port as i64)
        .collect();
    for item in detections {
        if !server_ports.contains(&item.port) {
            server_ports.push(item.port);
        }
    }

    let mut requests = 0usize;
    let mut summary: Vec<Vec<String>> = Vec::new();
    let mut exported = 0usize;
    for (stream_id, indices) in &groups {
        if ctx.check_cancel().is_err() {
            return Ok(requests);
        }
        if indices.len() < 2 {
            let item = &streams[indices[0]];
            let lookup = |offset: usize| item.frame_at(offset);
            let side = parse_direction(&item.data, Some(&lookup), MAX_BODY);
            if let Some(goaway) = &side.goaway {
                ctx.report(
                    &format!(
                        "HTTP/2 stream {stream_id} GOAWAY {} last={}",
                        goaway.name, goaway.last_stream
                    ),
                    "warn",
                );
            }
            continue;
        }
        let first = &streams[indices[0]];
        let second = &streams[indices[1]];
        let lookup_a = |offset: usize| first.frame_at(offset);
        let lookup_b = |offset: usize| second.frame_at(offset);
        let side_a = parse_direction(&first.data, Some(&lookup_a), MAX_BODY);
        let side_b = parse_direction(&second.data, Some(&lookup_b), MAX_BODY);
        let (req_side, resp_side) = h2_pick_sides(
            &side_a,
            &side_b,
            &first.dport,
            &second.dport,
            &server_ports,
        );
        if side_a.decode_errors > 0 || side_b.decode_errors > 0 {
            ctx.report(
                &format!(
                    "HTTP/2 stream {stream_id}: HPACK 解码错误 {} 帧",
                    side_a.decode_errors + side_b.decode_errors
                ),
                "warn",
            );
        }
        if side_a.truncated || side_b.truncated {
            ctx.report(
                &format!(
                    "HTTP/2 stream {stream_id}: 存在截断帧或正文，部分内容可能不完整"
                ),
                "warn",
            );
        }
        if side_a.goaway.is_some() || side_b.goaway.is_some() {
            let goaway = side_a
                .goaway
                .as_ref()
                .or(side_b.goaway.as_ref())
                .unwrap();
            let mut line = format!(
                "HTTP/2 GOAWAY {} last_stream={}",
                goaway.name, goaway.last_stream
            );
            if !goaway.debug.is_empty() {
                line.push_str(&format!(" debug={}", clean_cell(&goaway.debug, 120)));
            }
            ctx.report(&line, "warn");
        }
        if !side_a.resets.is_empty() || !side_b.resets.is_empty() {
            for (number, code) in merge_ordered(&side_a.resets, &side_b.resets) {
                ctx.report(
                    &format!(
                        "HTTP/2 RST_STREAM {number}: {}",
                        error_code_name(code)
                    ),
                    "warn",
                );
            }
        }
        if !side_a.pushes.is_empty() || !side_b.pushes.is_empty() {
            let joined = side_a
                .pushes
                .iter()
                .chain(side_b.pushes.iter())
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            ctx.report(&format!("HTTP/2 PUSH_PROMISE streams: {joined}"), "info");
        }
        if !side_a.settings.is_empty() || !side_b.settings.is_empty() {
            for settings in side_a.settings.iter().chain(side_b.settings.iter()).take(4) {
                if !settings.entries.is_empty() {
                    let parts = settings
                        .entries
                        .iter()
                        .map(|entry| format!("{}={}", entry.name, entry.value))
                        .collect::<Vec<_>>()
                        .join(", ");
                    ctx.report(&format!("HTTP/2 SETTINGS: {parts}"), "debug");
                }
            }
        }
        if !side_a.priorities.is_empty() || !side_b.priorities.is_empty() {
            for (number, priority) in
                merge_ordered(&side_a.priorities, &side_b.priorities)
                    .into_iter()
                    .take(10)
            {
                let mut line = format!(
                    "HTTP/2 优先级 stream {number}: 依赖 {} 权重 {}",
                    priority.dependency, priority.weight
                );
                if priority.exclusive {
                    line.push_str(" 独占");
                }
                ctx.report(&line, "debug");
            }
        }

        let mut numbers: BTreeSet<u32> = BTreeSet::new();
        numbers.extend(req_side.streams.keys().copied());
        numbers.extend(resp_side.streams.keys().copied());
        for number in numbers {
            let Some(request) = req_side.streams.get(&number) else {
                continue;
            };
            let response = resp_side.streams.get(&number);
            if request.headers.is_empty() && request.body.is_empty() {
                continue;
            }
            let mut exchange_headers = request.headers.clone();
            if let Some(response) = response {
                exchange_headers.extend(response.headers.clone());
            }
            let mut method = request.header(":method", "");
            if method.is_empty() {
                method = request.header(":path", "");
            }
            if method.is_empty() && request.headers.is_empty() {
                continue;
            }
            requests += 1;
            let mut authority = request.header(":authority", "");
            if authority.is_empty() {
                authority = request.header("host", "");
            }
            let mut scheme = request.header(":scheme", "");
            if scheme.is_empty() {
                scheme = "https".to_string();
            }
            let mut path = request.header(":path", "");
            if path.is_empty() {
                path = "/".to_string();
            }
            let url = format!(
                "{scheme}://{}{}",
                if authority.is_empty() { "-" } else { &authority },
                path
            );
            let status = response
                .map(|item| item.header(":status", ""))
                .unwrap_or_default();
            let grpc = is_grpc(&exchange_headers);
            let mut frames_list = request.frames.clone();
            if let Some(response) = response {
                frames_list.extend(response.frames.clone());
            }
            let mut seen_frames: HashSet<String> = HashSet::new();
            let unique_frames: Vec<String> = frames_list
                .into_iter()
                .filter(|item| seen_frames.insert(item.clone()))
                .collect();
            let joined_frames = unique_frames.join(",");
            let frames = if joined_frames.is_empty() {
                "-".to_string()
            } else {
                joined_frames
            };
            let tag = if grpc { " [gRPC]" } else { "" };
            ctx.report(
                &format!(
                    "[{frames}] HTTP/2 {} {} -> {}{}",
                    if method.is_empty() { "-" } else { &method },
                    clean_cell(&url, 240),
                    if status.is_empty() { "-" } else { &status },
                    tag
                ),
                "good",
            );
            for line in h2_header_text(&request.headers) {
                ctx.report(&format!("  {line}"), "info");
            }
            if let Some(response) = response {
                let mut all_headers = response.headers.clone();
                all_headers.extend(response.trailers.clone());
                for line in h2_header_text(&all_headers) {
                    ctx.report(&format!("  {line}"), "info");
                }
            }
            for line in h2_body_summary(&request.body, &request.headers) {
                ctx.report(&format!("  请求: {line}"), "info");
            }
            let resp_body: &[u8] = response
                .map(|item| item.body.as_slice())
                .unwrap_or(&[]);
            let resp_headers: &[(String, String)] = response
                .map(|item| item.headers.as_slice())
                .unwrap_or(&[]);
            for line in h2_body_summary(resp_body, resp_headers) {
                ctx.report(&format!("  响应: {line}"), "info");
            }
            summary.push(vec![
                frames.clone(),
                stream_id.clone(),
                clean_cell(if method.is_empty() { "-" } else { &method }, 16),
                clean_cell(&url, 220),
                if status.is_empty() {
                    "-".to_string()
                } else {
                    status.clone()
                },
                request.body.len().to_string(),
                response.map(|item| item.body.len()).unwrap_or(0).to_string(),
            ]);
            ctx.add_finding(
                "http",
                &format!(
                    "HTTP/2 {} {}",
                    if method.is_empty() { "-" } else { &method },
                    url
                ),
                &frames,
                &format!(
                    "stream {stream_id} · status {}{}",
                    if status.is_empty() { "-" } else { &status },
                    if grpc { " · gRPC" } else { "" }
                ),
                "info",
                None,
            );
            let auth = request.header("authorization", "");
            if !auth.is_empty() {
                let basic = decode_basic(&auth);
                if !basic.is_empty() {
                    let (account, secret) = match basic.split_once(':') {
                        Some((account, secret)) => (account.to_string(), secret.to_string()),
                        None => (basic.clone(), String::new()),
                    };
                    report_credential(
                        ctx,
                        &frames,
                        &format!("HTTP/2 Basic {basic}"),
                        &clean_cell(&url, 300),
                        "http",
                        &account,
                        &secret,
                    );
                } else {
                    report_credential(
                        ctx,
                        &frames,
                        &format!("HTTP/2 Authorization {}", clean_cell(&auth, 180)),
                        &clean_cell(&url, 300),
                        "http",
                        "",
                        "",
                    );
                }
            }
            let cookie_values = [
                (
                    "Cookie",
                    request.header("cookie", ""),
                ),
                (
                    "Set-Cookie",
                    response
                        .map(|item| item.header("set-cookie", ""))
                        .unwrap_or_default(),
                ),
            ];
            for (label, value) in cookie_values {
                if value.is_empty() {
                    continue;
                }
                ctx.report(&format!("  {label}: {}", clean_cell(&value, 240)), "info");
                if cookie_sensitive_re().is_match(&value) {
                    ctx.add_finding(
                        "protocol",
                        &format!("HTTP/2 {label}"),
                        &frames,
                        &clean_cell(&value, 500),
                        "info",
                        None,
                    );
                }
            }
            let body_sides: [(&str, &[u8], bool); 2] = [
                ("请求", request.body.as_slice(), true),
                ("响应", resp_body, false),
            ];
            for (label, body, is_request) in body_sides {
                if body.is_empty() {
                    continue;
                }
                let text = if printable_ratio(body) >= 0.6 {
                    payload_text_bytes(body)
                } else {
                    String::new()
                };
                report_flags(
                    ctx,
                    &text,
                    &frames,
                    &format!("HTTP/2 {label}正文 stream {number}"),
                );
                let suffix = if is_request { "req" } else { "resp" };
                let filename = format!(
                    "http2_body_{}_{}_{}.bin",
                    safe_name(stream_id, "file"),
                    number,
                    suffix
                );
                let _ = ctx.write_output(&filename, body);
                exported += 1;
                let digest = md5_hex(body);
                let kind = file_magic_bytes(body);
                let ctype = if is_request {
                    request.header("content-type", "")
                } else {
                    response
                        .map(|item| item.header("content-type", ""))
                        .unwrap_or_default()
                };
                let mut detail = format!(
                    "{} 字节 · {} · md5={}",
                    body.len(),
                    kind,
                    digest
                );
                if !ctype.is_empty() {
                    detail.push_str(&format!(" · {ctype}"));
                }
                ctx.report(&format!("  导出 {filename}: {detail}"), "info");
                let mut extra: BTreeMap<String, String> = BTreeMap::new();
                extra.insert("protocol".to_string(), "http2".to_string());
                ctx.add_finding(
                    "file",
                    &format!("HTTP/2 {label}正文 stream {number}"),
                    &frames,
                    &detail,
                    "info",
                    Some(extra),
                );
            }
            if ctx.check_cancel().is_err() {
                return Ok(requests);
            }
        }
    }
    table(
        ctx,
        "HTTP/2 摘要",
        &col_names(&["帧", "流", "方法", "URL", "状态", "请求字节", "响应字节"]),
        &summary,
        MAX_LINES,
        160,
    );
    if !summary.is_empty() {
        let text = format!(
            "{}\n",
            summary
                .iter()
                .map(|row| row.join("\t"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        let _ = ctx.write_output_text("http2_streams.txt", &text);
    }
    if exported > 0 {
        ctx.report(&format!("已导出 {exported} 个 HTTP/2 正文"), "good");
    }
    Ok(requests)
}

fn http2_tshark(ctx: &mut FeatureContext) -> usize {
    let fields = col_names(&[
        "frame.number",
        "tcp.stream",
        "http2.headers.method",
        "http2.headers.path",
        "http2.headers.authority",
        "http2.headers.scheme",
        "http2.headers.authorization",
        "http2.headers.cookie",
        "http2.headers.set_cookie",
        "http2.headers.content_type",
        "http2.data.data",
    ]);
    let rows = tshark_rows(ctx, &fields, "http2", MAX_RAW, None);
    if rows.is_empty() {
        return 0;
    }
    let mut summary: Vec<Vec<String>> = Vec::new();
    let mut requests = 0usize;
    for row in rows {
        let mut values = row;
        values.resize(fields.len(), String::new());
        let frame = values[0].clone();
        let stream = values[1].clone();
        let method = values[2].clone();
        let path = values[3].clone();
        let authority = values[4].clone();
        let scheme = values[5].clone();
        let authorization = values[6].clone();
        let cookie = values[7].clone();
        let set_cookie = values[8].clone();
        let _content_type = values[9].clone();
        let raw_body = values[10].clone();
        let mut url = String::new();
        if !method.is_empty() || !path.is_empty() || !authority.is_empty() {
            requests += 1;
            url = format!(
                "{}://{}{}",
                if scheme.is_empty() { "https" } else { &scheme },
                if authority.is_empty() { "-" } else { &authority },
                if path.is_empty() { "/" } else { &path }
            );
            summary.push(vec![
                frame.clone(),
                stream.clone(),
                clean_cell(&method, 16),
                clean_cell(&url, 240),
            ]);
            if requests <= MAX_LINES {
                ctx.report(
                    &format!(
                        "[{frame}] {} {url}",
                        if method.is_empty() { "-" } else { &method }
                    ),
                    "good",
                );
            }
            ctx.add_finding(
                "http",
                &format!(
                    "HTTP/2 {} {url}",
                    if method.is_empty() { "-" } else { &method }
                ),
                &frame,
                &format!("stream {stream}"),
                "info",
                None,
            );
        }
        if !authorization.is_empty() {
            let basic = decode_basic(&authorization);
            if !basic.is_empty() {
                let (account, secret) = match basic.split_once(':') {
                    Some((account, secret)) => (account.to_string(), secret.to_string()),
                    None => (basic.clone(), String::new()),
                };
                report_credential(
                    ctx,
                    &frame,
                    &format!("HTTP/2 Basic {basic}"),
                    &clean_cell(&url, 300),
                    "http",
                    &account,
                    &secret,
                );
            } else {
                report_credential(
                    ctx,
                    &frame,
                    &format!("HTTP/2 Authorization {}", clean_cell(&authorization, 180)),
                    &clean_cell(&url, 300),
                    "http",
                    "",
                    "",
                );
            }
        }
        for (value, label) in [(&cookie, "Cookie"), (&set_cookie, "Set-Cookie")] {
            if !value.is_empty() {
                ctx.report(
                    &format!("[{frame}] {label}: {}", clean_cell(value, 240)),
                    "info",
                );
                if cookie_sensitive_re().is_match(value) {
                    ctx.add_finding(
                        "protocol",
                        &format!("HTTP/2 {label}"),
                        &frame,
                        &clean_cell(value, 500),
                        "info",
                        None,
                    );
                }
            }
        }
        let body = text_from_hex(&raw_body);
        if !body.is_empty() {
            for line in py_splitlines(&body).into_iter().take(20) {
                if !line.trim().is_empty() {
                    ctx.report(
                        &format!("[{frame}] 数据: {}", clean_cell(line, 240)),
                        "info",
                    );
                }
            }
            report_flags(ctx, &body, &frame, "HTTP/2 数据帧");
        }
        if ctx.check_cancel().is_err() {
            return requests;
        }
    }
    table(
        ctx,
        "HTTP/2 摘要",
        &col_names(&["帧", "流", "方法", "URL"]),
        &summary,
        MAX_LINES,
        160,
    );
    requests
}

pub fn http2(ctx: &mut FeatureContext) {
    let detections: Vec<Detection> = detected(ctx, "http2")
        .into_iter()
        .filter(|item| item.non_default)
        .collect();
    ctx.report("===== HTTP/2 =====", "good");
    let mut requests = 0usize;
    match http2_raw(ctx, &detections) {
        Ok(count) => requests = count,
        Err(err) => {
            ctx.report(
                &format!("HTTP/2 原始解析失败，回退 tshark: {err}"),
                "warn",
            );
        }
    }
    if requests == 0 {
        requests = http2_tshark(ctx);
    }
    if requests == 0 {
        ctx.report("没有发现可解析的 HTTP/2 请求", "warn");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(((payload.len() >> 16) & 0xFF) as u8);
        out.push(((payload.len() >> 8) & 0xFF) as u8);
        out.push((payload.len() & 0xFF) as u8);
        out.push(kind);
        out.push(flags);
        out.extend_from_slice(&stream.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn encode_integer(mut value: u128, prefix: u8, mask: u8) -> Vec<u8> {
        let limit = (1u128 << prefix) - 1;
        if value < limit {
            return vec![mask | value as u8];
        }
        let mut out = vec![mask | limit as u8];
        value -= limit;
        while value >= 0x80 {
            out.push(((value & 0x7F) as u8) | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
        out
    }

    fn encode_literal(name: &str, value: &str, indexing: bool) -> Vec<u8> {
        let prefix = if indexing { 6 } else { 4 };
        let first = if indexing { 0x40 } else { 0x00 };
        let mut out = encode_integer(0, prefix, first);
        out.extend(encode_integer(name.len() as u128, 7, 0));
        out.extend_from_slice(name.as_bytes());
        out.extend(encode_integer(value.len() as u128, 7, 0));
        out.extend_from_slice(value.as_bytes());
        out
    }

    #[test]
    fn hpack_huffman_static_and_dynamic_table() {
        let block = hex::decode("828684418cf1e3c2e5f23a6ba0ab90f4ff").unwrap();
        let headers = HpackDecoder::new(4096).decode(&block).unwrap();
        assert_eq!(
            headers,
            vec![
                (":method".to_string(), "GET".to_string()),
                (":scheme".to_string(), "http".to_string()),
                (":path".to_string(), "/".to_string()),
                (":authority".to_string(), "www.example.com".to_string()),
            ]
        );
        let mut decoder = HpackDecoder::new(4096);
        let mut data = encode_literal("x-token", "abc", true);
        data.extend(encode_literal("x-token", "def", true));
        data.push(0xbe);
        let headers = decoder.decode(&data).unwrap();
        assert_eq!(headers.last().unwrap().1, "def");
        assert_eq!(decoder.dynamic[0], ("x-token".to_string(), "def".to_string()));
    }

    #[test]
    fn hpack_table_size_update_and_literals() {
        let mut decoder = HpackDecoder::new(4096);
        decoder.decode(&encode_literal("a", "b", true)).unwrap();
        assert!(!decoder.dynamic.is_empty());
        decoder.decode(&[0x20]).unwrap();
        assert!(decoder.dynamic.is_empty());
        assert_eq!(decoder.size_updates, vec![0]);
        let block = [0x10, 0x03, b'a', b'b', b'c', 0x03, b'x', b'y', b'z'];
        let headers = decoder.decode(&block).unwrap();
        assert_eq!(
            headers,
            vec![("abc".to_string(), "xyz".to_string())]
        );
        assert!(huffman_decode(&[0x00]).is_err());
        assert_eq!(huffman_decode(&[0xf1, 0xe3, 0xc7]).unwrap(), "www");
        assert!(decode_integer(&[], 0, 7).is_err());
        assert!(HpackDecoder::new(4096).decode(&[0x80]).is_err());
    }

    #[test]
    fn parses_frames_and_reassembles_streams() {
        let block = {
            let mut data = encode_literal(":method", "POST", false);
            data.extend(encode_literal(":path", "/login", false));
            data
        };
        let mut data = PREFACE.to_vec();
        data.extend(frame(4, 0, 0, &[]));
        data.extend(frame(1, 0x5, 1, &block));
        data.extend(frame(0, 0x0, 1, b"user="));
        data.extend(frame(0, 0x1, 1, b"admin"));
        let (frames, truncated) = parse_frames(&data, None, MAX_FRAMES);
        assert!(!truncated);
        let names: Vec<String> = frames.iter().map(|item| item.name()).collect();
        assert_eq!(names, vec!["SETTINGS", "HEADERS", "DATA", "DATA"]);
        let side = parse_direction(&data, Some(&|offset| offset.to_string()), MAX_BODY);
        let stream = side.stream(1).unwrap();
        assert_eq!(
            stream.headers,
            vec![
                (":method".to_string(), "POST".to_string()),
                (":path".to_string(), "/login".to_string()),
            ]
        );
        assert_eq!(stream.body, b"user=admin");
        assert!(stream.ended);
        assert!(!side.truncated);
    }

    #[test]
    fn continuation_trailers_padding_priority_and_settings() {
        let block = {
            let mut data = encode_literal(":method", "GET", false);
            data.extend(encode_literal(":path", "/x", false));
            data.extend(encode_literal("cookie", "a=b", false));
            data
        };
        let cut = 6;
        let mut data = frame(1, 0x1, 3, &block[..cut]);
        data.extend(frame(9, 0x4, 3, &block[cut..]));
        data.extend(frame(0, 0x1, 3, b"body"));
        let side = parse_direction(&data, None, MAX_BODY);
        let stream = side.stream(3).unwrap();
        assert_eq!(stream.header(":path", ""), "/x");
        assert_eq!(stream.header("cookie", ""), "a=b");
        assert_eq!(stream.body, b"body");
        assert!(stream.ended);

        let headers = encode_literal(":path", "/p", false);
        let mut payload = vec![2];
        payload.extend_from_slice(&[0x00, 0x00, 0x00, 0x03, 0x10]);
        payload.extend_from_slice(&headers);
        payload.extend_from_slice(&[0x00, 0x00]);
        let mut data = frame(1, 0x8 | 0x20 | 0x4, 2, &payload);
        let mut settings_payload = Vec::new();
        settings_payload.extend_from_slice(&1u16.to_be_bytes());
        settings_payload.extend_from_slice(&65535u32.to_be_bytes());
        data.extend(frame(4, 0, 0, &settings_payload));
        let side = parse_direction(&data, None, MAX_BODY);
        let stream = side.stream(2).unwrap();
        assert_eq!(stream.headers, vec![(":path".to_string(), "/p".to_string())]);
        assert_eq!(stream.padding, 2);
        assert_eq!(side.priorities[0].1.weight, 17);
        assert_eq!(side.settings[0].entries[0].name, "HEADER_TABLE_SIZE");
    }

    #[test]
    fn goaway_reset_ping_and_truncation() {
        let mut data = frame(6, 0, 0, b"12345678");
        data.extend(frame(3, 0, 1, &8u32.to_be_bytes()));
        let mut goaway = Vec::new();
        goaway.extend_from_slice(&1u32.to_be_bytes());
        goaway.extend_from_slice(&11u32.to_be_bytes());
        goaway.extend_from_slice(b"calm");
        data.extend(frame(7, 0, 0, &goaway));
        let side = parse_direction(&data, None, MAX_BODY);
        assert_eq!(side.pings, 1);
        assert_eq!(side.resets, vec![(1, 8)]);
        let info = side.goaway.as_ref().unwrap();
        assert_eq!(info.name, "ENHANCE_YOUR_CALM");
        assert_eq!(info.debug, "calm");

        let truncated_data = frame(0, 0, 1, b"abc");
        let (frames, truncated) =
            parse_frames(&truncated_data[..truncated_data.len() - 1], None, MAX_FRAMES);
        assert!(frames.is_empty());
        assert!(truncated);
        assert!(looks_like_http2(PREFACE, 1));
        assert!(looks_like_http2(&frame(4, 0, 0, &[]), 1));
        assert!(!looks_like_http2(b"GET / HTTP/1.1\r\n\r\n", 1));
    }

    #[test]
    fn grpc_and_protobuf_helpers() {
        let payload = [0x08, 0x96, 0x01, 0x12, 0x03, b'a', b'b', b'c'];
        let mut body = vec![0];
        body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        body.extend_from_slice(&payload);
        let messages = grpc_messages(&body, 1000);
        assert_eq!(messages.len(), 1);
        assert!(!messages[0].0);
        assert_eq!(messages[0].1, payload.to_vec());
        let fields = protobuf_fields(&payload, 0, 200);
        assert!(fields.contains(&"#1 varint=150".to_string()));
        assert!(fields.contains(&"#2 string=abc".to_string()));
        let mut truncated = vec![0];
        truncated.extend_from_slice(&10u32.to_be_bytes());
        truncated.extend_from_slice(b"short");
        assert!(grpc_messages(&truncated, 1000).is_empty());
        assert!(is_grpc(&[(
            "content-type".to_string(),
            "application/grpc".to_string()
        )]));
        assert!(!is_grpc(&[(
            "content-type".to_string(),
            "text/plain".to_string()
        )]));
    }

    #[test]
    fn side_kind_pick_sides_and_body_summary() {
        let mut first = H2Side::default();
        first.stream_mut(1).headers.push((":method".into(), "GET".into()));
        let mut second = H2Side::default();
        second.stream_mut(1).headers.push((":status".into(), "200".into()));
        assert_eq!(h2_side_kind(&first), "request");
        assert_eq!(h2_side_kind(&second), "response");
        let (req, resp) = h2_pick_sides(&first, &second, "50000", "443", &[443]);
        assert_eq!(h2_side_kind(req), "request");
        assert_eq!(h2_side_kind(resp), "response");
        let (req, resp) = h2_pick_sides(&second, &first, "443", "50000", &[443]);
        assert_eq!(h2_side_kind(req), "request");
        assert_eq!(h2_side_kind(resp), "response");

        let headers = vec![
            (":method".to_string(), "GET".to_string()),
            ("authorization".to_string(), "Basic abc".to_string()),
            ("x-other".to_string(), "skip".to_string()),
        ];
        assert_eq!(
            h2_header_text(&headers),
            vec![":method: GET".to_string(), "authorization: Basic abc".to_string()]
        );
        assert_eq!(
            h2_body_summary(b"line1\nline2", &[]),
            vec!["line1".to_string(), "line2".to_string()]
        );
        assert_eq!(
            h2_body_summary(&[0, 1, 2], &[]),
            vec!["二进制正文 3 字节，已导出".to_string()]
        );
        let grpc_headers = vec![(
            "content-type".to_string(),
            "application/grpc".to_string(),
        )];
        let mut body = vec![0];
        body.extend_from_slice(&5u32.to_be_bytes());
        body.extend_from_slice(b"hello");
        let lines = h2_body_summary(&body, &grpc_headers);
        assert_eq!(lines[0], "gRPC 消息 1 条");
        assert_eq!(lines[1], "  #1 5 字节");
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
    fn http2_handler_falls_back_when_no_streams_are_available() {
        let dir = tempfile::tempdir().unwrap();
        let (mut ctx, log) = make_ctx(dir.path());
        http2(&mut ctx);
        let texts: Vec<String> = log.records().into_iter().map(|item| item.text).collect();
        assert!(texts.contains(&"===== HTTP/2 =====".to_string()));
        assert!(texts.contains(&"没有发现可解析的 HTTP/2 请求".to_string()));
        assert!(ctx.findings.is_empty());
    }

    #[test]
    fn parse_direction_reports_decode_errors_and_truncation() {
        let mut data = frame(1, 0x4, 1, &[0x80]);
        let side = parse_direction(&data, None, MAX_BODY);
        assert_eq!(side.decode_errors, 1);
        assert!(side.stream(1).is_some());
        data = frame(1, 0x1, 1, &encode_literal(":method", "GET", false));
        let side = parse_direction(&data, None, MAX_BODY);
        assert!(side.truncated);
        let mut data = frame(0, 0, 1, &[1, 2, 3]);
        data.extend(frame(0, 0, 1, &[4, 5]));
        let side = parse_direction(&data, None, 4);
        assert!(side.truncated);
        assert_eq!(side.stream(1).unwrap().body, vec![1, 2, 3, 4]);
    }
}
