//! Meterpreter / metsvc TCP TLV protocol parsing and analysis.
//!
//! Port of ``fnet/utils/meterpreter.py`` and ``fnet/features/meterpreter.py``.

use fnet_core::context::FeatureContext;

use crate::streams::{protocol_streams, StreamData};

pub const TLV_META_TYPE_NONE: u32 = 0;
pub const TLV_META_TYPE_STRING: u32 = 1 << 16;
pub const TLV_META_TYPE_UINT: u32 = 1 << 17;
pub const TLV_META_TYPE_RAW: u32 = 1 << 18;
pub const TLV_META_TYPE_BOOL: u32 = 1 << 19;
pub const TLV_META_TYPE_QWORD: u32 = 1 << 20;
pub const TLV_META_TYPE_COMPRESSED: u32 = 1 << 29;
pub const TLV_META_TYPE_COMPLEX: u32 = 1 << 30;
pub const TLV_META_TYPE_GROUP: u32 = 1 << 31;
pub const META_MASK: u32 = 0xFFFF0000;
pub const ID_MASK: u32 = 0x0000FFFF;
pub const MAX_TLV_LENGTH: usize = 16 * 1024 * 1024;
pub const HEADER_LEN: usize = 8;
pub const MAX_TIMELINE_ROWS: usize = 400;

pub fn packet_kind(tlv_type: u32) -> Option<&'static str> {
    match tlv_type & ID_MASK {
        0 => Some("request"),
        1 => Some("response"),
        10 => Some("plain_request"),
        11 => Some("plain_response"),
        _ => None,
    }
}

fn known_tlv_name(tlv_type: u32) -> Option<&'static str> {
    let meta = tlv_type & META_MASK;
    let id = tlv_type & ID_MASK;
    match (meta, id) {
        (TLV_META_TYPE_UINT, 1) => Some("COMMAND_ID"),
        (TLV_META_TYPE_STRING, 2) => Some("REQUEST_ID"),
        (TLV_META_TYPE_COMPLEX, 3) => Some("EXCEPTION"),
        (TLV_META_TYPE_UINT, 4) => Some("RESULT"),
        (TLV_META_TYPE_STRING, 10) => Some("STRING"),
        (TLV_META_TYPE_RAW, 11) => Some("RAW"),
        (TLV_META_TYPE_UINT, 12) => Some("UINT"),
        (TLV_META_TYPE_BOOL, 13) => Some("BOOL"),
        (TLV_META_TYPE_UINT, 14) => Some("LENGTH"),
        (TLV_META_TYPE_RAW, 15) => Some("MEMORY"),
        _ => None,
    }
}

fn tlv_name(tlv_type: u32) -> String {
    known_tlv_name(tlv_type).map(str::to_string).unwrap_or_else(|| format!("0x{:08x}", tlv_type))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    Big,
    Little,
}

impl Endian {
    pub fn as_str(&self) -> &'static str {
        match self {
            Endian::Big => "big",
            Endian::Little => "little",
        }
    }
}

fn read_u32(data: &[u8], offset: usize, endian: Endian) -> u32 {
    let bytes = [data[offset], data[offset + 1], data[offset + 2], data[offset + 3]];
    match endian {
        Endian::Big => u32::from_be_bytes(bytes),
        Endian::Little => u32::from_le_bytes(bytes),
    }
}

fn int_from_bytes(bytes: &[u8], endian: Endian) -> u64 {
    match endian {
        Endian::Big => bytes
            .iter()
            .fold(0u64, |value, &byte| (value << 8) | byte as u64),
        Endian::Little => bytes
            .iter()
            .rev()
            .fold(0u64, |value, &byte| (value << 8) | byte as u64),
    }
}

#[derive(Debug, Clone)]
pub struct Tlv {
    pub type_: u32,
    pub value: Vec<u8>,
    pub length: usize,
    pub offset: usize,
    pub endianness: Endian,
}

impl Tlv {
    pub fn meta(&self) -> u32 {
        self.type_ & META_MASK
    }

    pub fn tlv_id(&self) -> u32 {
        self.type_ & ID_MASK
    }

    pub fn name(&self) -> String {
        tlv_name(self.type_)
    }
}

#[derive(Debug, Clone, Default)]
pub struct MeterpreterPacket {
    pub kind: String,
    pub type_: u32,
    pub frame: String,
    pub offset: usize,
    pub length: usize,
    pub command_id: Option<u32>,
    pub request_id: String,
    pub strings: Vec<String>,
    pub uints: Vec<u32>,
    pub bools: Vec<bool>,
    pub exception: String,
    pub result: Option<u32>,
    pub unknown: Vec<String>,
}

impl MeterpreterPacket {
    pub fn command_hex(&self) -> String {
        match self.command_id {
            None => "-".to_string(),
            Some(value) => format!("0x{value:08x}"),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ParseResult {
    pub packets: Vec<MeterpreterPacket>,
    pub extra_tlvs: Vec<Tlv>,
    pub leftover: usize,
    pub endianness: Option<Endian>,
}

fn decode_value(tlv: &Tlv) -> String {
    let meta = tlv.meta();
    if meta == TLV_META_TYPE_STRING || meta == TLV_META_TYPE_COMPLEX {
        let mut slice: &[u8] = &tlv.value;
        while slice.last() == Some(&0) {
            slice = &slice[..slice.len() - 1];
        }
        return String::from_utf8_lossy(slice).to_string();
    }
    if meta == TLV_META_TYPE_UINT {
        return int_from_bytes(&tlv.value[..tlv.value.len().min(4)], tlv.endianness).to_string();
    }
    if meta == TLV_META_TYPE_BOOL {
        return if tlv.value.first().map(|&byte| byte != 0).unwrap_or(false) {
            "true"
        } else {
            "false"
        }
        .to_string();
    }
    if meta == TLV_META_TYPE_QWORD {
        return int_from_bytes(&tlv.value[..tlv.value.len().min(8)], tlv.endianness).to_string();
    }
    if tlv.value.is_empty() {
        String::new()
    } else {
        hex::encode(&tlv.value[..tlv.value.len().min(64)])
    }
}

fn walk_tlvs(data: &[u8], start: usize, endianness: Endian) -> (Vec<Tlv>, usize) {
    let mut tlvs = Vec::new();
    let mut offset = start;
    while offset + HEADER_LEN <= data.len() {
        let length = read_u32(data, offset, endianness) as usize;
        if length < HEADER_LEN || length > MAX_TLV_LENGTH || offset + length > data.len() {
            break;
        }
        let tlv_type = read_u32(data, offset + 4, endianness);
        let value = data[offset + HEADER_LEN..offset + length].to_vec();
        tlvs.push(Tlv {
            type_: tlv_type,
            value,
            length,
            offset,
            endianness,
        });
        offset += length;
    }
    (tlvs, offset)
}

fn build_packet(container: &Tlv, frame: &str) -> Option<MeterpreterPacket> {
    let (nested, _) = walk_tlvs(&container.value, 0, container.endianness);
    let kind = packet_kind(container.type_)?;
    if nested.is_empty() {
        return None;
    }
    let mut packet = MeterpreterPacket {
        kind: kind.to_string(),
        type_: container.type_,
        frame: frame.to_string(),
        offset: container.offset,
        length: container.length,
        ..Default::default()
    };
    let order = container.endianness;
    for tlv in &nested {
        if (tlv.meta(), tlv.tlv_id()) == (TLV_META_TYPE_UINT, 1) && tlv.value.len() >= 4 {
            packet.command_id = Some(int_from_bytes(&tlv.value[..4], order) as u32);
        } else if tlv.name() == "REQUEST_ID" {
            packet.request_id = decode_value(tlv);
        } else if tlv.name() == "STRING" {
            packet.strings.push(decode_value(tlv));
        } else if tlv.name() == "UINT" {
            packet.uints.push(int_from_bytes(&tlv.value[..tlv.value.len().min(4)], order) as u32);
        } else if tlv.name() == "BOOL" {
            packet.bools.push(tlv.value.first().map(|&byte| byte != 0).unwrap_or(false));
        } else if tlv.name() == "EXCEPTION" {
            packet.exception = decode_value(tlv);
        } else if tlv.name() == "RESULT" && tlv.value.len() >= 4 {
            packet.result = Some(int_from_bytes(&tlv.value[..4], order) as u32);
        } else {
            packet
                .unknown
                .push(format!("{}={}", tlv_name(tlv.type_), decode_value(tlv)));
        }
    }
    Some(packet)
}

fn parse_once<F: Fn(usize) -> String>(
    data: &[u8],
    endianness: Endian,
    frame_at: Option<&F>,
) -> ParseResult {
    let mut result = ParseResult {
        endianness: Some(endianness),
        ..Default::default()
    };
    let (tlvs, consumed) = walk_tlvs(data, 0, endianness);
    result.leftover = data.len().saturating_sub(consumed);
    for tlv in tlvs {
        let frame = frame_at.map(|lookup| lookup(tlv.offset)).unwrap_or_default();
        if packet_kind(tlv.type_).is_some() {
            if let Some(packet) = build_packet(&tlv, &frame) {
                result.packets.push(packet);
                continue;
            }
        }
        result.extra_tlvs.push(tlv);
    }
    result
}

pub fn parse<F: Fn(usize) -> String>(data: &[u8], frame_at: Option<&F>) -> ParseResult {
    let big = parse_once(data, Endian::Big, frame_at);
    if !big.packets.is_empty() && big.leftover == 0 {
        return big;
    }
    let little = parse_once(data, Endian::Little, frame_at);
    let big_key = (big.packets.len() as i64, -(big.leftover as i64));
    let little_key = (little.packets.len() as i64, -(little.leftover as i64));
    if little_key > big_key {
        little
    } else {
        big
    }
}

pub fn looks_like_meterpreter(data: &[u8]) -> bool {
    if data.len() < HEADER_LEN + HEADER_LEN + 4 {
        return false;
    }
    !parse(data, None::<&fn(usize) -> String>).packets.is_empty()
}

fn truncate_chars(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

pub fn summary_line(packet: &MeterpreterPacket) -> String {
    let mut parts = vec![format!("命令 {}", packet.command_hex())];
    if !packet.request_id.is_empty() {
        parts.push(format!("请求 {}", truncate_chars(&packet.request_id, 24)));
    }
    if !packet.exception.is_empty() {
        parts.push(format!("异常 {}", truncate_chars(&packet.exception, 80)));
    }
    if !packet.strings.is_empty() {
        let rendered = packet
            .strings
            .iter()
            .take(4)
            .map(|value| truncate_chars(&value.replace('\n', " "), 80))
            .collect::<Vec<_>>()
            .join(" | ");
        parts.push(format!("字符串 {rendered}"));
    }
    if !packet.uints.is_empty() {
        let rendered = packet
            .uints
            .iter()
            .take(4)
            .map(|value| value.to_string())
            .collect::<Vec<_>>()
            .join(",");
        parts.push(format!("UINT {rendered}"));
    }
    if !packet.bools.is_empty() {
        let rendered = packet
            .bools
            .iter()
            .take(4)
            .map(|flag| if *flag { "true" } else { "false" })
            .collect::<Vec<_>>()
            .join(",");
        parts.push(format!("BOOL {rendered}"));
    }
    if !packet.unknown.is_empty() {
        parts.push(format!(
            "其它 {}",
            packet.unknown.iter().take(3).cloned().collect::<Vec<_>>().join("; ")
        ));
    }
    format!("{} {}", packet.kind, parts.join(" "))
}

fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

pub fn analyze(ctx: &mut FeatureContext) {
    if ctx.tshark.is_none() {
        ctx.report("该功能需要 tshark，请先安装 Wireshark/tshark", "error");
        return;
    }

    let matcher = looks_like_meterpreter;
    let streams = protocol_streams(ctx, "", Some(&matcher as &dyn Fn(&[u8]) -> bool), 60_000);
    if streams.is_empty() {
        ctx.report("没有发现 Meterpreter TLV 流量", "warn");
        ctx.report(
            "提示：Meterpreter/metsvc 会话为 length+type 的 TLV 链，metsvc 默认端口 31337，反向连接端口不定；已加密或非 Meterpreter 流量无法识别",
            "info",
        );
        ctx.set_progress(100);
        return;
    }

    let mut groups: Vec<(String, Vec<&StreamData>)> = Vec::new();
    for stream in &streams {
        if let Some((_, group)) = groups.iter_mut().find(|(sid, _)| *sid == stream.stream) {
            group.push(stream);
        } else {
            groups.push((stream.stream.clone(), vec![stream]));
        }
    }

    let mut sessions = 0usize;
    let mut packets_total = 0usize;
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut strings_total = 0usize;
    for (index, (_sid, group)) in groups.iter().enumerate() {
        if ctx.check_cancel().is_err() {
            return;
        }
        ctx.set_progress((index as f64 / groups.len().max(1) as f64 * 90.0) as i32);
        let mut group_packets: Vec<(&StreamData, MeterpreterPacket)> = Vec::new();
        for stream in group {
            if stream.gaps > 0 {
                ctx.report(
                    &format!(
                        "Meterpreter 流 {} 存在 {} 处序列空洞",
                        stream.stream, stream.gaps
                    ),
                    "warn",
                );
            }
            let lookup = |offset: usize| stream.frame_at(offset);
            let parsed = parse(&stream.data, Some(&lookup));
            for packet in parsed.packets {
                group_packets.push((*stream, packet));
            }
        }
        if group_packets.is_empty() {
            continue;
        }
        sessions += 1;
        let first_stream = group_packets[0].0.clone();
        ctx.report(
            &format!(
                "===== Meterpreter 会话 {} ({} 个 TLV 包) =====",
                first_stream.stream,
                group_packets.len()
            ),
            "good",
        );
        for (stream, packet) in group_packets {
            packets_total += 1;
            strings_total += packet.strings.len();
            let line = summary_line(&packet);
            let direction = stream.direction();
            ctx.report(
                &format!(
                    "帧 {} [{direction}] {line}",
                    if packet.frame.is_empty() { "-" } else { &packet.frame }
                ),
                "info",
            );
            rows.push(vec![
                if packet.frame.is_empty() {
                    "-".to_string()
                } else {
                    packet.frame.clone()
                },
                first_stream.stream.clone(),
                direction.clone(),
                packet.kind.clone(),
                packet.command_hex(),
                truncate_chars(&packet.strings.join(" | "), 200),
                truncate_chars(&packet.exception, 120),
                truncate_chars(&packet.unknown.join("; "), 160),
            ]);
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".into(), "meterpreter".into());
            extra.insert("stream".into(), first_stream.stream.clone());
            extra.insert("command_id".into(), packet.command_hex());
            extra.insert("request_id".into(), packet.request_id.clone());
            ctx.add_finding(
                "protocol",
                &truncate_chars(&format!("Meterpreter {} {line}", packet.kind), 200),
                &packet.frame,
                &format!("流 {} {direction}", first_stream.stream),
                "info",
                Some(extra),
            );
        }
    }

    if sessions == 0 {
        ctx.report("TCP 流中未解析出完整的 Meterpreter TLV 包", "warn");
        ctx.set_progress(100);
        return;
    }

    ctx.report(
        &format!(
            "共识别 {sessions} 个 Meterpreter 会话、{packets_total} 个 TLV 包、{strings_total} 个字符串参数"
        ),
        "good",
    );
    let header = ["帧", "流", "方向", "包类型", "命令ID", "字符串参数", "异常", "其它TLV(hex)"];
    let mut csv_text = String::new();
    csv_text.push_str(
        &header
            .iter()
            .map(|cell| csv_escape(cell))
            .collect::<Vec<_>>()
            .join(","),
    );
    csv_text.push_str("\r\n");
    for row in rows.iter().take(MAX_TIMELINE_ROWS) {
        let cells: Vec<String> = row.iter().map(|cell| csv_escape(cell)).collect();
        csv_text.push_str(&cells.join(","));
        csv_text.push_str("\r\n");
    }
    let _ = ctx.write_output("meterpreter_timeline.csv", csv_text.as_bytes());
    ctx.report(
        &format!(
            "命令时间线已写入 meterpreter_timeline.csv（{}/{} 行）",
            rows.len().min(MAX_TIMELINE_ROWS),
            rows.len()
        ),
        "info",
    );
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(type_: u32, value: &[u8]) -> Vec<u8> {
        let length = (8 + value.len()) as u32;
        let mut out = length.to_be_bytes().to_vec();
        out.extend_from_slice(&type_.to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    fn string_tlv(tlv_type: u32, text: &str) -> Vec<u8> {
        let mut value = text.as_bytes().to_vec();
        value.push(0);
        tlv(tlv_type, &value)
    }

    #[test]
    fn parses_request_packet() {
        let mut nested = Vec::new();
        nested.extend_from_slice(&tlv(TLV_META_TYPE_UINT | 1, &7u32.to_be_bytes()));
        nested.extend_from_slice(&string_tlv(TLV_META_TYPE_STRING | 2, "abc"));
        nested.extend_from_slice(&string_tlv(TLV_META_TYPE_STRING | 10, "whoami"));
        nested.extend_from_slice(&tlv(TLV_META_TYPE_UINT | 12, &42u32.to_be_bytes()));
        nested.extend_from_slice(&tlv(TLV_META_TYPE_BOOL | 13, &[1]));
        let packet = tlv(0, &nested);
        let result = parse(&packet, None::<&fn(usize) -> String>);
        assert_eq!(result.packets.len(), 1);
        let parsed = &result.packets[0];
        assert_eq!(parsed.kind, "request");
        assert_eq!(parsed.command_id, Some(7));
        assert_eq!(parsed.request_id, "abc");
        assert_eq!(parsed.strings, vec!["whoami"]);
        assert_eq!(parsed.uints, vec![42]);
        assert_eq!(parsed.bools, vec![true]);
        assert_eq!(parsed.command_hex(), "0x00000007");
        let line = summary_line(parsed);
        assert_eq!(
            line,
            "request 命令 0x00000007 请求 abc 字符串 whoami UINT 42 BOOL true"
        );
    }

    #[test]
    fn parses_little_endian_fallback() {
        let mut nested = 12u32.to_le_bytes().to_vec();
        nested.extend_from_slice(&(TLV_META_TYPE_UINT | 1).to_le_bytes());
        nested.extend_from_slice(&9u32.to_le_bytes());
        let mut packet = ((8 + nested.len()) as u32).to_le_bytes().to_vec();
        packet.extend_from_slice(&0u32.to_le_bytes());
        packet.extend_from_slice(&nested);
        let result = parse(&packet, None::<&fn(usize) -> String>);
        assert_eq!(result.endianness, Some(Endian::Little));
        assert_eq!(result.packets.len(), 1);
        assert_eq!(result.packets[0].command_id, Some(9));
    }

    #[test]
    fn detects_meterpreter_streams() {
        let mut nested = Vec::new();
        nested.extend_from_slice(&tlv(TLV_META_TYPE_UINT | 1, &1u32.to_be_bytes()));
        let packet = tlv(0, &nested);
        assert!(looks_like_meterpreter(&packet));
        assert!(!looks_like_meterpreter(&[0u8; 32]));
    }
}
