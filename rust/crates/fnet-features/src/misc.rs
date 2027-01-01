//! Miscellaneous CTF helpers: EV3, USBMS/SCSI, IP ID covert channel.
//!
//! Port of ``fnet/features/misc.py``.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::Value;

use crate::common;
use crate::pyutil_w1g::{
    contains_subslice, find_subslice, find_subslice_from, format_percent0, hex_int,
    is_printable_or_ascii_set, latin1_decode, parse_py_int0, parse_py_int10,
    splitlines_py, truncate_chars, OrderedCounter,
};
use crate::text_scan::url_unquote;
use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use fnet_core::pcap::{
    file_magic_bytes, hex_to_bytes, payload_text_bytes, printable_ratio,
};
use fnet_core::tshark::run as run_tool;

pub const USBMS_FIELDS: &[&str] = &[
    "frame.number",
    "usb.data_len",
    "usb.endpoint_address.direction",
    "usbms.dCBWSignature",
    "usbms.dCSWSignature",
    "usbms.dCBWDataTransferLength",
    "usbms.dCBWFlags",
];
pub const CBW_SIGNATURE: i64 = 0x43425355;
pub const CSW_SIGNATURE: i64 = 0x53425355;

pub const EMBEDDED_SIGNATURES: &[(&str, &[u8])] = &[
    ("ZIP", b"PK\x03\x04"),
    ("RAR", b"Rar!\x1a\x07"),
    ("PDF", b"%PDF"),
    ("PNG", b"\x89PNG\r\n\x1a\n"),
    ("EXFAT", b"EXFAT"),
    ("FAT", b"FAT"),
    ("ELF", b"\x7fELF"),
    ("PE/MZ", b"MZ"),
    ("GZIP", b"\x1f\x8b"),
];

pub const IPID_CHANNELS: &[&str] = &["low", "high", "full"];
pub const BASE64_ALPHABET: &str =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn string_fields(fields: &[&str]) -> Vec<String> {
    fields.iter().map(|field| field.to_string()).collect()
}

fn cell(row: &[String], index: usize) -> &str {
    row.get(index).map(|value| value.as_str()).unwrap_or("")
}

// ---------------------------------------------------------------------------
// EV3
// ---------------------------------------------------------------------------
pub fn ev3(ctx: &mut FeatureContext) {
    let fields = string_fields(&[
        "frame.number",
        "bthci_acl.data",
        "btatt.value",
        "btl2cap.payload",
        "data.data",
    ]);
    let rows = common::tshark_rows(
        ctx,
        &fields,
        "bthci_acl or btatt or btl2cap",
        50_000,
        None,
    );
    if rows.is_empty() {
        ctx.report("没有发现蓝牙/EV3 数据", "warn");
        return;
    }
    ctx.report(
        &format!("===== EV3 / 蓝牙数据 ({} 条) =====", rows.len()),
        "good",
    );
    let mut texts: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (index, row) in rows.iter().enumerate() {
        if index % 200 == 0 && ctx.check_cancel().is_err() {
            return;
        }
        for raw in row.iter().skip(1) {
            let data = hex_to_bytes(raw);
            if data.is_empty() {
                continue;
            }
            let mut run: Vec<u8> = Vec::new();
            for &byte in data.iter().chain(std::iter::once(&0u8)) {
                if (0x20..=0x7E).contains(&byte) {
                    run.push(byte);
                } else {
                    if run.len() >= 3 {
                        let text: String = run.iter().map(|&b| b as char).collect();
                        if seen.insert(text.clone()) {
                            texts.push(text);
                        }
                    }
                    run.clear();
                }
            }
        }
    }
    if !texts.is_empty() {
        ctx.report("可打印字符串:", "good");
        for text in texts.iter().take(200) {
            ctx.report(&format!("  {}", common::clean_cell(text, 240)), "info");
        }
        let _ = ctx.write_output_text("ev3_strings.txt", &texts.join("\n"));
    } else {
        ctx.report("未发现可打印字符串，已输出原始载荷摘要", "warn");
        common::table(ctx, "EV3 原始载荷", &fields, &rows, 100, 160);
    }
}

// ---------------------------------------------------------------------------
// USB Mass Storage (USBMS / SCSI) data-phase reassembly
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbmsTransfer {
    pub cbw: String,
    pub csw: String,
    pub in_transfer: bool,
    pub expected: i64,
    pub frames: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbmsAssembled {
    pub cbw: String,
    pub csw: String,
    pub in_transfer: bool,
    pub expected: i64,
    pub frames: Vec<String>,
    pub data: Vec<u8>,
    pub missing: usize,
}

pub fn usbms_transfers(rows: &[Vec<String>]) -> Vec<UsbmsTransfer> {
    let mut transfers: Vec<UsbmsTransfer> = Vec::new();
    let mut current: Option<UsbmsTransfer> = None;
    for row in rows {
        let values: Vec<String> = (0..7)
            .map(|index| cell(row, index).to_string())
            .collect();
        let frame = values[0].trim().to_string();
        if frame.is_empty() {
            continue;
        }
        let direction = values[2].trim().to_lowercase();
        let cbw = hex_int(&values[3]);
        let csw = hex_int(&values[4]);
        if cbw == CBW_SIGNATURE {
            if let Some(previous) = current.take() {
                transfers.push(previous);
            }
            let flags = hex_int(&values[6]);
            let in_transfer = if flags != 0 {
                flags & 0x80 != 0
            } else {
                matches!(direction.as_str(), "1" | "0x01" | "in")
            };
            current = Some(UsbmsTransfer {
                cbw: frame,
                csw: String::new(),
                in_transfer,
                expected: hex_int(&values[5]).max(0),
                frames: Vec::new(),
            });
            continue;
        }
        if csw == CSW_SIGNATURE {
            if let Some(mut active) = current.take() {
                active.csw = frame;
                transfers.push(active);
            }
            continue;
        }
        if let Some(active) = current.as_mut() {
            active.frames.push(frame);
        }
    }
    if let Some(active) = current {
        transfers.push(active);
    }
    transfers
}

pub fn usbms_payload(raw_hex: &str, data_len: i64, header_len: i64) -> Vec<u8> {
    let raw = hex_to_bytes(raw_hex);
    if raw.is_empty() {
        return Vec::new();
    }
    let length = data_len.max(0) as usize;
    let header = header_len.max(0) as usize;
    if length != 0 && header != 0 && header.saturating_add(length) <= raw.len() {
        return raw[header..header + length].to_vec();
    }
    if length != 0 && length <= raw.len() {
        return raw[raw.len() - length..].to_vec();
    }
    if header != 0 && header < raw.len() {
        return raw[header..].to_vec();
    }
    raw
}

pub fn assemble_usbms(
    transfers: &[UsbmsTransfer],
    payloads: &HashMap<String, Vec<u8>>,
) -> Vec<UsbmsAssembled> {
    let mut assembled = Vec::new();
    for transfer in transfers {
        let chunks: Vec<Vec<u8>> = transfer
            .frames
            .iter()
            .map(|frame| payloads.get(frame).cloned().unwrap_or_default())
            .collect();
        let mut data: Vec<u8> = Vec::new();
        for chunk in &chunks {
            if !chunk.is_empty() {
                data.extend_from_slice(chunk);
            }
        }
        let expected = transfer.expected.max(0) as usize;
        if expected != 0 && data.len() > expected {
            data.truncate(expected);
        }
        let missing = chunks.iter().filter(|chunk| chunk.is_empty()).count();
        assembled.push(UsbmsAssembled {
            cbw: transfer.cbw.clone(),
            csw: transfer.csw.clone(),
            in_transfer: transfer.in_transfer,
            expected: transfer.expected,
            frames: transfer.frames.clone(),
            data,
            missing,
        });
    }
    assembled
}

fn py_or_empty_str(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(false)) => String::new(),
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Array(items)) if items.is_empty() => String::new(),
        Some(Value::Object(map)) if map.is_empty() => String::new(),
        Some(other) => other.to_string(),
    }
}

fn py_str_value(value: &Value) -> String {
    match value {
        Value::Null => "None".to_string(),
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        other => other.to_string(),
    }
}

fn json_hex_int(value: Option<&Value>) -> i64 {
    match value {
        None | Some(Value::Null) => 0,
        Some(other) => hex_int(&py_str_value(other)),
    }
}

fn usbms_payload_map(
    ctx: &FeatureContext,
    frames: &HashSet<String>,
) -> HashMap<String, Vec<u8>> {
    let mut numbers: Vec<i64> = frames
        .iter()
        .filter_map(|frame| {
            let text = frame.trim();
            if !text.is_empty() && text.chars().all(|ch| ch.is_ascii_digit()) {
                text.parse::<i64>().ok()
            } else {
                None
            }
        })
        .collect();
    numbers.sort_unstable();
    if numbers.is_empty() {
        return HashMap::new();
    }
    let Some(tshark) = ctx.tshark.as_ref() else {
        return HashMap::new();
    };
    let path = tshark.path.clone();
    if path.is_empty() {
        return HashMap::new();
    }
    let display = format!(
        "usb.transfer_type == 0x03 && frame.number >= {} && frame.number <= {}",
        numbers[0],
        numbers[numbers.len() - 1]
    );
    let timeout = tshark.timeout.max(30);
    let cmd = vec![
        path,
        "-r".to_string(),
        ctx.pcap.clone(),
        "-Y".to_string(),
        display,
        "-T".to_string(),
        "ek".to_string(),
        "-x".to_string(),
    ];
    let (code, out) = run_tool(&cmd, timeout, None, Some(&ctx.cancel), false, None);
    if code != 0 && out.trim().is_empty() {
        ctx.report(
            &format!("读取 USB 原始载荷失败（tshark 退出码 {code}）"),
            "warn",
        );
        return HashMap::new();
    }
    let wanted: HashSet<String> = numbers.iter().map(|number| number.to_string()).collect();
    let mut payloads: HashMap<String, Vec<u8>> = HashMap::new();
    for line in out.lines() {
        if !line.contains("\"layers\"") {
            continue;
        }
        let Ok(packet) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(layers) = packet.get("layers").and_then(|value| value.as_object()) else {
            continue;
        };
        let frame = py_or_empty_str(
            layers
                .get("frame")
                .and_then(|value| value.as_object())
                .and_then(|frame| frame.get("frame_frame_number")),
        );
        if !wanted.contains(&frame) {
            continue;
        }
        let usb = layers.get("usb").and_then(|value| value.as_object());
        let data_len = json_hex_int(usb.and_then(|map| map.get("usb_usb_data_len")));
        let header_len = json_hex_int(usb.and_then(|map| map.get("usb_usb_usbpcap_header_len")));
        let frame_raw = py_or_empty_str(layers.get("frame_raw"));
        let payload = usbms_payload(&frame_raw, data_len, header_len);
        if !payload.is_empty() {
            payloads.insert(frame, payload);
        }
    }
    payloads
}

pub fn printable_stats(data: &[u8]) -> (f64, f64) {
    if data.is_empty() {
        return (0.0, 0.0);
    }
    let high = data
        .iter()
        .filter(|&&byte| (0x20..=0x7E).contains(&byte) || (0xA1..=0xFE).contains(&byte))
        .count();
    (printable_ratio(data), high as f64 / data.len() as f64)
}

pub fn text_fragments(data: &[u8], minimum: usize, limit: usize) -> Vec<String> {
    let minimum = minimum.max(1);
    let mut fragments: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut start: Option<usize> = None;
    for index in 0..=data.len() {
        let printable = index < data.len() && (0x20..=0x7E).contains(&data[index]);
        if printable {
            if start.is_none() {
                start = Some(index);
            }
            continue;
        }
        if let Some(run_start) = start.take() {
            if index - run_start >= minimum {
                let raw: String = data[run_start..index].iter().map(|&b| b as char).collect();
                let text = raw.trim().to_string();
                if !text.is_empty() && seen.insert(text.clone()) {
                    fragments.push(text);
                    if fragments.len() >= limit {
                        break;
                    }
                }
            }
        }
    }
    fragments
}

const CP437_HIGH: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";

fn decode_cp437(bytes: &[u8]) -> String {
    let table: Vec<char> = CP437_HIGH.chars().collect();
    bytes
        .iter()
        .map(|&byte| {
            if byte < 0x80 {
                byte as char
            } else {
                table
                    .get((byte - 0x80) as usize)
                    .copied()
                    .unwrap_or(byte as char)
            }
        })
        .collect()
}

struct ZipEntry {
    filename: String,
    file_size: u64,
    flag_bits: u16,
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset + 8)?;
    let mut array = [0u8; 8];
    array.copy_from_slice(bytes);
    Some(u64::from_le_bytes(array))
}

fn find_eocd(blob: &[u8]) -> Option<usize> {
    if blob.len() < 22 {
        return None;
    }
    let tail = blob.len() - 22;
    if &blob[tail..tail + 4] == b"PK\x05\x06" && blob[blob.len() - 2..] == [0, 0] {
        return Some(tail);
    }
    let max_start = blob.len().saturating_sub((1 << 16) + 22);
    let search = &blob[max_start..];
    let relative = search.windows(4).rposition(|window| window == b"PK\x05\x06")?;
    let position = max_start + relative;
    if position + 22 > blob.len() {
        return None;
    }
    let comment_len = read_u16(blob, position + 20)? as usize;
    if position + 22 + comment_len == blob.len() {
        Some(position)
    } else {
        None
    }
}

fn parse_zip_entries(blob: &[u8]) -> Result<Vec<ZipEntry>, ()> {
    let eocd = find_eocd(blob).ok_or(())?;
    let mut total_entries = read_u16(blob, eocd + 10).ok_or(())? as u64;
    let mut cd_size = read_u32(blob, eocd + 12).ok_or(())? as u64;
    let mut cd_offset = read_u32(blob, eocd + 16).ok_or(())? as u64;
    let mut eocd_location = eocd as u64;
    if total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        if eocd >= 20 {
            let locator = eocd - 20;
            if &blob[locator..locator + 4] == b"PK\x06\x07" {
                let zip64_offset = read_u64(blob, locator + 8).ok_or(())? as usize;
                if blob.get(zip64_offset..zip64_offset + 4) == Some(b"PK\x06\x06") {
                    total_entries = read_u64(blob, zip64_offset + 32).ok_or(())?;
                    cd_size = read_u64(blob, zip64_offset + 40).ok_or(())?;
                    cd_offset = read_u64(blob, zip64_offset + 48).ok_or(())?;
                    eocd_location = zip64_offset as u64;
                }
            }
        }
    }
    if total_entries == 0 {
        return Ok(Vec::new());
    }
    let concat = eocd_location as i64 - cd_size as i64 - cd_offset as i64;
    let cd_start_i = cd_offset as i64 + concat;
    if cd_start_i < 0 || cd_start_i as usize >= blob.len() {
        return Err(());
    }
    let mut position = cd_start_i as usize;
    let mut entries = Vec::new();
    for _ in 0..total_entries {
        if position + 46 > blob.len() || &blob[position..position + 4] != b"PK\x01\x02" {
            return Err(());
        }
        let flag_bits = read_u16(blob, position + 8).ok_or(())?;
        let mut file_size = read_u32(blob, position + 24).ok_or(())? as u64;
        let name_len = read_u16(blob, position + 28).ok_or(())? as usize;
        let extra_len = read_u16(blob, position + 30).ok_or(())? as usize;
        let comment_len = read_u16(blob, position + 32).ok_or(())? as usize;
        let name_start = position + 46;
        let name_end = name_start.checked_add(name_len).ok_or(())?;
        if name_end > blob.len() {
            return Err(());
        }
        let name_bytes = &blob[name_start..name_end];
        let extra_start = name_end;
        let extra_end = extra_start.checked_add(extra_len).ok_or(())?;
        if extra_end > blob.len() {
            return Err(());
        }
        if file_size == 0xFFFF_FFFF {
            let extra = &blob[extra_start..extra_end];
            let mut offset = 0usize;
            while offset + 4 <= extra.len() {
                let header_id = read_u16(extra, offset).ok_or(())?;
                let data_len = read_u16(extra, offset + 2).ok_or(())? as usize;
                offset += 4;
                if offset + data_len > extra.len() {
                    break;
                }
                if header_id == 0x0001 && data_len >= 8 {
                    file_size = read_u64(extra, offset).ok_or(())?;
                    break;
                }
                offset += data_len;
            }
        }
        let filename = if flag_bits & 0x800 != 0 {
            std::str::from_utf8(name_bytes)
                .map_err(|_| ())?
                .to_string()
        } else {
            decode_cp437(name_bytes)
        };
        entries.push(ZipEntry {
            filename,
            file_size,
            flag_bits,
        });
        position = extra_end
            .checked_add(comment_len)
            .ok_or(())?;
        if position > blob.len() {
            return Err(());
        }
    }
    Ok(entries)
}

pub fn zip_listing(data: &[u8], limit: usize) -> Vec<String> {
    let Some(start) = find_subslice(data, b"PK\x03\x04") else {
        return Vec::new();
    };
    let end = find_subslice_from(data, b"PK\x05\x06", start);
    let blob: &[u8] = match end {
        Some(end) => {
            let stop = (end + 22).min(data.len());
            &data[start..stop]
        }
        None => &data[start..],
    };
    let entries = match parse_zip_entries(blob) {
        Ok(entries) => entries,
        Err(()) => {
            return vec![format!(
                "偏移 {start} 处有 ZIP 头但无法解析（数据不完整）"
            )]
        }
    };
    let mut lines = Vec::new();
    for info in entries.iter().take(limit) {
        let state = if info.flag_bits & 0x1 != 0 {
            "（加密）"
        } else {
            ""
        };
        lines.push(format!(
            "{} {} 字节{}",
            info.filename, info.file_size, state
        ));
    }
    if entries.len() > limit {
        lines.push(format!("…共 {} 个条目", entries.len()));
    }
    lines
}

fn report_scsi_blob(ctx: &mut FeatureContext, name: &str, data: &[u8]) {
    let (low, high) = printable_stats(data);
    ctx.report(
        &format!(
            "{name}: {} 字节，可打印比例 {}，高位可打印比例 {}",
            data.len(),
            format_percent0(low),
            format_percent0(high)
        ),
        "info",
    );
    let head = &data[..data.len().min(16)];
    let magic = file_magic_bytes(head);
    if !matches!(magic, "binary" | "text" | "unknown") {
        ctx.report(&format!("{name} 文件类型: {magic}"), "good");
    }
    for (label, signature) in EMBEDDED_SIGNATURES {
        if let Some(offset) = find_subslice(data, signature) {
            ctx.report(
                &format!("{name} 内嵌 {label} 签名 @ 偏移 {offset}"),
                "good",
            );
        }
    }
    for line in zip_listing(data, 30) {
        ctx.report(&format!("{name} 内嵌 ZIP: {line}"), "good");
    }
    for text in text_fragments(data, 8, 40).iter().take(20) {
        ctx.report(
            &format!("[{name}] {}", common::clean_cell(text, 240)),
            "info",
        );
    }
}

fn extract_scsi_field_rows(ctx: &mut FeatureContext, rows: &[Vec<String>]) -> usize {
    let mut total = 0usize;
    for row in rows {
        if ctx.check_cancel().is_err() {
            return total;
        }
        let raw = cell(row, 6);
        if raw.is_empty() {
            continue;
        }
        let data = hex_to_bytes(raw);
        if data.is_empty() {
            continue;
        }
        total += data.len();
        let frame = cell(row, 0).to_string();
        let _ = ctx.write_output(&format!("scsi_{frame}.bin"), &data);
        if printable_ratio(&data) > 0.8 {
            let text = payload_text_bytes(&data);
            for line in splitlines_py(&text).iter().take(20) {
                if !line.trim().is_empty() {
                    ctx.report(
                        &format!("[{frame}] {}", common::clean_cell(line, 240)),
                        "info",
                    );
                }
            }
        }
    }
    total
}

fn has_word_run(data: &[u8]) -> bool {
    let mut run = 0usize;
    for &byte in data {
        if byte.is_ascii_alphabetic() {
            run += 1;
            if run >= 4 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

pub fn looks_interesting(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let (low, high) = printable_stats(data);
    if low >= 0.8 || high >= 0.95 {
        return true;
    }
    let head = &data[..data.len().min(16)];
    if !matches!(file_magic_bytes(head), "binary" | "unknown") {
        return true;
    }
    if EMBEDDED_SIGNATURES
        .iter()
        .any(|(_label, signature)| contains_subslice(data, signature))
    {
        return true;
    }
    has_word_run(data)
}

fn extract_usbms(ctx: &mut FeatureContext, transfers: &[UsbmsTransfer]) -> usize {
    let frames: HashSet<String> = transfers
        .iter()
        .flat_map(|transfer| transfer.frames.iter().cloned())
        .collect();
    let payloads = if frames.is_empty() {
        HashMap::new()
    } else {
        usbms_payload_map(ctx, &frames)
    };
    let assembled = assemble_usbms(transfers, &payloads);
    let mut in_stream: Vec<u8> = Vec::new();
    let mut out_stream: Vec<u8> = Vec::new();
    let mut total = 0usize;
    let mut saved = 0usize;
    let mut missing = 0usize;
    for item in &assembled {
        if ctx.check_cancel().is_err() {
            return total;
        }
        let data = &item.data;
        missing += item.missing;
        if data.is_empty() {
            continue;
        }
        total += data.len();
        if item.in_transfer {
            in_stream.extend_from_slice(data);
        } else {
            out_stream.extend_from_slice(data);
        }
        if saved < 50 && looks_interesting(data) {
            let _ = ctx.write_output(&format!("scsi_{}.bin", item.cbw), data);
            saved += 1;
        }
    }
    if total > 0 {
        ctx.report(
            &format!(
                "USBMS 传输 {} 个（CBW 定位），重组数据 {total} 字节",
                assembled.len()
            ),
            "good",
        );
        for (name, blob) in [
            ("scsi_usbms_in.bin", &in_stream),
            ("scsi_usbms_out.bin", &out_stream),
        ] {
            if blob.is_empty() {
                continue;
            }
            let _ = ctx.write_output(name, blob);
            report_scsi_blob(ctx, name, blob);
        }
        if missing > 0 {
            ctx.report(
                &format!("有 {missing} 个数据帧未取到原始载荷（抓包截断？）"),
                "warn",
            );
        }
        let detail = format!(
            "CBW 定位 {} 个传输，重组 {total} 字节；IN {} 字节 / OUT {} 字节",
            assembled.len(),
            in_stream.len(),
            out_stream.len()
        );
        let frame = assembled
            .first()
            .map(|item| item.cbw.clone())
            .unwrap_or_default();
        let mut extra = BTreeMap::new();
        extra.insert("transfers".to_string(), assembled.len().to_string());
        extra.insert("bytes".to_string(), total.to_string());
        extra.insert("in_bytes".to_string(), in_stream.len().to_string());
        extra.insert("out_bytes".to_string(), out_stream.len().to_string());
        extra.insert(
            "artifacts".to_string(),
            "scsi_usbms_in.bin, scsi_usbms_out.bin".to_string(),
        );
        ctx.add_finding(
            "file",
            &format!("USBMS/SCSI 数据提取 {total} 字节"),
            &frame,
            &detail,
            "good",
            Some(extra),
        );
    }
    total
}

pub fn scsi(ctx: &mut FeatureContext) {
    let fields = string_fields(&[
        "frame.number",
        "scsi.lun",
        "scsi.cdb",
        "scsi.sbc_lba",
        "scsi.sbc.num_blocks",
        "scsi.sbc.ctrl",
        "scsi.data",
    ]);
    let rows = common::tshark_rows(ctx, &fields, "scsi", 50_000, None);
    let bulk_fields = string_fields(USBMS_FIELDS);
    let bulk_rows = common::tshark_rows(
        ctx,
        &bulk_fields,
        "usb.transfer_type == 0x03",
        200_000,
        None,
    );
    let transfers = usbms_transfers(&bulk_rows);
    if !rows.is_empty() {
        let stripped: Vec<Vec<String>> = rows
            .iter()
            .map(|row| {
                if row.is_empty() {
                    Vec::new()
                } else {
                    row[..row.len() - 1].to_vec()
                }
            })
            .collect();
        let table_fields = fields[..fields.len() - 1].to_vec();
        common::table(ctx, "SCSI 命令", &table_fields, &stripped, 300, 160);
    }
    let mut total = 0usize;
    if !rows.is_empty() {
        total += extract_scsi_field_rows(ctx, &rows);
        if ctx.cancelled() {
            return;
        }
    }
    if !transfers.is_empty() {
        total += extract_usbms(ctx, &transfers);
        if ctx.cancelled() {
            return;
        }
    }
    if rows.is_empty() && transfers.is_empty() {
        ctx.report(
            "没有发现 SCSI 流量（需要 USB Mass Storage / iSCSI 抓包）",
            "warn",
        );
        return;
    }
    if !transfers.is_empty() && total == 0 {
        ctx.report(
            "已发现 USBMS 命令（CBW/CSW），但未重组出数据阶段：可能只抓到了命令阶段，或数据帧被截断",
            "warn",
        );
        let mut extra = BTreeMap::new();
        extra.insert("transfers".to_string(), transfers.len().to_string());
        ctx.add_finding(
            "protocol",
            "USBMS 已发现但未提取到数据",
            &transfers[0].cbw,
            &format!(
                "识别到 {} 个 CBW/CSW 传输，但数据阶段为空；请确认抓包包含 bulk IN/OUT 数据帧",
                transfers.len()
            ),
            "warn",
            Some(extra),
        );
        return;
    }
    ctx.report(&format!("提取 SCSI 数据 {total} 字节"), "good");
}

// ---------------------------------------------------------------------------
// IP ID covert channel
// ---------------------------------------------------------------------------
pub fn ipid_channel_bytes(ids: &[i64], channel: &str) -> Vec<u8> {
    let values: Vec<i64> = ids.iter().map(|value| *value & 0xFFFF).collect();
    match channel {
        "low" => values.iter().map(|value| (value & 0xFF) as u8).collect(),
        "high" => values
            .iter()
            .map(|value| ((value >> 8) & 0xFF) as u8)
            .collect(),
        _ => {
            let mut out = Vec::with_capacity(values.len() * 2);
            for value in values {
                out.push(((value >> 8) & 0xFF) as u8);
                out.push((value & 0xFF) as u8);
            }
            out
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpidProfile {
    pub samples: usize,
    pub unique: usize,
    pub delta: i64,
    pub delta_count: usize,
    pub sequential: bool,
    pub constant: bool,
}

pub fn ipid_profile(ids: &[i64]) -> IpidProfile {
    let values: Vec<i64> = ids.iter().map(|value| *value & 0xFFFF).collect();
    let unique = values.iter().copied().collect::<HashSet<_>>().len();
    let mut counts: OrderedCounter<i64> = OrderedCounter::new();
    for pair in values.windows(2) {
        counts.add((pair[1] - pair[0]).rem_euclid(0x10000));
    }
    let (delta, delta_count) = counts
        .most_common(Some(1))
        .first()
        .copied()
        .unwrap_or((0, 0));
    let steps = values.len().saturating_sub(1).max(1);
    let threshold = ((steps as f64) * 0.8) as usize;
    IpidProfile {
        samples: values.len(),
        unique,
        delta,
        delta_count,
        sequential: delta == 1 && delta_count >= threshold.max(1),
        constant: unique <= 1,
    }
}

pub fn ipid_counter_like(data: &[u8], threshold: f64, max_step: i64, min_samples: usize) -> bool {
    if data.len() < 3usize.max(min_samples) {
        return false;
    }
    let deltas: Vec<i64> = data
        .windows(2)
        .map(|pair| (pair[1] as i64 - pair[0] as i64).rem_euclid(256))
        .collect();
    let small = deltas
        .iter()
        .filter(|&&delta| delta <= max_step)
        .count();
    if small as f64 / deltas.len() as f64 >= threshold {
        return true;
    }
    let mut run = 1usize;
    let mut best = 1usize;
    for pair in data.windows(2) {
        if pair[0] == pair[1] {
            run += 1;
        } else {
            run = 1;
        }
        if run > best {
            best = run;
        }
    }
    let threshold_run = 8usize.max((data.len() as f64 * 0.2) as usize);
    best >= threshold_run
}

fn ipid_counter_like_default(data: &[u8]) -> bool {
    ipid_counter_like(data, 0.75, 32, 4)
}

#[derive(Debug, Clone, PartialEq)]
pub struct IpidChannel {
    pub channel: &'static str,
    pub data: Vec<u8>,
    pub unique: usize,
    pub samples: usize,
    pub profile: IpidProfile,
}

pub fn ipid_channels(ids: &[i64]) -> Vec<IpidChannel> {
    ipid_channels_with(ids, 6, 64, 0.8, IPID_CHANNELS)
}

pub fn ipid_channels_with(
    ids: &[i64],
    min_samples: usize,
    max_unique: usize,
    min_printable: f64,
    channels: &[&str],
) -> Vec<IpidChannel> {
    let values: Vec<i64> = ids.iter().map(|value| *value & 0xFFFF).collect();
    let profile = ipid_profile(&values);
    if profile.constant || profile.sequential || profile.samples < min_samples {
        return Vec::new();
    }
    let low = ipid_channel_bytes(&values, "low");
    let high = ipid_channel_bytes(&values, "high");
    let high_constant = high.iter().copied().collect::<HashSet<_>>().len() <= 1;
    let full_is_counter = ipid_counter_like_default(&low) || ipid_counter_like_default(&high);
    let mut found = Vec::new();
    for &channel in channels {
        let static_name = match channel {
            "low" => "low",
            "high" => "high",
            "full" => "full",
            _ => continue,
        };
        if static_name == "full" && high_constant {
            continue;
        }
        let data = ipid_channel_bytes(&values, static_name);
        let unique = if static_name == "full" {
            values.iter().copied().collect::<HashSet<_>>().len()
        } else {
            data.iter().copied().collect::<HashSet<_>>().len()
        };
        if unique <= 1 || unique > max_unique {
            continue;
        }
        if static_name == "full" {
            if full_is_counter {
                continue;
            }
        } else {
            let symbols_len = data.len();
            if (unique as i64) > (symbols_len as i64) - 2 && symbols_len < 24 {
                continue;
            }
        }
        if printable_ratio(&data) < min_printable {
            continue;
        }
        if static_name != "full" && ipid_counter_like_default(&data) {
            continue;
        }
        found.push(IpidChannel {
            channel: static_name,
            data,
            unique,
            samples: profile.samples,
            profile: profile.clone(),
        });
    }
    found
}

fn is_b64_alpha(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/'
}

fn b64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_b64_alphabet(chars: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(chars.len() / 4 * 3);
    let mut index = 0usize;
    while index + 4 <= chars.len() {
        let Some(a) = b64_value(chars[index]) else {
            return Vec::new();
        };
        let Some(b) = b64_value(chars[index + 1]) else {
            return Vec::new();
        };
        let Some(c) = b64_value(chars[index + 2]) else {
            return Vec::new();
        };
        let Some(d) = b64_value(chars[index + 3]) else {
            return Vec::new();
        };
        let value = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | d as u32;
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
        index += 4;
    }
    let remaining = chars.len() - index;
    if remaining == 2 {
        let (Some(a), Some(b)) = (b64_value(chars[index]), b64_value(chars[index + 1])) else {
            return Vec::new();
        };
        let value = ((a as u32) << 6) | b as u32;
        out.push((value >> 4) as u8);
    } else if remaining == 3 {
        let (Some(a), Some(b), Some(c)) = (
            b64_value(chars[index]),
            b64_value(chars[index + 1]),
            b64_value(chars[index + 2]),
        ) else {
            return Vec::new();
        };
        let value = ((a as u32) << 12) | ((b as u32) << 6) | c as u32;
        out.push((value >> 10) as u8);
        out.push((value >> 2) as u8);
    }
    out
}

fn b64_bytes(text: &str) -> Vec<u8> {
    let mut padded = text.to_string();
    let remainder = padded.len() % 4;
    if remainder != 0 {
        padded.push_str(&"=".repeat(4 - remainder));
    }
    let cleaned: Vec<u8> = padded
        .bytes()
        .filter(|&byte| is_b64_alpha(byte))
        .collect();
    if cleaned.len() % 4 == 1 {
        return Vec::new();
    }
    decode_b64_alphabet(&cleaned)
}

fn best_effort(raw: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(raw) {
        let total = text.chars().count().max(1) as f64;
        let printable = text
            .chars()
            .filter(|&ch| is_printable_or_ascii_set(ch))
            .count() as f64;
        if printable / total > 0.85 {
            return text.to_string();
        }
    }
    if let Some(text) = encoding_rs::GBK.decode_without_bom_handling_and_without_replacement(raw)
    {
        let text = text.into_owned();
        let has_pua = text
            .chars()
            .any(|ch| ('\u{e000}'..='\u{f8ff}').contains(&ch));
        if !has_pua {
            let total = text.chars().count().max(1) as f64;
            let printable = text
                .chars()
                .filter(|&ch| is_printable_or_ascii_set(ch))
                .count() as f64;
            if printable / total > 0.85 {
                return text;
            }
        }
    }
    latin1_decode(raw)
}

fn b64decode_text(value: &str) -> String {
    let compact: String = value.chars().filter(|ch| !ch.is_whitespace()).collect();
    let mut padded = compact;
    let remainder = padded.chars().count() % 4;
    if remainder != 0 {
        padded.push_str(&"=".repeat(4 - remainder));
    }
    if !padded.is_ascii() {
        return padded;
    }
    let filtered: Vec<u8> = padded
        .bytes()
        .filter(|&byte| is_b64_alpha(byte) || byte == b'=')
        .collect();
    let data_count = filtered.iter().filter(|&&byte| byte != b'=').count();
    if data_count % 4 == 1 {
        return padded;
    }
    let trailing_pads = filtered
        .iter()
        .rev()
        .take_while(|&&byte| byte == b'=')
        .count();
    let required_pads = (4 - data_count % 4) % 4;
    if trailing_pads < required_pads {
        return padded;
    }
    let cleaned: Vec<u8> = filtered
        .into_iter()
        .filter(|&byte| is_b64_alpha(byte))
        .collect();
    let raw = decode_b64_alphabet(&cleaned);
    best_effort(&raw)
}

fn b32_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'2'..=b'7' => Some(byte - b'2' + 26),
        _ => None,
    }
}

fn b32decode_text(value: &str) -> String {
    let compact: String = value.chars().filter(|ch| !ch.is_whitespace()).collect();
    let mut padded: String = compact.to_uppercase();
    if !padded.is_ascii() {
        let remainder = padded.chars().count() % 8;
        if remainder != 0 {
            padded.push_str(&"=".repeat(8 - remainder));
        }
        return padded;
    }
    let char_count = padded.chars().count();
    let remainder = char_count % 8;
    if remainder != 0 {
        padded.push_str(&"=".repeat(8 - remainder));
    }
    let bytes = padded.as_bytes();
    if bytes.len() % 8 != 0 {
        return padded;
    }
    let Some(first_pad) = bytes.iter().position(|&byte| byte == b'=') else {
        let mut data = Vec::with_capacity(bytes.len());
        for &byte in bytes {
            match b32_value(byte) {
                Some(value) => data.push(value),
                None => return padded,
            }
        }
        return best_effort(&decode_b32_values(&data));
    };
    if bytes[first_pad..].iter().any(|&byte| byte != b'=') {
        return padded;
    }
    let data_len = first_pad;
    let pad_count = bytes.len() - first_pad;
    let valid_remainder = matches!(data_len % 8, 0 | 2 | 4 | 5 | 7);
    if !valid_remainder {
        return padded;
    }
    let expected_pad = if data_len % 8 == 0 { 0 } else { 8 - data_len % 8 };
    if pad_count != expected_pad {
        return padded;
    }
    let mut data = Vec::with_capacity(data_len);
    for &byte in &bytes[..data_len] {
        match b32_value(byte) {
            Some(value) => data.push(value),
            None => return padded,
        }
    }
    best_effort(&decode_b32_values(&data))
}

fn decode_b32_values(values: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &value in values {
        buffer = (buffer << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    out
}

fn hexdecode_text(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mut cleaned = String::new();
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if ch.is_whitespace() || ch == ':' || ch == ',' {
            index += 1;
            continue;
        }
        if (ch == '0') && index + 1 < chars.len() && (chars[index + 1] == 'x' || chars[index + 1] == 'X')
        {
            index += 2;
            continue;
        }
        cleaned.push(ch);
        index += 1;
    }
    let mut chars: Vec<char> = cleaned.chars().collect();
    if chars.len() % 2 == 1 {
        chars.pop();
    }
    let cleaned: String = chars.iter().collect();
    if !cleaned.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return cleaned;
    }
    let bytes = cleaned.as_bytes();
    let mut raw = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let high = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
        let low = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
        raw.push((high << 4) | low);
    }
    best_effort(&raw)
}

fn decode_chain(value: &str, rounds: usize) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    let mut seen_set: HashSet<String> = HashSet::new();
    let mut frontier: Vec<String> = vec![value.to_string()];
    for _ in 0..rounds {
        let mut next: Vec<String> = Vec::new();
        for item in &frontier {
            let outputs = [
                b64decode_text(item),
                b32decode_text(item),
                hexdecode_text(item),
                url_unquote(item),
            ];
            for output in outputs {
                if output.is_empty() || output == *item || seen_set.contains(&output) {
                    continue;
                }
                seen_set.insert(output.clone());
                seen.push(output.clone());
                next.push(output);
            }
        }
        frontier = next;
        if frontier.is_empty() {
            break;
        }
    }
    seen
}

fn readable_text(text: &str) -> bool {
    if text.is_empty() || text.trim().is_empty() {
        return false;
    }
    printable_ratio(text.as_bytes()) >= 0.85
}

fn alphabet_candidates(data: &[u8]) -> Vec<Vec<u8>> {
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    let mut unique: Vec<u8> = data.iter().copied().collect::<HashSet<_>>().into_iter().collect();
    unique.sort_unstable();
    if (2..=64).contains(&unique.len()) {
        let mut index: HashMap<u8, usize> = HashMap::new();
        for (position, &value) in unique.iter().enumerate() {
            index.insert(value, position);
        }
        let alphabet = BASE64_ALPHABET.as_bytes();
        let text: String = data
            .iter()
            .map(|byte| alphabet[index[byte]] as char)
            .collect();
        candidates.push(b64_bytes(&text));
    }
    for offset in [0i32, 0x20] {
        let alphabet = BASE64_ALPHABET.as_bytes();
        let text: String = data
            .iter()
            .map(|&byte| {
                let position = ((byte as i32 - offset).rem_euclid(64)) as usize;
                alphabet[position] as char
            })
            .collect();
        candidates.push(b64_bytes(&text));
    }
    candidates.into_iter().filter(|item| !item.is_empty()).collect()
}

pub fn ipid_decode_candidates(data: &[u8], limit: usize) -> Vec<String> {
    let text = latin1_decode(data);
    let mut found: Vec<String> = Vec::new();
    let mut add = |value: String| {
        if value.is_empty() || found.contains(&value) || !readable_text(&value) {
            return;
        }
        found.push(value);
    };
    add(text.clone());
    for candidate in decode_chain(&text, 3) {
        add(candidate);
    }
    for raw in alphabet_candidates(data) {
        let decoded = latin1_decode(&raw);
        add(decoded.clone());
        for candidate in decode_chain(&decoded, 3) {
            add(candidate);
        }
    }
    found.truncate(limit);
    found
}

fn ipid_channel_label(channel: &str) -> &'static str {
    match channel {
        "low" => "低字节",
        "high" => "高字节",
        "full" => "16 位全值",
        _ => "低字节",
    }
}

fn report_ipid_channel(
    ctx: &mut FeatureContext,
    channel: &IpidChannel,
    src: &str,
    dst: &str,
    frame: &str,
    scope: &str,
) {
    let data = &channel.data;
    let text = latin1_decode(data);
    let label = ipid_channel_label(channel.channel);
    let prefix = if scope.is_empty() {
        String::new()
    } else {
        format!("{scope} ")
    };
    ctx.report(
        &format!(
            "{prefix}IPID 隐蔽信道（{label}）：{} 个样本、{} 种取值，取值集合小且非单调",
            channel.samples, channel.unique
        ),
        "warn",
    );
    ctx.report(
        &format!("  候选文本: {}", common::clean_cell(&text, 240)),
        "warn",
    );
    let decoded = ipid_decode_candidates(data, 8);
    for item in decoded.iter().take(5) {
        ctx.report(
            &format!("  解码候选: {}", common::clean_cell(item, 240)),
            "warn",
        );
    }
    let _ = ctx.write_output_text(&format!("ipid_{src}_{dst}.txt"), &text);
    if !decoded.is_empty() {
        let _ = ctx.write_output_text(
            &format!("ipid_{src}_{dst}_decoded.txt"),
            &decoded.join("\n"),
        );
    }
    let mut detail = format!(
        "通道 {label}，样本 {}，取值 {} 种，非单调序列\n候选文本: {}",
        channel.samples,
        channel.unique,
        truncate_chars(&text, 200)
    );
    if !decoded.is_empty() {
        let listed = decoded
            .iter()
            .take(5)
            .map(|item| truncate_chars(item, 120))
            .collect::<Vec<_>>()
            .join(" | ");
        detail.push_str(&format!("\n解码候选: {listed}"));
    }
    let mut extra = BTreeMap::new();
    extra.insert("channel".to_string(), channel.channel.to_string());
    extra.insert("samples".to_string(), channel.samples.to_string());
    extra.insert("unique".to_string(), channel.unique.to_string());
    extra.insert("candidate".to_string(), truncate_chars(&text, 400));
    ctx.add_finding(
        "protocol",
        &format!("IPID 隐蔽信道 {src}>{dst}（{label}）"),
        frame,
        &detail,
        "warn",
        Some(extra),
    );
    let mut flags: Vec<String> = Vec::new();
    for item in &decoded {
        for value in find_flags(item) {
            if !flags.contains(&value) {
                flags.push(value);
            }
        }
    }
    for value in flags {
        ctx.add_finding(
            "flag",
            &value,
            frame,
            &format!("来自 IPID {label}通道解码候选"),
            "good",
            None,
        );
    }
}

pub fn ipid(ctx: &mut FeatureContext) {
    let fields = string_fields(&[
        "frame.number",
        "ip.src",
        "ip.dst",
        "ip.id",
        "ip.len",
        "ip.proto",
    ]);
    let rows = crate::query_cache::cached_rows(ctx, &fields, "ip", 200_000, None);
    if rows.is_empty() {
        ctx.report("没有发现 IP 流量", "warn");
        return;
    }
    let mut flow_index: HashMap<(&str, &str), usize> = HashMap::new();
    let mut flows: Vec<((String, String), Vec<(i64, i64, i64)>)> = Vec::new();
    let mut sequence: Vec<(i64, i64)> = Vec::new();
    for row in 0..rows.len() {
        let Some(frame) = parse_py_int10(rows.cell(row, 0)) else {
            continue;
        };
        let Some(ipid) = parse_py_int0(rows.cell(row, 3)) else {
            continue;
        };
        let length_text = rows.cell(row, 4);
        let length = if length_text.trim().is_empty() {
            0
        } else {
            parse_py_int10(length_text).unwrap_or(0)
        };
        let src = rows.cell(row, 1);
        let dst = rows.cell(row, 2);
        let position = match flow_index.get(&(src, dst)) {
            Some(&position) => position,
            None => {
                let position = flows.len();
                flow_index.insert((src, dst), position);
                flows.push(((src.to_string(), dst.to_string()), Vec::new()));
                position
            }
        };
        flows[position].1.push((frame, ipid, length));
        sequence.push((frame, ipid));
    }
    ctx.report(&format!("共 {} 个 IP 流", flows.len()), "info");
    let mut order: Vec<usize> = (0..flows.len()).collect();
    order.sort_by(|&left, &right| flows[right].1.len().cmp(&flows[left].1.len()));
    for &index in order.iter().take(10) {
        if ctx.check_cancel().is_err() {
            return;
        }
        let (src, dst) = flows[index].0.clone();
        let mut packets = flows[index].1.clone();
        packets.sort();
        let ids: Vec<i64> = packets.iter().map(|packet| packet.1).collect();
        let deltas: Vec<i64> = ids.windows(2).map(|pair| pair[1] - pair[0]).collect();
        let mut delta_counts: OrderedCounter<i64> = OrderedCounter::new();
        for delta in &deltas {
            delta_counts.add(*delta);
        }
        ctx.report(
            &format!("===== {src} -> {dst} ({} 包) =====", packets.len()),
            "good",
        );
        let top_deltas = delta_counts
            .most_common(Some(5))
            .iter()
            .map(|(delta, count)| format!("{delta}({count})"))
            .collect::<Vec<_>>()
            .join(", ");
        ctx.report(
            &format!(
                "IP ID 范围 {}..{}，最常见的差值: {top_deltas}",
                ids.iter().min().copied().unwrap_or(0),
                ids.iter().max().copied().unwrap_or(0)
            ),
            "info",
        );
        if !ids.is_empty() && ids.iter().all(|&value| value == ids[0]) {
            ctx.report("IP ID 恒定：可能存在 IP ID 隐蔽信道或空闲扫描", "warn");
        } else if !deltas.is_empty() && delta_counts.most_common(Some(1))[0].0 == 1 {
            ctx.report("IP ID 顺序递增（正常行为）", "debug");
        } else if delta_counts.len() > 10 {
            ctx.report("IP ID 变化异常，可能存在隐蔽信道", "warn");
        }
        let low_bytes: Vec<u8> = ids
            .iter()
            .take(2000)
            .map(|&value| (value & 0xFF) as u8)
            .collect();
        let printable = low_bytes
            .iter()
            .filter(|&&byte| (32..127).contains(&byte))
            .count() as f64
            / low_bytes.len().max(1) as f64;
        if printable > 0.8 {
            let text = payload_text_bytes(&low_bytes);
            ctx.report("低字节呈现可打印特征，提取为文本:", "warn");
            for line in splitlines_py(&text).iter().take(30) {
                if !line.trim().is_empty() {
                    ctx.report(
                        &format!("  {}", common::clean_cell(line, 240)),
                        "warn",
                    );
                }
            }
            let _ = ctx.write_output_text(&format!("ipid_{src}_{dst}.txt"), &text);
        }
        for channel in ipid_channels(&ids) {
            let frame = packets[0].0.to_string();
            report_ipid_channel(ctx, &channel, &src, &dst, &frame, "");
        }
    }
    if flows.len() > 1 {
        if ctx.check_cancel().is_err() {
            return;
        }
        let mut sorted_sequence = sequence.clone();
        sorted_sequence.sort();
        let ordered: Vec<i64> = sorted_sequence.iter().map(|(_, value)| *value).collect();
        for channel in ipid_channels_with(&ordered, 6, 64, 0.85, &["low", "full"]) {
            let frame = sequence
                .iter()
                .map(|(frame, _)| *frame)
                .min()
                .unwrap_or(0)
                .to_string();
            report_ipid_channel(ctx, &channel, "all", "all", &frame, "全捕获");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YANGCHENG_LOW: &str = "@iH<,{*;oUp/im\"QPl`yR*ie}NK;.D!Xu)b:J[Rj+6KKM7P@iH<,{*;oUp/im\"QPl`yR";

    fn b64_index(ch: u8) -> i64 {
        BASE64_ALPHABET
            .as_bytes()
            .iter()
            .position(|&byte| byte == ch)
            .unwrap() as i64
    }

    #[test]
    fn usbms_grouping_and_assembly() {
        let rows = vec![
            vec!["1".into(), "31".into(), "0".into(), CBW_SIGNATURE.to_string(), "".into(), "8".into(), "0x80".into()],
            vec!["2".into(), "8".into(), "1".into(), "".into(), "".into(), "".into(), "".into()],
            vec!["3".into(), "13".into(), "1".into(), "".into(), CSW_SIGNATURE.to_string(), "".into(), "".into()],
            vec!["4".into(), "31".into(), "0".into(), CBW_SIGNATURE.to_string(), "".into(), "6".into(), "0x00".into()],
            vec!["5".into(), "6".into(), "0".into(), "".into(), "".into(), "".into(), "".into()],
            vec!["6".into(), "13".into(), "1".into(), "".into(), CSW_SIGNATURE.to_string(), "".into(), "".into()],
        ];
        let transfers = usbms_transfers(&rows);
        assert_eq!(transfers.len(), 2);
        assert_eq!(transfers[0].cbw, "1");
        assert_eq!(transfers[0].csw, "3");
        assert_eq!(transfers[0].frames, vec!["2"]);
        assert!(transfers[0].in_transfer);
        assert_eq!(transfers[0].expected, 8);
        assert_eq!(transfers[1].cbw, "4");
        assert!(!transfers[1].in_transfer);
        let mut payloads = HashMap::new();
        payloads.insert("2".to_string(), b"flag{usb".to_vec());
        payloads.insert("5".to_string(), b"SCSI!!".to_vec());
        let assembled = assemble_usbms(&transfers, &payloads);
        assert_eq!(assembled[0].data, b"flag{usb");
        assert_eq!(assembled[1].data, b"SCSI!!");
        let trimmed = assemble_usbms(
            &[UsbmsTransfer {
                cbw: "9".into(),
                csw: String::new(),
                in_transfer: true,
                expected: 4,
                frames: vec!["10".into()],
            }],
            &HashMap::from([("10".to_string(), b"0123456789".to_vec())]),
        );
        assert_eq!(trimmed[0].data, b"0123");
    }

    #[test]
    fn usbms_payload_header_and_tail() {
        let body = b"VendorCoProductCode  2.00";
        let mut raw = vec![0x1b, 0x00, 0x60, 0x4a];
        raw.extend_from_slice(body);
        let hex: String = raw.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            usbms_payload(&hex, body.len() as i64, 4),
            body.to_vec()
        );
        let mut raw = vec![0u8; 8];
        raw.extend_from_slice(b"EXFAT   ");
        let hex: String = raw.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(usbms_payload(&hex, 8, 0), b"EXFAT   ".to_vec());
    }

    #[test]
    fn printable_stats_and_fragments() {
        let (low, high) = printable_stats(b"abc\xff\x00");
        assert!((low - 0.6).abs() < 0.01);
        assert!((high - 0.6).abs() < 0.01);
        let (_low, high) = printable_stats(&encoding_rs::GBK.encode("中文").0);
        assert!((high - 1.0).abs() < 0.01);
        assert_eq!(
            text_fragments(b"\x00flag{usbms}\x00", 8, 40),
            vec!["flag{usbms}"]
        );
    }

    #[test]
    fn zip_listing_parses_entries() {
        // Build a minimal stored ZIP with one entry "out.txt" (9 bytes).
        let name = b"out.txt";
        let content = b"flag{zip}";
        let mut local = Vec::new();
        local.extend_from_slice(b"PK\x03\x04");
        local.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // version/flags/method/time/date
        local.extend_from_slice(&[0, 0, 0, 0]); // crc
        local.extend_from_slice(&(content.len() as u32).to_le_bytes());
        local.extend_from_slice(&(content.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name);
        local.extend_from_slice(content);
        let cd_offset = local.len() as u32;
        let mut central = Vec::new();
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        central.extend_from_slice(&[0, 0, 0, 0]);
        central.extend_from_slice(&(content.len() as u32).to_le_bytes());
        central.extend_from_slice(&(content.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(name);
        let cd_size = central.len() as u32;
        let mut blob = local;
        blob.extend_from_slice(&central);
        blob.extend_from_slice(b"PK\x05\x06");
        blob.extend_from_slice(&0u16.to_le_bytes());
        blob.extend_from_slice(&0u16.to_le_bytes());
        blob.extend_from_slice(&1u16.to_le_bytes());
        blob.extend_from_slice(&1u16.to_le_bytes());
        blob.extend_from_slice(&cd_size.to_le_bytes());
        blob.extend_from_slice(&cd_offset.to_le_bytes());
        blob.extend_from_slice(&0u16.to_le_bytes());
        let mut data = vec![0u8; 16];
        data.extend_from_slice(&blob);
        assert_eq!(zip_listing(&data, 30), vec!["out.txt 9 字节"]);
        assert!(zip_listing(b"no zip here", 30).is_empty());
        assert!(!zip_listing(b"PK\x03\x04garbage", 30).is_empty());
    }

    #[test]
    fn looks_interesting_rules() {
        assert!(looks_interesting(b"VendorCoProductCode  2.00"));
        assert!(!looks_interesting(&(0u8..64).collect::<Vec<_>>()));
        assert!(looks_interesting(b"\x00\x00\x00\x00PK\x03\x04"));
    }

    #[test]
    fn ipid_profiles_and_channels() {
        let ids = vec![0x04D2; 20];
        let profile = ipid_profile(&ids);
        assert!(profile.constant);
        assert!(ipid_channels(&ids).is_empty());

        let ids: Vec<i64> = (1000..1020).collect();
        let profile = ipid_profile(&ids);
        assert!(profile.sequential);
        assert!(!profile.constant);
        assert!(ipid_channels(&ids).is_empty());

        let ids: Vec<i64> = (65528..65536).chain(0..8).collect();
        assert!(ipid_profile(&ids).sequential);
        assert!(ipid_channels(&ids).is_empty());

        let message = "flag{ipid_low}";
        let mut encoded = String::new();
        {
            let bytes = message.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let chunk = &bytes[i..(i + 3).min(bytes.len())];
                encoded.push_str(&base64_encode(chunk));
                i += 3;
            }
        }
        let encoded = encoded.trim_end_matches('=');
        let ids: Vec<i64> = encoded
            .bytes()
            .map(|ch| b64_index(ch) + 0x20)
            .collect();
        let profile = ipid_profile(&ids);
        assert!(!profile.constant);
        assert!(!profile.sequential);
        let channels = ipid_channels(&ids);
        let names: Vec<&str> = channels.iter().map(|item| item.channel).collect();
        assert!(names.contains(&"low"));
        assert!(!names.contains(&"full"));
        let low = channels.iter().find(|item| item.channel == "low").unwrap();
        assert_eq!(low.data, ids.iter().map(|&v| v as u8).collect::<Vec<_>>());
        assert!(ipid_decode_candidates(&low.data, 8).contains(&message.to_string()));

        let message = "flag{ipid16ok}";
        let pairs: Vec<&str> = message
            .as_bytes()
            .chunks(2)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect();
        let ids: Vec<i64> = pairs
            .iter()
            .map(|pair| ((pair.as_bytes()[0] as i64) << 8) | pair.as_bytes()[1] as i64)
            .collect();
        let channels = ipid_channels(&ids);
        let full = channels.iter().find(|item| item.channel == "full").unwrap();
        assert_eq!(full.data, message.as_bytes());
        assert!(ipid_decode_candidates(&full.data, 8).contains(&message.to_string()));

        let ids: Vec<i64> = (0..20).map(|index| 0x1000 + index * 0x137).collect();
        assert!(ipid_channels(&ids).is_empty());

        let encoded = base64_encode(b"flag");
        let encoded = encoded.trim_end_matches('=');
        let ids: Vec<i64> = encoded.bytes().map(|ch| b64_index(ch) + 0x20).collect();
        assert!(ipid_channels_with(&ids, 8, 64, 0.8, IPID_CHANNELS).is_empty());

        assert_eq!(ipid_channel_bytes(&[0x4142, 0x4344], "low"), b"BD");
        assert_eq!(ipid_channel_bytes(&[0x4142, 0x4344], "high"), b"AC");
        assert_eq!(ipid_channel_bytes(&[0x4142, 0x4344], "full"), b"ABCD");
    }

    fn base64_encode(data: &[u8]) -> String {
        let alphabet = BASE64_ALPHABET.as_bytes();
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let value = (b0 << 16) | (b1 << 8) | b2;
            out.push(alphabet[((value >> 18) & 63) as usize] as char);
            out.push(alphabet[((value >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                out.push(alphabet[((value >> 6) & 63) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(alphabet[(value & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn codec_helpers() {
        assert_eq!(b64decode_text("ZmxhZ3tpcGlkX2xvd30"), "flag{ipid_low}");
        assert_eq!(b32decode_text("MZXW6YTBOI======"), "foobar");
        assert_eq!(hexdecode_text("66 6c 61 67"), "flag");
        assert_eq!(hexdecode_text("0x66,0x6c"), "fl");
        assert_eq!(hexdecode_text("0x66,0x6"), "f");
        assert_eq!(url_unquote("%66lag%7Bx%7D"), "flag{x}");
        assert_eq!(b64decode_text("!!!!"), "");
        assert_eq!(b64decode_text("a"), "a===");
        assert_eq!(b32decode_text("ABC====="), "ABC=====");
        assert_eq!(hexdecode_text("zz"), "zz");
        let chain = decode_chain("ZmxhZ3tiNjR9", 3);
        assert_eq!(chain[0], "flag{b64}");
        assert_eq!(chain.len(), 13);
        assert_eq!(decode_chain("666c61677b6865787d", 3).len(), 19);
        let chain = decode_chain("666c61677b6865787d", 3);
        assert!(chain.contains(&"flag{hex}".to_string()));
        let chain = decode_chain("%66lag%7Burl%7D", 3);
        assert!(chain.contains(&"flag{url}".to_string()));
    }

    #[test]
    fn ipid_capture_wide_channel() {
        let ids: Vec<i64> = YANGCHENG_LOW.bytes().map(|ch| ch as i64).collect();
        let channels = ipid_channels_with(&ids, 6, 64, 0.85, &["low", "full"]);
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].channel, "low");
        assert_eq!(channels[0].data, YANGCHENG_LOW.as_bytes());
        let profile = ipid_profile(&ids);
        assert!(!profile.constant);
        assert!(!profile.sequential);
    }
}
