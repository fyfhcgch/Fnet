//! USB HID keyboard and mouse reconstruction.
//!
//! Port of ``fnet/features/usb.py`` including the boot vs non-boot mouse
//! report layouts and the flag recovery from keystroke streams polluted by
//! editor escape sequences.

use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;

use crate::pyutil_w1g::{parse_py_int0, py_str_isprintable};
use fnet_core::context::FeatureContext;
use fnet_core::flag::FLAG_PREFIXES;
use fnet_core::pcap::hex_to_bytes;

pub const BOOT_KEYBOARD_PROTOCOL: i64 = 1;
pub const BOOT_MOUSE_PROTOCOL: i64 = 2;
pub const MOUSE_BOOT_REPORT_LEN: usize = 4;
pub const MOUSE_FINDING_MIN_POINTS: usize = 20;
pub const MOUSE_FINDING_MIN_SPAN: i64 = 20;

fn hid_keymap(key: u8) -> Option<char> {
    match key {
        0x04..=0x1D => Some((b'a' + (key - 0x04)) as char),
        0x1E..=0x26 => Some((b'1' + (key - 0x1E)) as char),
        0x27 => Some('0'),
        0x28 => Some('\n'),
        0x29 => Some('\x1b'),
        0x2A => Some('\x08'),
        0x2B => Some('\t'),
        0x2C => Some(' '),
        0x2D => Some('-'),
        0x2E => Some('='),
        0x2F => Some('['),
        0x30 => Some(']'),
        0x31 => Some('\\'),
        0x32 => Some('#'),
        0x33 => Some(';'),
        0x34 => Some('\''),
        0x35 => Some('`'),
        0x36 => Some(','),
        0x37 => Some('.'),
        0x38 => Some('/'),
        0x39..=0x64 => Some('\0'),
        _ => None,
    }
}

fn keypad_map(key: u8) -> Option<char> {
    match key {
        0x53 => Some('0'),
        0x54 => Some('/'),
        0x55 => Some('*'),
        0x56 => Some('-'),
        0x57 => Some('+'),
        0x58 => Some('\n'),
        0x59 => Some('1'),
        0x5A => Some('2'),
        0x5B => Some('3'),
        0x5C => Some('4'),
        0x5D => Some('5'),
        0x5E => Some('6'),
        0x5F => Some('7'),
        0x60 => Some('8'),
        0x61 => Some('9'),
        0x62 => Some('0'),
        0x63 => Some('.'),
        _ => None,
    }
}

fn shift_map(ch: char) -> Option<char> {
    match ch {
        '1' => Some('!'),
        '2' => Some('@'),
        '3' => Some('#'),
        '4' => Some('$'),
        '5' => Some('%'),
        '6' => Some('^'),
        '7' => Some('&'),
        '8' => Some('*'),
        '9' => Some('('),
        '0' => Some(')'),
        '-' => Some('_'),
        '=' => Some('+'),
        '[' => Some('{'),
        ']' => Some('}'),
        '\\' => Some('|'),
        ';' => Some(':'),
        '\'' => Some('"'),
        '`' => Some('~'),
        ',' => Some('<'),
        '.' => Some('>'),
        '/' => Some('?'),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub frame: String,
    pub data: Vec<u8>,
    pub protocol: String,
    pub transfer: String,
}

impl Report {
    pub fn protocol_value(&self) -> Option<i64> {
        first_int(&self.protocol)
    }
}

fn first_int(value: &str) -> Option<i64> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    let head = text.split(',').next().unwrap_or("").trim();
    parse_py_int0(head)
}

fn reports(ctx: &FeatureContext) -> Vec<Report> {
    let Some(tshark) = ctx.tshark.as_ref() else {
        return Vec::new();
    };
    let fields: Vec<String> = [
        "frame.number",
        "usb.capdata",
        "usbhid.data",
        "usb.bInterfaceProtocol",
        "usb.transfer_type",
    ]
    .iter()
    .map(|field| field.to_string())
    .collect();
    let rows = tshark.fields(
        &ctx.pcap,
        &fields,
        "usb.capdata or usbhid.data",
        None,
        Some(&ctx.cancel),
        false,
    );
    let mut out = Vec::new();
    for row in rows {
        let cell = |index: usize| row.get(index).map(|value| value.as_str()).unwrap_or("");
        let frame = cell(0).to_string();
        let raw_hex = if !cell(1).is_empty() { cell(1) } else { cell(2) };
        let raw = hex_to_bytes(raw_hex);
        if !raw.is_empty() {
            out.push(Report {
                frame,
                data: raw,
                protocol: cell(3).to_string(),
                transfer: cell(4).to_string(),
            });
        }
    }
    out
}

pub fn mouse_layout(data: &[u8]) -> &'static str {
    let size = data.len();
    if size < 3 {
        return "short";
    }
    if size <= MOUSE_BOOT_REPORT_LEN {
        return "boot";
    }
    "hid"
}

fn signed8(value: u8) -> i64 {
    if value > 127 {
        value as i64 - 256
    } else {
        value as i64
    }
}

pub fn mouse_delta(data: &[u8]) -> Option<(u8, i64, i64)> {
    let layout = mouse_layout(data);
    if layout == "short" {
        return None;
    }
    if layout == "boot" {
        return Some((data[0], signed8(data[1]), signed8(data[2])));
    }
    let dx = i16::from_le_bytes([data[2], data[3]]) as i64;
    let dy = if data.len() >= 6 {
        i16::from_le_bytes([data[4], data[5]]) as i64
    } else {
        signed8(data[4])
    };
    Some((data[0], dx, dy))
}

fn control_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\x00-\x08\x0b-\x1f\x7f]").unwrap())
}

fn brace_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\{([^{}\r\n]{1,200})\}").unwrap())
}

const PREFIX_WINDOW: usize = 12;

fn sorted_flag_prefixes() -> Vec<&'static str> {
    let mut prefixes: Vec<&'static str> = FLAG_PREFIXES.to_vec();
    prefixes.sort_by(|left, right| right.chars().count().cmp(&left.chars().count()));
    prefixes
}

/// Flag candidates in a decoded keystroke stream.
pub fn flags_from_text(text: &str) -> Vec<String> {
    let clean = control_re().replace_all(text, "").into_owned();
    let mut found: Vec<String> = Vec::new();
    let prefixes = sorted_flag_prefixes();
    for caps in brace_re().captures_iter(&clean) {
        let whole = caps.get(0).unwrap();
        let body = caps.get(1).unwrap().as_str();
        let head = &clean[..whole.start()];
        let head_chars: Vec<char> = head.chars().collect();
        let lowered_chars: Vec<char> = head_chars
            .iter()
            .flat_map(|ch| ch.to_lowercase())
            .collect();
        for prefix in &prefixes {
            let pattern: Vec<char> = prefix.chars().collect();
            let plen = pattern.len();
            if lowered_chars.len() < plen {
                continue;
            }
            let mut found_index: Option<usize> = None;
            for index in 0..=(lowered_chars.len() - plen) {
                if lowered_chars[index..index + plen] == pattern[..] {
                    found_index = Some(index);
                }
            }
            let Some(index) = found_index else {
                continue;
            };
            if index + plen > head_chars.len() {
                continue;
            }
            let gap = &head_chars[index + plen..];
            let before = &head_chars[..index];
            if gap.len() > PREFIX_WINDOW {
                continue;
            }
            if !gap.is_empty()
                && !gap
                    .iter()
                    .all(|ch| ch.is_alphanumeric() || *ch == '_')
            {
                continue;
            }
            let boundary = before.is_empty()
                || !(before.last().unwrap().is_alphanumeric() || *before.last().unwrap() == '_');
            if gap.is_empty() && !boundary {
                continue;
            }
            let mut value: String = head_chars[index..index + plen].iter().collect();
            value.push('{');
            value.push_str(body);
            value.push('}');
            if !found.contains(&value) {
                found.push(value);
            }
            break;
        }
    }
    found
}

pub fn keyboard(ctx: &mut FeatureContext) {
    let reports = reports(ctx);
    if reports.is_empty() {
        ctx.report("未找到 USB HID 数据", "warn");
        return;
    }
    ctx.report(&format!("USB 键盘报告 {} 条", reports.len()), "info");
    let mut text = String::new();
    let mut last_keys: HashSet<u8> = HashSet::new();
    let mut first_frame = String::new();
    for (index, report) in reports.iter().enumerate() {
        if index % 200 == 0 {
            ctx.set_progress(
                (index as f64 / reports.len().max(1) as f64 * 100.0) as i32,
            );
            if ctx.check_cancel().is_err() {
                return;
            }
        }
        if report.protocol_value() == Some(BOOT_MOUSE_PROTOCOL) {
            continue;
        }
        let data = &report.data;
        if data.len() < 8 {
            continue;
        }
        let modifier = data[0];
        let keys: Vec<u8> = data[2..8].iter().copied().filter(|&key| key != 0).collect();
        if keys.is_empty() {
            last_keys.clear();
            continue;
        }
        let shift = modifier & 0x22 != 0;
        for &key in &keys {
            if last_keys.contains(&key) {
                continue;
            }
            let Some(mut ch) = keypad_map(key).or_else(|| hid_keymap(key)) else {
                ctx.report(&format!("帧 {} 未知键码 0x{key:02x}", report.frame), "warn");
                continue;
            };
            if shift {
                ch = shift_map(ch).unwrap_or_else(|| {
                    if ch.is_alphabetic() {
                        ch.to_uppercase().next().unwrap_or(ch)
                    } else {
                        ch
                    }
                });
            }
            if first_frame.is_empty() {
                first_frame = report.frame.clone();
            }
            text.push(ch);
        }
        last_keys = keys.into_iter().collect();
    }
    ctx.report("===== 键盘还原结果 =====", "good");
    ctx.report(&text, "good");
    let _ = ctx.write_output_text("usb_keyboard.txt", &text);

    let printable = text
        .chars()
        .filter(|&ch| py_str_isprintable(ch) || ch == '\n' || ch == '\t')
        .count();
    if printable < 3 {
        return;
    }
    let char_count = text.chars().count();
    let summary = format!("USB 键盘还原文本 {char_count} 字符");
    ctx.report(
        &format!("键盘还原结果已记录为结构化发现: {summary}"),
        "good",
    );
    let mut extra = BTreeMap::new();
    extra.insert("output".to_string(), "usb_keyboard.txt".to_string());
    extra.insert("chars".to_string(), char_count.to_string());
    ctx.add_finding("other", &summary, &first_frame, &text, "good", Some(extra));
    for flag in flags_from_text(&text) {
        ctx.report(&format!("  发现 flag: {flag}"), "good");
        ctx.add_finding(
            "flag",
            &flag,
            &first_frame,
            "USB HID 键盘按键还原",
            "good",
            None,
        );
    }
}

pub fn mouse(ctx: &mut FeatureContext) {
    let reports = reports(ctx);
    if reports.is_empty() {
        ctx.report("未找到 USB HID 数据", "warn");
        return;
    }
    ctx.report(&format!("USB 鼠标报告 {} 条", reports.len()), "info");
    let mut x = 0i64;
    let mut y = 0i64;
    let mut points: Vec<(i64, i64, u8)> = Vec::new();
    let mut button_count = 0usize;
    let mut hid_count = 0usize;
    let mut first_frame = String::new();
    for (index, report) in reports.iter().enumerate() {
        if index % 200 == 0 {
            ctx.set_progress(
                (index as f64 / reports.len().max(1) as f64 * 100.0) as i32,
            );
            if ctx.check_cancel().is_err() {
                return;
            }
        }
        if report.protocol_value() == Some(BOOT_KEYBOARD_PROTOCOL) {
            continue;
        }
        let Some((buttons, dx, dy)) = mouse_delta(&report.data) else {
            continue;
        };
        if mouse_layout(&report.data) == "hid" {
            hid_count += 1;
        }
        x += dx;
        y += dy;
        if buttons & 0x01 != 0 {
            button_count += 1;
        }
        if first_frame.is_empty() {
            first_frame = report.frame.clone();
        }
        points.push((x, y, buttons));
    }
    if hid_count > 0 {
        ctx.report(
            &format!("其中 {hid_count} 条为非 boot HID 报告（dx int16@2 / dy int16@4，小端）"),
            "info",
        );
    }
    ctx.report(
        &format!("轨迹点 {} 个，左键 {button_count} 次", points.len()),
        "info",
    );
    let mut csv = String::from("x,y,buttons\r\n");
    for (x, y, buttons) in &points {
        csv.push_str(&format!("{x},{y},{buttons}\r\n"));
    }
    let _ = ctx.write_output_text("usb_mouse.csv", &csv);
    if points.is_empty() {
        return;
    }
    let min_x = points.iter().map(|point| point.0).min().unwrap_or(0);
    let max_x = points.iter().map(|point| point.0).max().unwrap_or(0);
    let min_y = points.iter().map(|point| point.1).min().unwrap_or(0);
    let max_y = points.iter().map(|point| point.1).max().unwrap_or(0);
    ctx.report(
        &format!("坐标范围 x={min_x}..{max_x} y={min_y}..{max_y}"),
        "info",
    );
    let span = (max_x - min_x) + (max_y - min_y);
    if points.len() < MOUSE_FINDING_MIN_POINTS || span < MOUSE_FINDING_MIN_SPAN {
        return;
    }
    let summary = format!(
        "USB 鼠标轨迹 {} 点，左键 {button_count} 次（x {min_x}..{max_x}，y {min_y}..{max_y}）",
        points.len()
    );
    ctx.report(&format!("轨迹已记录为结构化发现: {summary}"), "good");
    let detail = format!(
        "坐标跨度 {span}；轨迹点 {} 个；左键 {button_count} 次；非 boot HID 报告 {hid_count} 条；轨迹已保存: usb_mouse.csv",
        points.len()
    );
    let mut extra = BTreeMap::new();
    extra.insert("output".to_string(), "usb_mouse.csv".to_string());
    extra.insert("points".to_string(), points.len().to_string());
    extra.insert("buttons".to_string(), button_count.to_string());
    extra.insert("span".to_string(), span.to_string());
    extra.insert("hid_reports".to_string(), hid_count.to_string());
    ctx.add_finding("other", &summary, &first_frame, &detail, "info", Some(extra));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boot_mouse(buttons: u8, dx: i8, dy: i8) -> Vec<u8> {
        vec![buttons, dx as u8, dy as u8, 0]
    }

    fn hid_mouse(buttons: u8, dx: i16, dy: i16) -> Vec<u8> {
        let mut out = vec![buttons, 0];
        out.extend_from_slice(&dx.to_le_bytes());
        out.extend_from_slice(&dy.to_le_bytes());
        out.push(0);
        out.push(0);
        out
    }

    #[test]
    fn layouts_and_deltas() {
        assert_eq!(mouse_layout(&[1, 2]), "short");
        assert_eq!(mouse_layout(&boot_mouse(0, 1, 2)), "boot");
        assert_eq!(mouse_layout(&hid_mouse(0, 1, 2)), "hid");
        assert_eq!(mouse_delta(&boot_mouse(1, -5, -3)), Some((1, -5, -3)));
        assert_eq!(mouse_delta(&hid_mouse(0, 5, -2)), Some((0, 5, -2)));
        let report = hex_to_bytes("00000000ffff0000");
        assert_eq!(mouse_delta(&report), Some((0, 0, -1)));
        let truncated = vec![0, 0, 7, 0, 0xFE];
        assert_eq!(mouse_layout(&truncated), "hid");
        assert_eq!(mouse_delta(&truncated), Some((0, 7, -2)));
    }

    #[test]
    fn keyboard_flag_extraction() {
        assert_eq!(
            flags_from_text("ctf\x1bvbUA{my_favorite_editor_is_vim}"),
            vec!["ctf{my_favorite_editor_is_vim}"]
        );
        assert!(flags_from_text("notaflag{x}").is_empty());
        assert_eq!(flags_from_text("flag{usb}"), vec!["flag{usb}"]);
    }

    #[test]
    fn protocol_hint_parsing() {
        let report = Report {
            frame: "1".into(),
            data: vec![],
            protocol: "0x02,0x00".into(),
            transfer: String::new(),
        };
        assert_eq!(report.protocol_value(), Some(2));
    }
}
