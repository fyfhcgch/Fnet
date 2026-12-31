//! WPA/WPA2 handshake / PMKID detection, key derivation and CCMP decryption.
//!
//! Port of ``fnet/utils/wifi.py`` and ``fnet/features/wifi.py``.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use fnet_core::context::FeatureContext;
use fnet_core::pcap::hex_to_bytes;
use fnet_core::tshark::{find_tool, protocol_label};
use regex::Regex;
use serde_json::Value;

use crate::codec_w1f as codec;
use crate::common::{table, tshark_rows};
use crate::crypto_w1f as crypto;

pub const EAPOL_TYPE_KEY: u8 = 3;
pub const BROADCAST: &[&str] = &["ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", ""];

pub const FIELDS: &[&str] = &[
    "frame.number",
    "frame.time_relative",
    "wlan.bssid",
    "wlan.ssid",
    "wlan.ta",
    "wlan.ra",
    "wlan.sa",
    "wlan.da",
    "eapol.version",
    "eapol.type",
    "eapol.keydes.key_len",
    "eapol.keydes.key_iv",
    "wlan_rsna_eapol.keydes.msgnr",
    "wlan_rsna_eapol.keydes.key_info",
    "wlan_rsna_eapol.keydes.replay_counter",
    "wlan_rsna_eapol.keydes.nonce",
    "wlan_rsna_eapol.keydes.rsc",
    "wlan_rsna_eapol.keydes.id",
    "wlan_rsna_eapol.keydes.mic",
    "wlan_rsna_eapol.keydes.data",
    "wlan.rsn.ie.pmkid",
    "wlan.rsn.pmkid.list",
    "wlan.rsn.akms.list",
    "wlan.rsn.akms",
    "wlan.rsn.akms.type",
    "wlan.fixed.auth.alg",
    "wlan.fc.type_subtype",
];

pub const FILTER: &str = "eapol || wlan.fc.type_subtype == 0x08 || wlan.fc.type_subtype == 0x0b";

const AKM_NAMES: &[(i64, &str)] = &[
    (1, "802.1X"),
    (2, "PSK"),
    (3, "FT-802.1X"),
    (4, "FT-PSK"),
    (5, "802.1X-SHA256"),
    (6, "PSK-SHA256"),
    (7, "TDLS"),
    (8, "SAE"),
    (9, "FT-SAE"),
    (11, "802.1X-SUITE-B-192"),
    (12, "802.1X-SUITE-B-192-SHA384"),
    (18, "OWE"),
    (24, "SAE-EXT-KEY"),
    (25, "FT-SAE-EXT-KEY"),
];

const SAE_AKMS: &[i64] = &[8, 9, 24, 25];

const KEY_INFO_INSTALL: u64 = 0x0040;
const KEY_INFO_ACK: u64 = 0x0080;
const KEY_INFO_MIC: u64 = 0x0100;
const KEY_INFO_SECURE: u64 = 0x0200;
const KEY_INFO_ENCRYPTED: u64 = 0x1000;
const KEY_DESCRIPTOR_VERSION: u64 = 0x0007;

const PMKID_KDE: &[u8] = &[0xdd, 0x14, 0x00, 0x0f, 0xac, 0x04];

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

pub fn normalize_mac(value: &str) -> String {
    let text: String = value
        .chars()
        .filter(|ch| ch.is_ascii_hexdigit())
        .collect::<String>()
        .to_lowercase();
    if text.len() == 12 {
        text
    } else {
        String::new()
    }
}

pub fn mac_colon(value: &str) -> String {
    let text = normalize_mac(value);
    if text.is_empty() {
        return String::new();
    }
    let bytes = text.as_bytes();
    let mut parts = Vec::new();
    for index in (0..12).step_by(2) {
        parts.push(String::from_utf8_lossy(&bytes[index..index + 2]).to_string());
    }
    parts.join(":")
}

pub fn normalize_pmkid(value: &str) -> String {
    let text: String = value
        .chars()
        .filter(|ch| ch.is_ascii_hexdigit())
        .collect::<String>()
        .to_lowercase();
    if text.len() == 32 {
        text
    } else {
        String::new()
    }
}

fn int_value(value: &str, default: i64) -> i64 {
    let text = value.trim();
    if text.is_empty() {
        return default;
    }
    let result = if text.to_lowercase().starts_with("0x") {
        i64::from_str_radix(&text[2..], 16)
    } else {
        text.parse::<i64>()
    };
    result.unwrap_or(default)
}

fn float_value(value: &str) -> f64 {
    value.trim().parse::<f64>().unwrap_or(0.0)
}

pub fn ssid_hex(ssid: &str) -> String {
    hex::encode(ssid.as_bytes())
}

pub fn ssid_text(value: &str) -> String {
    let text = value;
    if text.len() >= 2 && text.len() % 2 == 0 && text.chars().all(|ch| ch.is_ascii_hexdigit()) {
        if let Ok(bytes) = hex::decode(text) {
            if let Ok(decoded) = String::from_utf8(bytes) {
                if !decoded.is_empty() && decoded.chars().all(codec::is_printable_char) {
                    return decoded;
                }
            }
        }
    }
    text.to_string()
}

pub fn pmkid_hash(pmkid: &str, bssid: &str, station: &str, ssid: &str) -> String {
    let pmk = normalize_pmkid(pmkid);
    let ap = normalize_mac(bssid);
    let sta = normalize_mac(station);
    if pmk.is_empty() || ap.is_empty() || sta.is_empty() {
        return String::new();
    }
    format!("WPA*01*{pmk}*{ap}*{sta}*{}***", ssid_hex(ssid))
}

pub fn parse_pmkid_kde(value: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    for ch in value.chars() {
        if ch.is_whitespace() || matches!(ch, ',' | ';') {
            if !current.is_empty() {
                parts.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }
    for part in parts {
        let raw = hex_to_bytes(&part);
        if raw.is_empty() {
            continue;
        }
        if raw.len() == 16 {
            let hex_text = hex::encode(&raw);
            if !found.contains(&hex_text) {
                found.push(hex_text);
            }
            continue;
        }
        let mut index = 0usize;
        while index + 6 <= raw.len() {
            if &raw[index..index + 6] == PMKID_KDE {
                let end = (index + 22).min(raw.len());
                let chunk = &raw[index + 6..end];
                if chunk.len() == 16 {
                    let hex_text = hex::encode(chunk);
                    if !found.contains(&hex_text) {
                        found.push(hex_text);
                    }
                }
                index += 22;
            } else {
                index += 1;
            }
        }
    }
    found
}

// ---------------------------------------------------------------------------
// EAPOL messages
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct EapolMessage {
    pub frame: String,
    pub time: f64,
    pub bssid: String,
    pub station: String,
    pub ssid: String,
    pub message: i64,
    pub key_info: u64,
    pub key_length: u64,
    pub replay: u64,
    pub nonce: Vec<u8>,
    pub iv: Vec<u8>,
    pub rsc: Vec<u8>,
    pub key_id: Vec<u8>,
    pub mic: Vec<u8>,
    pub key_data: Vec<u8>,
    pub pmkids: Vec<String>,
    pub version: u64,
}

impl EapolMessage {
    pub fn ack(&self) -> bool {
        self.key_info & KEY_INFO_ACK != 0
    }

    pub fn has_mic(&self) -> bool {
        self.key_info & KEY_INFO_MIC != 0
    }

    pub fn secure(&self) -> bool {
        self.key_info & KEY_INFO_SECURE != 0
    }

    pub fn encrypted(&self) -> bool {
        self.key_info & KEY_INFO_ENCRYPTED != 0
    }

    pub fn descriptor_version(&self) -> u64 {
        self.key_info & KEY_DESCRIPTOR_VERSION
    }

    pub fn eapol_frame(&self, zero_mic: bool) -> Vec<u8> {
        let mic: Vec<u8> = if zero_mic {
            vec![0u8; self.mic.len()]
        } else {
            self.mic.clone()
        };
        let key_data = &self.key_data;
        let mut body = Vec::new();
        body.extend_from_slice(&((self.key_info & 0xFFFF) as u16).to_be_bytes());
        body.extend_from_slice(&((self.key_length & 0xFFFF) as u16).to_be_bytes());
        body.extend_from_slice(&self.replay.to_be_bytes());
        body.extend_from_slice(&pad_slice(&self.nonce, 32, 0));
        body.extend_from_slice(&pad_slice(&self.iv, 16, 0));
        body.extend_from_slice(&pad_slice(&self.rsc, 8, 0));
        body.extend_from_slice(&pad_slice(&self.key_id, 8, 0));
        body.extend_from_slice(&pad_slice(&mic, 16, 0));
        body.extend_from_slice(&(key_data.len() as u16).to_be_bytes());
        body.extend_from_slice(key_data);
        let mut descriptor = vec![2u8];
        descriptor.extend_from_slice(&body);
        let version = if self.version == 0 { 2 } else { self.version } as u8;
        let mut out = vec![version, EAPOL_TYPE_KEY];
        out.extend_from_slice(&(descriptor.len() as u16).to_be_bytes());
        out.extend_from_slice(&descriptor);
        out
    }
}

fn pad_slice(data: &[u8], length: usize, fill: u8) -> Vec<u8> {
    let mut out = vec![fill; length];
    let take = data.len().min(length);
    out[..take].copy_from_slice(&data[..take]);
    out
}

pub fn message_number(key_info: u64, has_mic: bool) -> i64 {
    let ack = key_info & KEY_INFO_ACK != 0;
    let mic = key_info & KEY_INFO_MIC != 0;
    let secure = key_info & KEY_INFO_SECURE != 0;
    let install = key_info & KEY_INFO_INSTALL != 0;
    let _ = has_mic;
    if ack && !mic {
        return 1;
    }
    if ack && mic && !secure {
        return 3;
    }
    if ack && mic && (secure || install) {
        return 3;
    }
    if !ack && mic {
        return if !secure { 2 } else { 4 };
    }
    0
}

fn is_truthy_value(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().map(|n| n != 0.0).unwrap_or(false),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

fn value_of<'a>(values: &'a HashMap<String, String>, key: &str) -> &'a str {
    values.get(key).map(|value| value.as_str()).unwrap_or("")
}

pub fn eapol_from_values(
    values: &HashMap<String, String>,
    fallback_message: i64,
) -> Option<EapolMessage> {
    let mut bssid = normalize_mac(value_of(values, "wlan.bssid"));
    let ta = normalize_mac(value_of(values, "wlan.ta"));
    let ra = normalize_mac(value_of(values, "wlan.ra"));
    let sa = normalize_mac(value_of(values, "wlan.sa"));
    let da = normalize_mac(value_of(values, "wlan.da"));
    let key_info = int_value(value_of(values, "wlan_rsna_eapol.keydes.key_info"), 0) as u64;
    let key_data = hex_to_bytes(value_of(values, "wlan_rsna_eapol.keydes.data"));
    let nonce = hex_to_bytes(value_of(values, "wlan_rsna_eapol.keydes.nonce"));
    let mic = hex_to_bytes(value_of(values, "wlan_rsna_eapol.keydes.mic"));
    if key_info == 0 && nonce.is_empty() && mic.is_empty() && key_data.is_empty() {
        return None;
    }
    let mut message = int_value(value_of(values, "wlan_rsna_eapol.keydes.msgnr"), 0);
    let derived = message_number(key_info, !mic.is_empty());
    if derived != 0 {
        message = derived;
    } else if message == 0 {
        message = fallback_message;
    }
    if bssid.is_empty() {
        let mut candidates: Vec<String> = Vec::new();
        for addr in [&ta, &ra, &sa, &da] {
            if !addr.is_empty() && !BROADCAST.contains(&addr.as_str()) {
                candidates.push(addr.clone());
            }
        }
        bssid = candidates.first().cloned().unwrap_or_default();
    }
    let mut station = String::new();
    for addr in [&ta, &ra, &sa, &da] {
        if !addr.is_empty() && !BROADCAST.contains(&addr.as_str()) && *addr != bssid {
            station = addr.clone();
            break;
        }
    }
    if (message == 1 || message == 3) && !ta.is_empty() {
        bssid = ta.clone();
        if station.is_empty() {
            station = ra.clone();
        }
    } else if (message == 2 || message == 4) && !ta.is_empty() {
        station = ta.clone();
        if bssid.is_empty() {
            bssid = ra.clone();
        }
    }
    let mut pmkids = parse_pmkid_kde(value_of(values, "wlan_rsna_eapol.keydes.data"));
    pmkids.extend(parse_pmkid_kde(value_of(values, "wlan.rsn.ie.pmkid")));
    pmkids.extend(parse_pmkid_kde(value_of(values, "wlan.rsn.pmkid.list")));
    let mut unique_pmkids: Vec<String> = Vec::new();
    for pmkid in pmkids {
        if !unique_pmkids.contains(&pmkid) {
            unique_pmkids.push(pmkid);
        }
    }
    let version = int_value(value_of(values, "eapol.version"), 2);
    Some(EapolMessage {
        frame: value_of(values, "frame.number").to_string(),
        time: float_value(value_of(values, "frame.time_relative")),
        bssid,
        station,
        ssid: value_of(values, "wlan.ssid").to_string(),
        message,
        key_info,
        key_length: int_value(value_of(values, "eapol.keydes.key_len"), 0).max(0) as u64,
        replay: int_value(value_of(values, "wlan_rsna_eapol.keydes.replay_counter"), 0).max(0)
            as u64,
        nonce,
        iv: hex_to_bytes(value_of(values, "eapol.keydes.key_iv")),
        rsc: hex_to_bytes(value_of(values, "wlan_rsna_eapol.keydes.rsc")),
        key_id: hex_to_bytes(value_of(values, "wlan_rsna_eapol.keydes.id")),
        mic,
        key_data,
        pmkids: unique_pmkids,
        version: if version == 0 { 2 } else { version.max(0) as u64 },
    })
}

pub fn handshake_key(bssid: &str, station: &str) -> (String, String) {
    (normalize_mac(bssid), normalize_mac(station))
}

pub fn handshake_state<I>(message_numbers: I) -> String
where
    I: IntoIterator<Item = i64>,
{
    let mut numbers: Vec<i64> = message_numbers
        .into_iter()
        .filter(|number| *number > 0)
        .collect();
    numbers.sort_unstable();
    numbers.dedup();
    if numbers.is_empty() {
        return "无 EAPOL 消息".to_string();
    }
    let missing: Vec<i64> = [1, 2, 3, 4]
        .iter()
        .copied()
        .filter(|number| !numbers.contains(number))
        .collect();
    if missing.is_empty() {
        return "完整握手 (M1-M4)".to_string();
    }
    if numbers.contains(&1) && numbers.contains(&2) {
        return "握手可用 (M1/M2)".to_string();
    }
    if numbers.contains(&2) && numbers.contains(&3) {
        return "握手可用 (M2/M3)".to_string();
    }
    format!(
        "握手不完整，缺少 {}",
        missing
            .iter()
            .map(|number| format!("M{number}"))
            .collect::<Vec<_>>()
            .join("/")
    )
}

pub fn usable_pair(messages: &[EapolMessage]) -> Option<(EapolMessage, EapolMessage)> {
    let mut by_number: Vec<(i64, EapolMessage)> = Vec::new();
    for message in messages {
        if message.message != 0 && !by_number.iter().any(|(number, _)| *number == message.message) {
            by_number.push((message.message, message.clone()));
        }
    }
    let get = |number: i64| {
        by_number
            .iter()
            .find(|(value, _)| *value == number)
            .map(|(_, item)| item.clone())
    };
    let anonce_msg = get(1).or_else(|| get(3))?;
    let snonce_msg = get(2)?;
    if anonce_msg.nonce.is_empty() || snonce_msg.nonce.is_empty() || snonce_msg.mic.is_empty() {
        return None;
    }
    Some((anonce_msg, snonce_msg))
}

pub fn eapol_hash(messages: &[EapolMessage], ssid: &str) -> String {
    let Some((ap_msg, sta_msg)) = usable_pair(messages) else {
        return String::new();
    };
    let essid = if !ssid.is_empty() {
        ssid.to_string()
    } else if !ap_msg.ssid.is_empty() {
        ap_msg.ssid.clone()
    } else {
        sta_msg.ssid.clone()
    };
    let ap = normalize_mac(if !ap_msg.bssid.is_empty() {
        &ap_msg.bssid
    } else {
        &sta_msg.bssid
    });
    let sta = normalize_mac(if !sta_msg.station.is_empty() {
        &sta_msg.station
    } else {
        &ap_msg.station
    });
    if ap.is_empty() || sta.is_empty() {
        return String::new();
    }
    let message_pair = if ap_msg.message == 1 && sta_msg.message == 2 {
        "00"
    } else {
        "02"
    };
    format!(
        "WPA*02*{}*{ap}*{sta}*{}*{}*{}*{}*{message_pair}",
        hex::encode(&sta_msg.mic),
        ssid_hex(&essid),
        hex::encode(&ap_msg.nonce),
        hex::encode(&sta_msg.nonce),
        hex::encode(sta_msg.eapol_frame(true)),
    )
}

pub fn pmkid_entries(messages: &[EapolMessage]) -> Vec<(String, String, String, String)> {
    let mut seen: Vec<(String, String, String, String)> = Vec::new();
    for message in messages {
        for pmkid in &message.pmkids {
            let ap = &message.bssid;
            let sta = &message.station;
            if ap.is_empty() || sta.is_empty() {
                continue;
            }
            let key = (pmkid.clone(), ap.clone(), sta.clone());
            if !seen
                .iter()
                .any(|(p, a, s, _)| p == &key.0 && a == &key.1 && s == &key.2)
            {
                seen.push((pmkid.clone(), ap.clone(), sta.clone(), message.ssid.clone()));
            }
        }
    }
    seen
}

pub type HandshakeGroups = Vec<((String, String), Vec<EapolMessage>)>;

pub fn handshake_groups(messages: &[EapolMessage]) -> HandshakeGroups {
    let mut groups: HandshakeGroups = Vec::new();
    for message in messages {
        if message.message == 0 {
            continue;
        }
        let key = handshake_key(&message.bssid, &message.station);
        if key.0.is_empty() || key.1.is_empty() {
            continue;
        }
        match groups.iter_mut().find(|(existing, _)| existing == &key) {
            Some((_, items)) => items.push(message.clone()),
            None => groups.push((key, vec![message.clone()])),
        }
    }
    groups
}

fn split_akm_tokens(value: &str) -> Vec<String> {
    value
        .split(|ch: char| ch.is_whitespace() || ch == ',' || ch == ';')
        .filter(|part| !part.is_empty())
        .map(|part| part.to_string())
        .collect()
}

pub fn sae_akms(value: &str) -> Vec<i64> {
    let mut found: Vec<i64> = Vec::new();
    for token in split_akm_tokens(value) {
        let token = token.trim().to_string();
        if token.is_empty() {
            continue;
        }
        let mut number = int_value(&token, -1);
        if number > 0xFF && token.to_lowercase().starts_with("0x") {
            number &= 0xFF;
        }
        if number < 0 {
            let tail = token
                .rsplit(|ch| ch == '-' || ch == ':' || ch == '.')
                .next()
                .unwrap_or("");
            let tail_hex = tail.len() <= 2
                && !tail.is_empty()
                && tail.chars().all(|ch| ch.is_ascii_hexdigit());
            number = if tail_hex {
                i64::from_str_radix(tail, 16).unwrap_or(-1)
            } else {
                -1
            };
            if number < 0 {
                number = int_value(tail, -1);
            }
        }
        if SAE_AKMS.contains(&number) && !found.contains(&number) {
            found.push(number);
        }
    }
    found.sort_unstable();
    found
}

pub fn akm_name(number: i64) -> String {
    AKM_NAMES
        .iter()
        .find(|(value, _)| *value == number)
        .map(|(_, name)| (*name).to_string())
        .unwrap_or_else(|| format!("AKM-{number}"))
}

pub fn sae_path(akms: &[i64]) -> String {
    if akms.is_empty() {
        return String::new();
    }
    let names = akms
        .iter()
        .map(|number| akm_name(*number))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "检测到 WPA3/SAE 认证（{names}）：SAE 使用 Dragonfly 握手，没有可离线字典破解的 PMKID/四次握手；可尝试捕获 SAE 提交/确认帧做被动分析，或检查是否同时启用了 WPA2-PSK 过渡模式并抓取其握手。"
    )
}

pub fn shell_quote(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }
    let safe = value.chars().all(|ch| {
        ch.is_ascii_alphanumeric() || matches!(ch, '@' | '%' | '+' | '=' | ':' | ',' | '.' | '/' | '-' | '_')
    });
    if safe {
        return value.to_string();
    }
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

pub fn hashcat_recipe(pcap: &str, wordlist_path: &str, hash_file: &str) -> Vec<String> {
    let source = shell_quote(pcap);
    let word = shell_quote(if wordlist_path.is_empty() {
        "wordlist.txt"
    } else {
        wordlist_path
    });
    vec![
        "# 1) 从抓包提取 22000 哈希（hcxtools）".to_string(),
        format!("hcxpcapngtool -o {hash_file} {source}"),
        "# 2) 字典破解（PMKID 与 EAPOL 共用 -m 22000）".to_string(),
        format!("hashcat -m 22000 -a 0 {hash_file} {word}"),
        "# 3) 查看结果".to_string(),
        format!("hashcat -m 22000 --show {hash_file}"),
    ]
}

pub fn hcxtools_recipe(pcap: &str, hash_file: &str, legacy_file: &str) -> Vec<String> {
    let source = shell_quote(pcap);
    let mut lines: Vec<String> = Vec::new();
    let modern = find_tool("hcxpcapngtool", "");
    let legacy = find_tool("hcxpcaptool", "");
    if modern.is_some() {
        lines.push("# hcxpcapngtool: 同时导出 22000/16800/EAPOL".to_string());
        lines.push(format!(
            "hcxpcapngtool -o {hash_file} -k {legacy_file} -z {hash_file}.pmkid {source}"
        ));
    } else if legacy.is_some() {
        lines.push("# hcxpcaptool（旧版）: 22000 与 16800".to_string());
        lines.push(format!(
            "hcxpcaptool -o {hash_file} -k {legacy_file} -z {hash_file}.pmkid {source}"
        ));
    } else {
        lines.push("# 未找到 hcxpcapngtool/hcxpcaptool；安装 hcxtools 后执行：".to_string());
        lines.push(format!(
            "hcxpcapngtool -o {hash_file} -k {legacy_file} {source}"
        ));
    }
    lines.push("# 字典破解（PMKID 与 EAPOL 共用 -m 22000）".to_string());
    lines.push(format!("hashcat -m 22000 -a 0 {hash_file} wordlist.txt"));
    lines.push("# 查看结果".to_string());
    lines.push(format!("hashcat -m 22000 --show {hash_file}"));
    lines
}

// ---------------------------------------------------------------------------
// WPA2 key derivation and AES-CCM / CCMP
// ---------------------------------------------------------------------------

pub const PRF_LABEL: &[u8] = b"Pairwise key expansion";
pub const CCMP_HEADER_LEN: usize = 8;
pub const CCMP_MIC_LEN: usize = 8;
pub const LLC_SNAP_PREFIX: &[u8] = &[0xaa, 0xaa, 0x03];

pub fn derive_pmk(psk: &str, ssid: &str) -> Vec<u8> {
    crypto::pbkdf2_hmac("sha1", psk.as_bytes(), ssid.as_bytes(), 4096, 32)
        .unwrap_or_default()
}

fn prf_sha1(key: &[u8], label: &[u8], data: &[u8], length: usize) -> Vec<u8> {
    let mut output: Vec<u8> = Vec::new();
    let mut counter: u8 = 0;
    while output.len() < length {
        counter = counter.wrapping_add(1);
        let mut input = label.to_vec();
        input.push(0);
        input.extend_from_slice(data);
        input.push(counter);
        output.extend_from_slice(&crypto::hmac_sha1(key, &input));
    }
    output.truncate(length);
    output
}

#[derive(Debug, Clone)]
pub struct Ptk {
    pub kck: Vec<u8>,
    pub kek: Vec<u8>,
    pub tk: Vec<u8>,
    pub ptk: Vec<u8>,
}

pub fn derive_ptk(
    pmk: &[u8],
    anonce: &[u8],
    snonce: &[u8],
    ap: &str,
    sta: &str,
) -> Result<Ptk, String> {
    if pmk.len() != 32 {
        return Err("PMK must be 32 bytes".to_string());
    }
    let ap_hex = normalize_mac(ap);
    let sta_hex = normalize_mac(sta);
    let ap_bytes = hex::decode(&ap_hex).map_err(|_| "AP and station must be MAC addresses".to_string())?;
    let sta_bytes = hex::decode(&sta_hex).map_err(|_| "AP and station must be MAC addresses".to_string())?;
    if ap_bytes.len() != 6 || sta_bytes.len() != 6 {
        return Err("AP and station must be MAC addresses".to_string());
    }
    if anonce.len() != 32 || snonce.len() != 32 {
        return Err("ANonce and SNonce must be 32 bytes".to_string());
    }
    let (mac_lo, mac_hi) = if ap_bytes <= sta_bytes {
        (&ap_bytes, &sta_bytes)
    } else {
        (&sta_bytes, &ap_bytes)
    };
    let (nonce_lo, nonce_hi) = if anonce <= snonce {
        (anonce, snonce)
    } else {
        (snonce, anonce)
    };
    let mut data = Vec::new();
    data.extend_from_slice(mac_lo);
    data.extend_from_slice(mac_hi);
    data.extend_from_slice(nonce_lo);
    data.extend_from_slice(nonce_hi);
    let ptk = prf_sha1(pmk, PRF_LABEL, &data, 48);
    Ok(Ptk {
        kck: ptk[0..16].to_vec(),
        kek: ptk[16..32].to_vec(),
        tk: ptk[32..48].to_vec(),
        ptk,
    })
}

fn pn_bytes(pn: &[u8]) -> Result<[u8; 6], String> {
    let raw = pn;
    if raw.len() == 6 {
        let mut out = [0u8; 6];
        out.copy_from_slice(raw);
        return Ok(out);
    }
    if (1..=5).contains(&raw.len()) {
        let mut out = [0u8; 6];
        out[6 - raw.len()..].copy_from_slice(raw);
        return Ok(out);
    }
    Err("PN must be 6 bytes or an int".to_string())
}

fn ccm_check(key: &[u8], nonce: &[u8], tag_len: usize) -> Result<usize, String> {
    if !matches!(key.len(), 16 | 24 | 32) {
        return Err("AES key must be 16, 24 or 32 bytes".to_string());
    }
    if !(7..=13).contains(&nonce.len()) {
        return Err("CCM nonce must be 7..13 bytes".to_string());
    }
    if !matches!(tag_len, 4 | 6 | 8 | 10 | 12 | 14 | 16) {
        return Err("CCM tag length must be 4..16 and even".to_string());
    }
    Ok(15 - nonce.len())
}

fn be_padded(value: u64, length: usize) -> Vec<u8> {
    let raw = value.to_be_bytes();
    let mut out = vec![0u8; length];
    let take = length.min(8);
    out[length - take..].copy_from_slice(&raw[8 - take..]);
    out
}

fn ccm_b0(nonce: &[u8], aad_len: usize, msg_len: usize, tag_len: usize) -> Vec<u8> {
    let length_field = 15 - nonce.len();
    let mut flags = (((tag_len - 2) / 2) << 3) as u8 | (length_field as u8 - 1);
    if aad_len > 0 {
        flags |= 0x40;
    }
    let mut out = vec![flags];
    out.extend_from_slice(nonce);
    out.extend_from_slice(&be_padded(msg_len as u64, length_field));
    out
}

fn ccm_xor_block(state: &[u8], block: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 16];
    out[..state.len().min(16)].copy_from_slice(&state[..state.len().min(16)]);
    for (index, &byte) in block.iter().enumerate().take(16) {
        out[index] ^= byte;
    }
    out
}

fn ccm_cbc_mac(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    tag_len: usize,
) -> Result<Vec<u8>, String> {
    let b0 = ccm_b0(nonce, aad.len(), plaintext.len(), tag_len);
    let mut state = crypto::aes_encrypt_block(&b0, key)?;
    if !aad.is_empty() {
        let size = aad.len();
        let mut encoded: Vec<u8> = Vec::new();
        if size < 0xFF00 {
            encoded.extend_from_slice(&(size as u16).to_be_bytes());
        } else if (size as u64) < (1u64 << 32) {
            encoded.extend_from_slice(&[0xff, 0xfe]);
            encoded.extend_from_slice(&(size as u32).to_be_bytes());
        } else {
            encoded.extend_from_slice(&[0xff, 0xff]);
            encoded.extend_from_slice(&(size as u64).to_be_bytes());
        }
        encoded.extend_from_slice(aad);
        for chunk in encoded.chunks(16) {
            let block = ccm_xor_block(&state, chunk);
            state = crypto::aes_encrypt_block(&block, key)?;
        }
    }
    for chunk in plaintext.chunks(16) {
        let block = ccm_xor_block(&state, chunk);
        state = crypto::aes_encrypt_block(&block, key)?;
    }
    state.truncate(tag_len);
    Ok(state)
}

pub fn ccm_mac(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    tag_len: usize,
) -> Result<Vec<u8>, String> {
    let length_field = ccm_check(key, nonce, tag_len)?;
    let raw = ccm_cbc_mac(key, nonce, aad, plaintext, tag_len)?;
    let mut s0_input = vec![(length_field - 1) as u8];
    s0_input.extend_from_slice(nonce);
    s0_input.extend(std::iter::repeat(0u8).take(length_field));
    let s0 = crypto::aes_encrypt_block(&s0_input, key)?;
    Ok(raw
        .iter()
        .zip(s0.iter())
        .take(tag_len)
        .map(|(a, b)| a ^ b)
        .collect())
}

fn ccm_ctr_crypt(key: &[u8], nonce: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let length_field = 15 - nonce.len();
    let mut prefix = vec![(length_field - 1) as u8];
    prefix.extend_from_slice(nonce);
    let mut output = Vec::with_capacity(data.len());
    for (block_index, chunk) in data.chunks(16).enumerate() {
        let mut counter = prefix.clone();
        counter.extend_from_slice(&be_padded((block_index + 1) as u64, length_field));
        let stream = crypto::aes_encrypt_block(&counter, key)?;
        for (index, &byte) in chunk.iter().enumerate() {
            output.push(byte ^ stream[index]);
        }
    }
    Ok(output)
}

pub fn ccm_encrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    tag_len: usize,
) -> Result<Vec<u8>, String> {
    ccm_check(key, nonce, tag_len)?;
    let mut ciphertext = ccm_ctr_crypt(key, nonce, plaintext)?;
    let tag = ccm_mac(key, nonce, aad, plaintext, tag_len)?;
    ciphertext.extend_from_slice(&tag);
    Ok(ciphertext)
}

pub fn ccm_decrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext_with_tag: &[u8],
    tag_len: usize,
) -> Result<(Vec<u8>, bool), String> {
    ccm_check(key, nonce, tag_len)?;
    if ciphertext_with_tag.len() < tag_len {
        return Ok((Vec::new(), false));
    }
    let (ciphertext, tag) = ciphertext_with_tag.split_at(ciphertext_with_tag.len() - tag_len);
    let plaintext = ccm_ctr_crypt(key, nonce, ciphertext)?;
    let expected = ccm_mac(key, nonce, aad, &plaintext, tag_len)?;
    let valid = expected.len() == tag.len()
        && expected
            .iter()
            .zip(tag.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
    Ok((plaintext, valid))
}

// ---------------------------------------------------------------------------
// 802.11 / CCMP frame helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct Dot11Header {
    pub header_len: usize,
    pub fc: u16,
    pub version: u16,
    pub frame_type: u16,
    pub subtype: u16,
    pub protected: bool,
    pub to_ds: bool,
    pub from_ds: bool,
    pub retry: bool,
    pub order: bool,
    pub a1: String,
    pub a2: String,
    pub a3: String,
    pub a4: String,
    pub has_addr4: bool,
    pub qos: bool,
    pub qos_value: u16,
    pub priority: u8,
    pub sequence: u16,
}

pub fn parse_dot11_header(frame: &[u8]) -> Option<Dot11Header> {
    if frame.len() < 2 {
        return None;
    }
    let fc = frame[0] as u16 | ((frame[1] as u16) << 8);
    let version = fc & 0x0003;
    let frame_type = (fc >> 2) & 0x03;
    let subtype = (fc >> 4) & 0x0F;
    let to_ds = fc & 0x0100 != 0;
    let from_ds = fc & 0x0200 != 0;
    let retry = fc & 0x0800 != 0;
    let protected = fc & 0x4000 != 0;
    let order = fc & 0x8000 != 0;
    let has_addr4 = to_ds && from_ds && frame_type == 2;
    let qos = frame_type == 2 && (subtype & 0x08) != 0;
    let mut header_len = 24 + if has_addr4 { 6 } else { 0 } + if qos { 2 } else { 0 };
    if order && qos {
        header_len += 4;
    }
    if frame.len() < header_len {
        return None;
    }
    let a1 = mac_colon(&hex::encode(&frame[4..10]));
    let a2 = mac_colon(&hex::encode(&frame[10..16]));
    let a3 = mac_colon(&hex::encode(&frame[16..22]));
    let a4 = if has_addr4 {
        mac_colon(&hex::encode(&frame[24..30]))
    } else {
        String::new()
    };
    let sequence = frame[22] as u16 | ((frame[23] as u16) << 8);
    let qos_off = 24 + if has_addr4 { 6 } else { 0 };
    let qos_value = if qos {
        frame[qos_off] as u16 | ((frame[qos_off + 1] as u16) << 8)
    } else {
        0
    };
    let priority = if qos { (qos_value & 0x0F) as u8 } else { 0 };
    Some(Dot11Header {
        header_len,
        fc,
        version,
        frame_type,
        subtype,
        protected,
        to_ds,
        from_ds,
        retry,
        order,
        a1,
        a2,
        a3,
        a4,
        has_addr4,
        qos,
        qos_value,
        priority,
        sequence,
    })
}

pub fn ccmp_nonce(a2: &[u8], pn: &[u8], priority: u8) -> Result<Vec<u8>, String> {
    if a2.len() != 6 {
        return Err("A2 must be 6 bytes".to_string());
    }
    let pn6 = pn_bytes(pn)?;
    let mut out = vec![priority];
    out.extend_from_slice(a2);
    out.extend_from_slice(&pn6);
    Ok(out)
}

fn ccmp_header(pn: &[u8], key_id: u8) -> Result<Vec<u8>, String> {
    let p = pn_bytes(pn)?;
    let key_id_byte = 0x20 | ((key_id & 0x03) << 6);
    Ok(vec![p[5], p[4], 0x00, key_id_byte, p[3], p[2], p[1], p[0]])
}

pub fn ccmp_aad(
    header: &[u8],
    header_len: usize,
    pn: &[u8],
    key_id: u8,
) -> Result<Vec<u8>, String> {
    let end = header_len.min(header.len());
    let mut raw = header[..end].to_vec();
    if raw.len() < 2 {
        return Err("header is too short".to_string());
    }
    let fc = (raw[0] as u16 | ((raw[1] as u16) << 8) | 0x4000) & !0x0800;
    raw[0] = (fc & 0xFF) as u8;
    raw[1] = (fc >> 8) as u8;
    raw.extend_from_slice(&ccmp_header(pn, key_id)?);
    Ok(raw)
}

#[derive(Debug, Clone, Default)]
pub struct CcmpDecrypted {
    pub plaintext: Vec<u8>,
    pub pn: u64,
    pub pn_bytes: String,
    pub key_id: u8,
    pub a1: String,
    pub a2: String,
    pub a3: String,
    pub tag_valid: bool,
    pub header_len: usize,
    pub priority: u8,
}

pub fn ccmp_decrypt_frame(tk: &[u8], frame: &[u8]) -> Option<CcmpDecrypted> {
    let info = parse_dot11_header(frame)?;
    if !info.protected || info.frame_type != 2 {
        return None;
    }
    let header_len = info.header_len;
    if frame.len() < header_len + CCMP_HEADER_LEN + CCMP_MIC_LEN {
        return None;
    }
    let ccmp_hdr = &frame[header_len..header_len + CCMP_HEADER_LEN];
    let key_id = (ccmp_hdr[3] >> 6) & 0x03;
    let packet_number = [
        ccmp_hdr[7], ccmp_hdr[6], ccmp_hdr[5], ccmp_hdr[4], ccmp_hdr[1], ccmp_hdr[0],
    ];
    let address2 = &frame[10..16];
    let nonce = ccmp_nonce(address2, &packet_number, info.priority).ok()?;
    let aad = ccmp_aad(&frame[..header_len], header_len, &packet_number, key_id).ok()?;
    let (plaintext, valid) = ccm_decrypt(
        tk,
        &nonce,
        &aad,
        &frame[header_len + CCMP_HEADER_LEN..],
        CCMP_MIC_LEN,
    )
    .ok()?;
    Some(CcmpDecrypted {
        plaintext,
        pn: u64::from_be_bytes([0, 0, packet_number[0], packet_number[1], packet_number[2], packet_number[3], packet_number[4], packet_number[5]]),
        pn_bytes: hex::encode(packet_number),
        key_id,
        a1: info.a1,
        a2: info.a2,
        a3: info.a3,
        tag_valid: valid,
        header_len,
        priority: info.priority,
    })
}

pub fn ccmp_encrypt_frame(
    tk: &[u8],
    frame_with_plaintext: &[u8],
    pn: &[u8],
    key_id: u8,
) -> Result<Vec<u8>, String> {
    let info = parse_dot11_header(frame_with_plaintext)
        .ok_or_else(|| "frame must be 802.11 data with a full MAC header".to_string())?;
    if info.frame_type != 2 {
        return Err("frame must be 802.11 data with a full MAC header".to_string());
    }
    let header_len = info.header_len;
    let mut header = frame_with_plaintext[..header_len].to_vec();
    let fc = (header[0] as u16 | ((header[1] as u16) << 8)) | 0x4000;
    header[0] = (fc & 0xFF) as u8;
    header[1] = (fc >> 8) as u8;
    let pn6 = pn_bytes(pn)?;
    let nonce = ccmp_nonce(&header[10..16], &pn6, info.priority)?;
    let aad = ccmp_aad(&header, header_len, &pn6, key_id)?;
    let ciphertext = ccm_encrypt(tk, &nonce, &aad, &frame_with_plaintext[header_len..], CCMP_MIC_LEN)?;
    let mut out = header;
    out.extend_from_slice(&ccmp_header(&pn6, key_id)?);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn to_ethernet(plaintext: &[u8], a1: &str, a2: &str) -> Option<Vec<u8>> {
    if plaintext.len() < 8 || &plaintext[0..3] != LLC_SNAP_PREFIX {
        return None;
    }
    let dst = hex::decode(normalize_mac(a1)).ok()?;
    let src = hex::decode(normalize_mac(a2)).ok()?;
    if dst.len() != 6 || src.len() != 6 {
        return None;
    }
    let mut out = Vec::with_capacity(14 + plaintext.len() - 8);
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src);
    out.extend_from_slice(&plaintext[6..8]);
    out.extend_from_slice(&plaintext[8..]);
    Some(out)
}

fn strip_radiotap(frame: &[u8]) -> &[u8] {
    if frame.len() >= 8 && frame[0] == 0 && frame[1] == 0 {
        let length = frame[2] as usize | ((frame[3] as usize) << 8);
        if length >= 8 && length <= frame.len().saturating_sub(2) {
            return &frame[length..];
        }
    }
    frame
}

#[derive(Debug, Clone, Default)]
pub struct DecryptedFrame {
    pub frame: String,
    pub time: f64,
    pub plaintext: Vec<u8>,
    pub ethernet: Option<Vec<u8>>,
    pub a1: String,
    pub a2: String,
    pub a3: String,
    pub pn: u64,
    pub key_id: u8,
    pub tag_valid: bool,
    pub header_len: usize,
}

pub fn decrypt_frames(tk: &[u8], rows: &[Vec<String>]) -> Vec<DecryptedFrame> {
    let mut results = Vec::new();
    for row in rows {
        if row.len() < 3 {
            continue;
        }
        let number = row[0].clone();
        let raw_hex = row[1].clone();
        let timestamp = row[2].clone();
        let raw = hex_to_bytes(&raw_hex);
        let frame = strip_radiotap(&raw);
        if frame.is_empty() {
            continue;
        }
        let Some(info) = parse_dot11_header(frame) else {
            continue;
        };
        if !info.protected || info.frame_type != 2 {
            continue;
        }
        let Some(decrypted) = ccmp_decrypt_frame(tk, frame) else {
            continue;
        };
        results.push(DecryptedFrame {
            frame: number,
            time: float_value(&timestamp),
            plaintext: decrypted.plaintext.clone(),
            ethernet: to_ethernet(&decrypted.plaintext, &decrypted.a1, &decrypted.a2),
            a1: decrypted.a1,
            a2: decrypted.a2,
            a3: decrypted.a3,
            pn: decrypted.pn,
            key_id: decrypted.key_id,
            tag_valid: decrypted.tag_valid,
            header_len: decrypted.header_len,
        });
    }
    results
}

// ---------------------------------------------------------------------------
// Minimal classic-pcap reader/writer
// ---------------------------------------------------------------------------

pub const PCAP_MAGIC_LE: u32 = 0xA1B2C3D4;
pub const PCAP_MAGIC_BE: u32 = 0xD4C3B2A1;
pub const PCAP_MAGIC_NS_LE: u32 = 0xA1B23C4D;
pub const PCAP_MAGIC_NS_BE: u32 = 0x4D3CB2A1;
pub const LINKTYPE_ETHERNET: u32 = 1;

pub fn read_pcap(path: &Path) -> Result<(Vec<(f64, Vec<u8>)>, u32), String> {
    let data = fs::read(path).map_err(|err| err.to_string())?;
    if data.len() < 24 {
        return Err("pcap header truncated".to_string());
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let (big_endian, nano) = if magic == PCAP_MAGIC_LE || magic == PCAP_MAGIC_NS_LE {
        (false, magic == PCAP_MAGIC_NS_LE)
    } else if magic == PCAP_MAGIC_BE || magic == PCAP_MAGIC_NS_BE {
        (true, magic == PCAP_MAGIC_NS_BE)
    } else {
        return Err(format!("unsupported pcap magic 0x{magic:08x}"));
    };
    let read_u32 = |offset: usize| -> u32 {
        let bytes = [data[offset], data[offset + 1], data[offset + 2], data[offset + 3]];
        if big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    };
    let mut linktype = read_u32(20);
    if linktype & 0xFFFF0000 != 0 {
        linktype &= 0xFFFF;
    }
    let mut packets = Vec::new();
    let mut offset = 24usize;
    while offset + 16 <= data.len() {
        let seconds = read_u32(offset);
        let fraction = read_u32(offset + 4);
        let captured = read_u32(offset + 8);
        offset += 16;
        let captured = captured as usize;
        if captured > data.len() - offset || captured > 16 * 1024 * 1024 {
            break;
        }
        let timestamp = seconds as f64
            + fraction as f64 / if nano { 1_000_000_000.0 } else { 1_000_000.0 };
        packets.push((timestamp, data[offset..offset + captured].to_vec()));
        offset += captured;
    }
    Ok((packets, linktype))
}

pub fn write_pcap(
    path: &Path,
    packets: &[(f64, Vec<u8>)],
    linktype: u32,
) -> std::io::Result<PathBuf> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut out = Vec::new();
    out.extend_from_slice(&PCAP_MAGIC_LE.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65_535u32.to_le_bytes());
    out.extend_from_slice(&linktype.to_le_bytes());
    for (timestamp, payload) in packets {
        let stamp = *timestamp;
        let seconds = stamp.trunc() as i64;
        let micros = ((stamp - seconds as f64) * 1e6).round().clamp(0.0, 999_999.0) as u32;
        out.extend_from_slice(&(seconds as u32).to_le_bytes());
        out.extend_from_slice(&micros.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
    }
    fs::write(path, out)?;
    Ok(path.to_path_buf())
}

// ---------------------------------------------------------------------------
// Feature handler
// ---------------------------------------------------------------------------

fn row_values(row: &[String]) -> HashMap<String, String> {
    let mut values = HashMap::new();
    for (index, field) in FIELDS.iter().enumerate() {
        let value = row.get(index).cloned().unwrap_or_default();
        let value = if *field == "wlan.ssid" {
            ssid_text(&value)
        } else {
            value
        };
        values.insert((*field).to_string(), value);
    }
    values
}

fn psk_bytes(value: &str) -> Option<Vec<u8>> {
    let text = value.trim();
    if text.len() == 64 && text.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return hex::decode(text).ok();
    }
    None
}

fn ssid_lookup(ssid_by_bssid: &[(String, String)], bssid: &str) -> String {
    ssid_by_bssid
        .iter()
        .find(|(key, _)| key == bssid)
        .map(|(_, value)| value.clone())
        .unwrap_or_default()
}

fn ssid_setdefault(ssid_by_bssid: &mut Vec<(String, String)>, bssid: &str, ssid: &str) {
    if bssid.is_empty() || ssid.is_empty() {
        return;
    }
    if !ssid_by_bssid.iter().any(|(key, _)| key == bssid) {
        ssid_by_bssid.push((bssid.to_string(), ssid.to_string()));
    }
}

fn decrypted_feedback(ctx: &mut FeatureContext, path: &Path) {
    let Some(tshark) = ctx.tshark.clone() else {
        return;
    };
    let path_text = path.to_string_lossy().to_string();
    if tshark.protocol_prefilter {
        if let Some(missing) =
            tshark.filter_missing_protocols(&path_text, "http or dns", Some(&ctx.cancel))
        {
            if !missing.is_empty() {
                ctx.report(
                    &format!("抓包中未出现 {} 协议，跳过", protocol_label(&missing)),
                    "info",
                );
                return;
            }
        }
    }
    let fields: Vec<String> = [
        "frame.number",
        "http.request.method",
        "http.host",
        "http.request.uri",
        "http.response.code",
        "http.authorization",
        "dns.qry.name",
    ]
    .iter()
    .map(|item| item.to_string())
    .collect();
    let rows = tshark.fields(
        &path_text,
        &fields,
        "http or dns",
        None,
        Some(&ctx.cancel),
        false,
    );
    let rows: Vec<Vec<String>> = rows.into_iter().take(5000).collect();
    let http_rows: Vec<Vec<String>> = rows
        .iter()
        .filter(|row| row.len() > 1 && !row[1].is_empty())
        .cloned()
        .collect();
    let dns_rows: Vec<Vec<String>> = rows
        .iter()
        .filter(|row| row.len() > 6 && !row[6].is_empty())
        .cloned()
        .collect();
    if !http_rows.is_empty() {
        ctx.report(
            &format!("解密后 HTTP 请求 {} 条", http_rows.len()),
            "good",
        );
    }
    let mut seen_hosts: Vec<String> = Vec::new();
    for raw in http_rows.iter().take(200) {
        let mut row = raw.clone();
        row.resize(7, String::new());
        let (frame, method, host, uri, code, auth) = (
            row[0].clone(),
            row[1].clone(),
            row[2].clone(),
            row[3].clone(),
            row[4].clone(),
            row[5].clone(),
        );
        ctx.report(
            &format!("[解密:{frame}] {method} {host}{uri} -> {code}"),
            "info",
        );
        if !host.is_empty() && !seen_hosts.contains(&host) {
            seen_hosts.push(host.clone());
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("host".to_string(), host.clone());
            extra.insert("decrypted".to_string(), "True".to_string());
            ctx.add_finding(
                "http",
                &format!("解密后访问 {host}"),
                &frame,
                &format!("{method} {uri}"),
                "info",
                Some(extra),
            );
        }
        if !auth.is_empty() {
            ctx.report(&format!("[解密:{frame}] Authorization: {auth}"), "good");
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".to_string(), "http".to_string());
            extra.insert("secret".to_string(), auth.clone());
            extra.insert("host".to_string(), host.clone());
            extra.insert("decrypted".to_string(), "True".to_string());
            ctx.add_finding(
                "credential",
                "解密后 HTTP 认证头",
                &frame,
                &auth,
                "good",
                Some(extra),
            );
        }
    }
    if !dns_rows.is_empty() {
        let mut names: Vec<String> = Vec::new();
        for row in &dns_rows {
            let name = row[6].clone();
            if !names.contains(&name) {
                names.push(name);
            }
        }
        let shown: Vec<String> = names.iter().take(30).cloned().collect();
        ctx.report(
            &format!("解密后 DNS 域名: {}", shown.join(", ")),
            "info",
        );
        for name in names.iter().take(50) {
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("decrypted".to_string(), "True".to_string());
            ctx.add_finding(
                "dns",
                name,
                "",
                "WPA 解密后 DNS 查询",
                "info",
                Some(extra),
            );
        }
    }
}

fn psk_decrypt(
    ctx: &mut FeatureContext,
    groups: &HandshakeGroups,
    ssid_by_bssid: &[(String, String)],
) {
    let psk = ctx
        .param_str("wifi_psk")
        .unwrap_or_default()
        .trim()
        .to_string();
    if psk.is_empty() {
        return;
    }
    let tshark = ctx.tshark.as_ref().map(|item| item.path.clone()).unwrap_or_default();
    if tshark.is_empty() {
        ctx.report("需要 tshark 才能解密 WPA 数据帧", "warn");
        return;
    }
    let fixed_pmk = psk_bytes(&psk);
    let outdir = ctx.output_dir.clone();
    let pcap = ctx.pcap.clone();
    let cancel = ctx.cancel.clone();
    let mut decrypted_files: Vec<PathBuf> = Vec::new();
    let mut total = 0usize;
    let mut valid = 0usize;
    for ((bssid, station), group) in groups {
        if ctx.check_cancel().is_err() {
            return;
        }
        let Some((m1, m2)) = usable_pair(group) else {
            continue;
        };
        let ssid = ssid_lookup(ssid_by_bssid, bssid);
        if ssid.is_empty() {
            ctx.report(
                &format!("{}: 缺少 SSID，无法派生 PMK", mac_colon(bssid)),
                "warn",
            );
            continue;
        }
        let pmk = fixed_pmk
            .clone()
            .unwrap_or_else(|| derive_pmk(&psk, &ssid));
        let ptk = match derive_ptk(&pmk, &m1.nonce, &m2.nonce, bssid, station) {
            Ok(ptk) => ptk,
            Err(err) => {
                ctx.report(&format!("PTK 派生失败: {err}"), "warn");
                continue;
            }
        };
        let label_raw = format!("{}_{}", mac_colon(bssid), mac_colon(station));
        let label = Regex::new(r"[^A-Za-z0-9_.-]+")
            .unwrap()
            .replace_all(&label_raw, "_")
            .to_string();
        let temp = outdir.join(format!("wifi_ccmp_{label}.pcap"));
        let display = if !station.is_empty() {
            format!(
                "wlan.fc.type == 2 && wlan.fc.protected == 1 && (wlan.bssid == {} && (wlan.ta == {} || wlan.ra == {} || wlan.sa == {} || wlan.da == {}))",
                mac_colon(bssid),
                mac_colon(station),
                mac_colon(station),
                mac_colon(station),
                mac_colon(station)
            )
        } else {
            "wlan.fc.type == 2 && wlan.fc.protected == 1".to_string()
        };
        let cmd = vec![
            tshark.clone(),
            "-r".to_string(),
            pcap.clone(),
            "-Y".to_string(),
            display,
            "-F".to_string(),
            "pcap".to_string(),
            "-w".to_string(),
            temp.to_string_lossy().to_string(),
        ];
        let (code, out) = fnet_core::tshark::run(&cmd, 600, None, Some(&cancel), false, None);
        if code != 0 || !temp.is_file() {
            ctx.report(
                &format!("提取加密数据帧失败: {}", tail_chars(&out, 300)),
                "warn",
            );
            continue;
        }
        let read_result = read_pcap(&temp);
        let _ = fs::remove_file(&temp);
        let (packets, linktype) = match read_result {
            Ok(value) => value,
            Err(err) => {
                ctx.report(&format!("读取临时 pcap 失败: {err}"), "warn");
                continue;
            }
        };
        if linktype != 105 && linktype != 127 {
            ctx.report(
                &format!("暂不支持链路类型 {linktype} 的 802.11 解密"),
                "warn",
            );
            continue;
        }
        let rows: Vec<Vec<String>> = packets
            .iter()
            .enumerate()
            .map(|(index, (ts, raw))| {
                vec![
                    (index + 1).to_string(),
                    hex::encode(raw),
                    ts.to_string(),
                ]
            })
            .collect();
        let frames = decrypt_frames(&ptk.tk, &rows);
        let ethernet: Vec<(f64, Vec<u8>)> = frames
            .iter()
            .filter_map(|item| {
                item.ethernet
                    .as_ref()
                    .map(|eth| (item.time, eth.clone()))
            })
            .collect();
        total += frames.len();
        let good = frames.iter().filter(|item| item.tag_valid).count();
        valid += good;
        if ethernet.is_empty() {
            ctx.report(&format!("{label}: 未解出可用的以太网帧"), "warn");
            continue;
        }
        let target = outdir.join(format!("wifi_decrypted_{label}.pcap"));
        if let Err(err) = write_pcap(&target, &ethernet, LINKTYPE_ETHERNET) {
            ctx.report(&format!("写入解密 pcap 失败: {err}"), "warn");
            continue;
        }
        let target_name = target
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        decrypted_files.push(target);
        ctx.report(
            &format!(
                "{label}: 解密 {} 帧（MIC 校验通过 {good}），已写入 {target_name}",
                ethernet.len()
            ),
            "good",
        );
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("bssid".to_string(), bssid.clone());
        extra.insert("station".to_string(), station.clone());
        extra.insert("frames".to_string(), ethernet.len().to_string());
        extra.insert("mic_ok".to_string(), good.to_string());
        ctx.add_finding(
            "protocol",
            &format!("WPA 解密 {label}"),
            "",
            &format!("解密 {} 帧，MIC 通过 {good}", ethernet.len()),
            "good",
            Some(extra),
        );
    }
    if decrypted_files.is_empty() {
        if !groups.is_empty() {
            ctx.report("没有可解密的完整 M1/M2 握手（需要 PSK 与 SSID）", "warn");
        }
        return;
    }
    ctx.report(
        &format!(
            "WPA 解密完成: {total} 帧，MIC 通过 {valid} 帧，输出 {} 个 pcap",
            decrypted_files.len()
        ),
        "good",
    );
    for path in decrypted_files.iter().take(10) {
        decrypted_feedback(ctx, path);
    }
}

fn tail_chars(text: &str, limit: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= limit {
        text.to_string()
    } else {
        chars[chars.len() - limit..].iter().collect()
    }
}

pub fn crack(ctx: &mut FeatureContext) {
    let field_list: Vec<String> = FIELDS.iter().map(|item| item.to_string()).collect();
    let rows = tshark_rows(ctx, &field_list, FILTER, 20_000, None);
    if rows.is_empty() {
        ctx.report("没有发现 WPA/WPA2 握手或 beacon 帧", "warn");
        return;
    }
    let table_fields: Vec<String> = FIELDS.iter().take(5).map(|item| item.to_string()).collect();
    table(ctx, "无线握手/Beacon", &table_fields, &rows, 80, 160);

    let mut bssids: Vec<String> = Vec::new();
    let mut ssids: Vec<String> = Vec::new();
    let mut ssid_by_bssid: Vec<(String, String)> = Vec::new();
    let mut messages: Vec<EapolMessage> = Vec::new();
    let mut sae_frames = 0usize;
    let mut sae_suites: Vec<i64> = Vec::new();
    let mut beacons = 0usize;

    for (index, row) in rows.iter().enumerate() {
        if index % 200 == 0 && ctx.check_cancel().is_err() {
            return;
        }
        let values = row_values(row);
        let bssid = normalize_mac(value_of(&values, "wlan.bssid"));
        let ssid_value = value_of(&values, "wlan.ssid").to_string();
        if !ssid_value.is_empty() && !bssid.is_empty() {
            ssid_setdefault(&mut ssid_by_bssid, &bssid, &ssid_value);
        }
        if !bssid.is_empty() && !bssids.contains(&bssid) {
            bssids.push(bssid.clone());
        }
        if !ssid_value.is_empty() && !ssids.contains(&ssid_value) {
            ssids.push(ssid_value.clone());
        }
        let type_subtype = value_of(&values, "wlan.fc.type_subtype").to_lowercase();
        if matches!(type_subtype.as_str(), "8" | "0x0008" | "0x08") {
            beacons += 1;
            let mut akm_value = value_of(&values, "wlan.rsn.akms.type").to_string();
            if akm_value.is_empty() {
                akm_value = value_of(&values, "wlan.rsn.akms.list").to_string();
            }
            if akm_value.is_empty() {
                akm_value = value_of(&values, "wlan.rsn.akms").to_string();
            }
            for suite in sae_akms(&akm_value) {
                if !sae_suites.contains(&suite) {
                    sae_suites.push(suite);
                }
            }
        }
        let auth_alg = value_of(&values, "wlan.fixed.auth.alg").to_string();
        if !auth_alg.is_empty() {
            let number = auth_alg.trim().parse::<i64>().unwrap_or(-1);
            if number == 3 || number == 768 || (number & 0xFF00) == 0x0300 {
                sae_frames += 1;
            }
        }
        let Some(mut message) = eapol_from_values(&values, 0) else {
            continue;
        };
        if message.ssid.is_empty() {
            message.ssid = ssid_lookup(&ssid_by_bssid, &message.bssid);
        }
        if !message.bssid.is_empty() && !message.ssid.is_empty() {
            ssid_setdefault(&mut ssid_by_bssid, &message.bssid, &message.ssid);
        }
        messages.push(message);
    }
    for (bssid, ssid) in ssid_by_bssid.clone() {
        for message in messages.iter_mut() {
            if message.bssid == bssid && message.ssid.is_empty() {
                message.ssid = ssid.clone();
            }
        }
    }
    ctx.report(
        &format!(
            "SSID: {}",
            if ssids.is_empty() {
                "(隐藏)".to_string()
            } else {
                ssids.join(", ")
            }
        ),
        "info",
    );
    let bssid_text: Vec<String> = bssids.iter().map(|item| mac_colon(item)).collect();
    ctx.report(&format!("BSSID: {}", bssid_text.join(", ")), "info");
    if beacons > 0 {
        ctx.report(&format!("Beacon/Beacon-like 帧 {beacons} 条"), "info");
    }
    let eapol_count = messages.len();
    if eapol_count > 0 {
        ctx.report(&format!("EAPOL-Key 报文 {eapol_count} 条"), "good");
    }
    let groups = handshake_groups(&messages);
    let mut crackable = 0usize;
    let mut summary_lines: Vec<String> = vec!["BSSID\tSTA\t消息\t状态\t可用哈希".to_string()];
    for ((bssid, station), group) in &groups {
        let mut numbers: Vec<i64> = group.iter().map(|message| message.message).collect();
        numbers.sort_unstable();
        numbers.dedup();
        let state = handshake_state(numbers.clone());
        let hash_line = eapol_hash(group, &ssid_lookup(&ssid_by_bssid, bssid));
        let level = if !hash_line.is_empty() {
            "good"
        } else if state.starts_with("完整") || state.starts_with("握手可用") {
            "good"
        } else {
            "warn"
        };
        if !hash_line.is_empty() {
            crackable += 1;
        }
        let label = format!("{} / {}", mac_colon(bssid), mac_colon(station));
        ctx.report(
            &format!(
                "  {label}: {state}{}",
                if hash_line.is_empty() {
                    ""
                } else {
                    "，已生成 22000 哈希"
                }
            ),
            level,
        );
        summary_lines.push(format!(
            "{}\t{}\t{}\t{}\t{}",
            mac_colon(bssid),
            mac_colon(station),
            numbers
                .iter()
                .map(|number| format!("M{number}"))
                .collect::<Vec<_>>()
                .join(","),
            state,
            if hash_line.is_empty() { "否" } else { "是" }
        ));
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("bssid".to_string(), bssid.clone());
        extra.insert("station".to_string(), station.clone());
        let detail = format!(
            "EAPOL 消息 {}{}",
            numbers
                .iter()
                .map(|number| number.to_string())
                .collect::<Vec<_>>()
                .join(","),
            if hash_line.is_empty() {
                String::new()
            } else {
                format!("\n22000: {hash_line}")
            }
        );
        ctx.add_finding(
            "protocol",
            &format!("WPA 握手 {label}: {state}"),
            "",
            &detail,
            level,
            Some(extra),
        );
    }

    let pmkids = pmkid_entries(&messages);
    let mut pmkid_lines: Vec<String> = Vec::new();
    for (pmkid, bssid, station, ssid) in &pmkids {
        let line = pmkid_hash(pmkid, bssid, station, ssid);
        if line.is_empty() {
            ctx.report(
                &format!("PMKID {pmkid} 缺少 AP/STA MAC，无法生成 22000 哈希"),
                "warn",
            );
            continue;
        }
        pmkid_lines.push(line.clone());
        ctx.report(
            &format!(
                "  PMKID {pmkid}  SSID {}  AP {}",
                if ssid.is_empty() { "(隐藏)" } else { ssid },
                mac_colon(bssid)
            ),
            "good",
        );
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("protocol".to_string(), "wifi".to_string());
        extra.insert("hash".to_string(), line.clone());
        extra.insert("mode".to_string(), "22000".to_string());
        let summary = format!(
            "WPA PMKID {} {}",
            if bssid.is_empty() { "-" } else { bssid },
            ssid
        )
        .trim()
        .to_string();
        ctx.add_finding("hash", &summary, "", &line, "good", Some(extra));
    }
    if !pmkids.is_empty() {
        ctx.report(
            &format!("检测到 {} 个可用 PMKID（已去重）", pmkid_lines.len()),
            "good",
        );
        let _ = ctx.write_output_text(
            "wifi_pmkid.hc22000",
            &format!("{}\n", pmkid_lines.join("\n")),
        );
    }

    let mut eapol_lines: Vec<String> = Vec::new();
    let mut seen_eapol: Vec<String> = Vec::new();
    for (_, group) in &groups {
        let first = &group[0];
        let bssid = handshake_key(&first.bssid, &first.station).0;
        let line = eapol_hash(group, &ssid_lookup(&ssid_by_bssid, &bssid));
        if !line.is_empty() && !seen_eapol.contains(&line) {
            seen_eapol.push(line.clone());
            eapol_lines.push(line);
        }
    }
    if !eapol_lines.is_empty() {
        let _ = ctx.write_output_text(
            "wifi_handshake.hc22000",
            &format!("{}\n", eapol_lines.join("\n")),
        );
        ctx.report(
            &format!("已从 {} 组 M1/M2 握手重建 22000 EAPOL 哈希", eapol_lines.len()),
            "good",
        );
    }

    psk_decrypt(ctx, &groups, &ssid_by_bssid);

    if sae_frames > 0 || !sae_suites.is_empty() {
        let mut suites_sorted = sae_suites.clone();
        suites_sorted.sort_unstable();
        let mut detail = sae_path(&suites_sorted);
        if detail.is_empty() {
            detail = "检测到 SAE 认证帧，但没有解析到 AKM 套件".to_string();
        }
        if sae_frames > 0 {
            detail = format!("SAE Authentication 帧 {sae_frames} 条。{detail}");
        }
        ctx.report(&detail, "warn");
        let mut extra = std::collections::BTreeMap::new();
        extra.insert(
            "akm".to_string(),
            suites_sorted
                .iter()
                .map(|number| number.to_string())
                .collect::<Vec<_>>()
                .join(","),
        );
        ctx.add_finding(
            "protocol",
            "WPA3/SAE 认证",
            "",
            &detail,
            "warn",
            Some(extra),
        );
    }

    summary_lines.push(String::new());
    summary_lines.push(format!("PMKID 数量: {}", pmkid_lines.len()));
    summary_lines.push(format!("可破解 EAPOL 握手: {crackable}"));
    if !sae_suites.is_empty() {
        let mut suites_sorted = sae_suites.clone();
        suites_sorted.sort_unstable();
        summary_lines.push(format!(
            "AKM: {}",
            suites_sorted
                .iter()
                .map(|number| akm_name(*number))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let _ = ctx.write_output_text("wifi_summary.txt", &format!("{}\n", summary_lines.join("\n")));

    if eapol_count == 0 && pmkids.is_empty() {
        ctx.report(
            "只有 Beacon/认证帧，未捕获到 EAPOL 握手或 PMKID，无法离线破解",
            "warn",
        );
        ctx.set_progress(100);
        return;
    }

    let default_list = fnet_core::paths::wordlist_dir().join("wifi_top2000.txt");
    let configured: String = if let Some(value) = ctx
        .params
        .get("wordlist")
        .filter(|value| is_truthy_value(value))
        .map(|value| match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        })
    {
        value
    } else if default_list.is_file() {
        default_list.to_string_lossy().to_string()
    } else {
        ctx.config.get("passwddir", "config", "")
    };
    let word = if configured.is_empty() {
        None
    } else {
        fnet_core::paths::wordlist(Some(&configured))
    };
    let word_text = match &word {
        Some(path) if path.is_file() => {
            ctx.report(&format!("字典: {}", path.display()), "info");
            path.to_string_lossy().to_string()
        }
        _ => {
            ctx.report(
                "找不到密码字典；hashcat 命令中的字典请自行替换",
                "warn",
            );
            if configured.is_empty() {
                "wordlist.txt".to_string()
            } else {
                configured.clone()
            }
        }
    };
    let outdir = ctx.output_dir.clone();
    let mut recipe = hcxtools_recipe(&ctx.pcap, "wifi.hc22000", "wifi.hc16800");
    recipe.push(String::new());
    recipe.push("# 本工具直接生成的哈希".to_string());
    if !pmkid_lines.is_empty() {
        recipe.push("cat wifi_pmkid.hc22000 >> wifi.hc22000".to_string());
    }
    if !eapol_lines.is_empty() {
        recipe.push("cat wifi_handshake.hc22000 >> wifi.hc22000".to_string());
    }
    recipe.push(format!(
        "hashcat -m 22000 -a 0 wifi.hc22000 {}",
        shell_quote(&word_text)
    ));
    let _ = ctx.write_output_text("wifi_hashcat.txt", &format!("{}\n", recipe.join("\n")));

    let hc22000 = outdir.join("wifi.hc22000");
    let combined: Vec<String> = pmkid_lines
        .iter()
        .chain(eapol_lines.iter())
        .cloned()
        .collect();
    if !combined.is_empty() {
        let _ = fs::write(&hc22000, format!("{}\n", combined.join("\n")));
        ctx.report(
            &format!("已生成合并 22000 哈希: {}", hc22000.display()),
            "good",
        );
    }

    let hcx = find_tool("hcxpcapngtool", "").or_else(|| find_tool("hcxpcaptool", ""));
    if let Some(hcx) = hcx {
        if eapol_count > 0 || pmkids.is_empty() {
            let tool = Path::new(&hcx)
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_default();
            let args = if tool.starts_with("hcxpcapngtool") {
                vec![
                    hcx.clone(),
                    "-o".to_string(),
                    hc22000.to_string_lossy().to_string(),
                    ctx.pcap.clone(),
                ]
            } else {
                vec![
                    hcx.clone(),
                    "-o".to_string(),
                    hc22000.to_string_lossy().to_string(),
                    "-k".to_string(),
                    outdir.join("wifi.hc16800").to_string_lossy().to_string(),
                    ctx.pcap.clone(),
                ]
            };
            let (code, _out) =
                fnet_core::tshark::run(&args, 600, None, Some(&ctx.cancel), false, None);
            if code == 0
                && hc22000.is_file()
                && fs::metadata(&hc22000).map(|meta| meta.len() > 0).unwrap_or(false)
            {
                ctx.report(
                    &format!("已用 {tool} 提取 22000 哈希: {}", hc22000.display()),
                    "good",
                );
                let text = fs::read_to_string(&hc22000).unwrap_or_default();
                for line in text.lines() {
                    if line.starts_with("WPA*") {
                        let mut extra = std::collections::BTreeMap::new();
                        extra.insert("protocol".to_string(), "wifi".to_string());
                        extra.insert("hash".to_string(), line.to_string());
                        extra.insert("mode".to_string(), "22000".to_string());
                        ctx.add_finding("hash", "WPA 22000 哈希", "", line, "good", Some(extra));
                    }
                }
            } else {
                ctx.report(
                    &format!("{tool} 未生成哈希，可手动执行 wifi_hashcat.txt 中的命令"),
                    "warn",
                );
            }
        }
    }

    let want_aircrack = ctx
        .param_str("wifi_crack")
        .unwrap_or_else(|| "0".to_string())
        .to_lowercase();
    let want_aircrack = matches!(want_aircrack.as_str(), "1" | "true" | "yes" | "on");
    let aircrack = find_tool("aircrack-ng", &ctx.config.get("aircrack", "paths", ""));
    if want_aircrack
        && aircrack.is_some()
        && word.as_ref().map(|path| path.is_file()).unwrap_or(false)
        && !eapol_lines.is_empty()
    {
        let aircrack = aircrack.unwrap();
        let target = groups.first().map(|((bssid, _), _)| bssid.clone()).unwrap_or_default();
        let mut args = vec![aircrack, "-w".to_string(), word.unwrap().to_string_lossy().to_string()];
        if !target.is_empty() {
            args.push("-b".to_string());
            args.push(mac_colon(&target));
        }
        args.push(ctx.pcap.clone());
        ctx.report("调用 aircrack-ng 进行字典破解（大字典可能耗时较长）", "info");
        let (code, out) =
            fnet_core::tshark::run(&args, 7200, None, Some(&ctx.cancel), false, None);
        ctx.report(
            &if out.is_empty() {
                format!("aircrack-ng 退出码 {code}")
            } else {
                tail_chars(&out, 4000)
            },
            if out.contains("KEY FOUND") { "good" } else { "info" },
        );
        let key_re = Regex::new(r"KEY FOUND!\s*\[\s*(.*?)\s*\]").unwrap();
        if let Some(caps) = key_re.captures(&out) {
            let password = caps.get(1).map(|m| m.as_str()).unwrap_or("").to_string();
            ctx.report(&format!("WPA 密码: {password}"), "good");
            let _ = ctx.write_output_text("wifi_password.txt", &format!("{password}\n"));
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".to_string(), "wifi".to_string());
            extra.insert("secret".to_string(), password.clone());
            extra.insert("host".to_string(), target.clone());
            ctx.add_finding(
                "credential",
                &format!("WPA 密码 {password}"),
                "",
                &format!("BSSID {target}"),
                "good",
                Some(extra),
            );
        } else {
            ctx.report("字典中没有匹配的密码（或握手不完整）", "warn");
        }
        ctx.set_progress(100);
        return;
    }

    let want_hashcat = ctx
        .param_str("wifi_run")
        .unwrap_or_else(|| "0".to_string())
        .to_lowercase();
    let want_hashcat = matches!(want_hashcat.as_str(), "1" | "true" | "yes" | "on");
    let hashcat = find_tool("hashcat", &ctx.config.get("hashcat", "paths", ""));
    if want_hashcat
        && hashcat.is_some()
        && hc22000.is_file()
        && word.as_ref().map(|path| path.is_file()).unwrap_or(false)
    {
        let hashcat = hashcat.unwrap();
        let out_file = outdir.join("wifi_cracked.txt");
        let args = vec![
            hashcat,
            "-m".to_string(),
            "22000".to_string(),
            "-a".to_string(),
            "0".to_string(),
            hc22000.to_string_lossy().to_string(),
            word.unwrap().to_string_lossy().to_string(),
            "--potfile-disable".to_string(),
            "-o".to_string(),
            out_file.to_string_lossy().to_string(),
        ];
        let (_code, out) =
            fnet_core::tshark::run(&args, 7200, None, Some(&ctx.cancel), false, None);
        if out_file.is_file() && fs::metadata(&out_file).map(|meta| meta.len() > 0).unwrap_or(false) {
            let content = fs::read_to_string(&out_file).unwrap_or_default();
            ctx.report(&format!("破解结果: {content}"), "good");
            return;
        }
        ctx.report(
            &format!("hashcat 未能破解，输出: {}", tail_chars(&out, 1500)),
            "warn",
        );
        return;
    }
    if !want_aircrack {
        ctx.report(
            "已生成 wifi_hashcat.txt / wifi_pmkid.hc22000 / wifi_handshake.hc22000；如需在本机直接破解，设置 wifi_crack=1（aircrack-ng）或 wifi_run=1（hashcat）",
            "info",
        );
    }
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(value: &str) -> Vec<u8> {
        hex::decode(normalize_mac(value)).unwrap()
    }

    #[test]
    fn mac_pmkid_and_handshake_state() {
        assert_eq!(normalize_mac("AA:BB:CC:DD:EE:FF"), "aabbccddeeff");
        assert_eq!(normalize_mac("not-a-mac"), "");
        assert_eq!(
            pmkid_hash(
                "00112233445566778899aabbccddeeff",
                "AABBCCDDEEFF",
                "112233445566",
                "test-ssid"
            ),
            "WPA*01*00112233445566778899aabbccddeeff*aabbccddeeff*112233445566*746573742d73736964***"
        );
        assert_eq!(handshake_state([1, 2, 3, 4]), "完整握手 (M1-M4)");
        assert_eq!(handshake_state([1, 2, 4]), "握手可用 (M1/M2)");
        assert_eq!(handshake_state([3, 4]), "握手不完整，缺少 M1/M2");
        assert_eq!(handshake_state([]), "无 EAPOL 消息");
        assert_eq!(ssid_text("746573746e6574"), "testnet");
        assert_eq!(parse_pmkid_kde("dd14000fac0400112233445566778899aabbccddeeff"), vec!["00112233445566778899aabbccddeeff"]);
        assert_eq!(sae_akms("00-0f-ac-8,00-0f-ac-2"), vec![8]);
        assert_eq!(sae_akms("00-0f-ac-2"), Vec::<i64>::new());
    }

    #[test]
    fn pmk_ptk_and_ccm_vectors() {
        let expected = "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e";
        let pmk = derive_pmk("password", "IEEE");
        assert_eq!(hex::encode(&pmk), expected);
        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];
        let ptk = derive_ptk(&pmk, &anonce, &snonce, "02:00:00:00:01:00", "02:00:00:00:02:00").unwrap();
        assert_eq!(ptk.ptk.len(), 48);
        assert_eq!(ptk.kck, ptk.ptk[0..16]);
        let swapped = derive_ptk(&pmk, &snonce, &anonce, "02:00:00:00:02:00", "02:00:00:00:01:00").unwrap();
        assert_eq!(ptk.ptk, swapped.ptk);
        assert!(derive_ptk(&[0u8; 31], &anonce, &snonce, "02:00:00:00:01:00", "02:00:00:00:02:00").is_err());

        // RFC 3610 vector 1
        let key = hex::decode("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf").unwrap();
        let nonce = hex::decode("00000003020100a0a1a2a3a4a5").unwrap();
        let aad = hex::decode("0001020304050607").unwrap();
        let plaintext = hex::decode("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e").unwrap();
        let expected = hex::decode("588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0").unwrap();
        let encrypted = ccm_encrypt(&key, &nonce, &aad, &plaintext, 8).unwrap();
        assert_eq!(encrypted, expected);
        let (decrypted, valid) = ccm_decrypt(&key, &nonce, &aad, &encrypted, 8).unwrap();
        assert!(valid);
        assert_eq!(decrypted, plaintext);
    }

    fn data_frame(payload: &[u8], to_ds: bool, from_ds: bool, qos: bool, protected: bool) -> Vec<u8> {
        let subtype: u8 = if qos { 8 } else { 0 };
        let mut fc: u16 = 0x0008 | ((subtype as u16) << 4);
        if to_ds { fc |= 0x0100; }
        if from_ds { fc |= 0x0200; }
        if protected { fc |= 0x4000; }
        let ap = "02:00:00:00:01:00";
        let sta = "02:00:00:00:02:00";
        let dst = "aa:bb:cc:dd:ee:ff";
        let (addr1, addr2, addr3, addr4) = if to_ds && from_ds {
            (ap, sta, dst, "02:00:00:00:03:00")
        } else if to_ds {
            (ap, sta, dst, "")
        } else {
            (sta, ap, dst, "")
        };
        let mut header = vec![(fc & 0xFF) as u8, (fc >> 8) as u8, 0, 0];
        header.extend_from_slice(&mac(addr1));
        header.extend_from_slice(&mac(addr2));
        header.extend_from_slice(&mac(addr3));
        header.extend_from_slice(&[0x10, 0x00]);
        if !addr4.is_empty() {
            header.extend_from_slice(&mac(addr4));
        }
        if qos {
            header.extend_from_slice(&[0x05, 0x00]);
        }
        header.extend_from_slice(payload);
        header
    }

    #[test]
    fn ccmp_roundtrip_and_tamper() {
        let tk: Vec<u8> = (0..16).collect();
        let payload = b"\xaa\xaa\x03\x00\x00\x00\x08\x00flag{ccmp_frame}";
        let frame = data_frame(payload, true, false, true, false);
        let encrypted = ccmp_encrypt_frame(&tk, &frame, &[0x01, 0x02], 0).unwrap();
        assert!(encrypted[1] & 0x40 != 0);
        assert_eq!(encrypted.len(), frame.len() + 16);
        let decrypted = ccmp_decrypt_frame(&tk, &encrypted).unwrap();
        assert_eq!(decrypted.plaintext, payload);
        assert!(decrypted.tag_valid);
        assert_eq!(decrypted.pn, 0x0102);
        assert_eq!(decrypted.a2, "02:00:00:00:02:00");
        let ethernet = to_ethernet(&decrypted.plaintext, &decrypted.a1, &decrypted.a2).unwrap();
        assert_eq!(&ethernet[0..6], &mac("02:00:00:00:01:00")[..]);
        assert_eq!(&ethernet[12..14], &[0x08, 0x00]);
        assert_eq!(&ethernet[14..], b"flag{ccmp_frame}");
        let mut tampered = encrypted.clone();
        tampered[26 + 8] ^= 0x80;
        assert!(!ccmp_decrypt_frame(&tk, &tampered).unwrap().tag_valid);
        let mut tampered_mic = encrypted.clone();
        let last = tampered_mic.len() - 1;
        tampered_mic[last] ^= 0x01;
        assert!(!ccmp_decrypt_frame(&tk, &tampered_mic).unwrap().tag_valid);
        let header = parse_dot11_header(&frame).unwrap();
        assert_eq!(header.header_len, 26);
        assert_eq!(header.priority, 5);
        let wds = data_frame(b"payload", true, true, true, false);
        assert_eq!(parse_dot11_header(&wds).unwrap().header_len, 32);
    }

    #[test]
    fn decrypt_frames_strips_radiotap() {
        let tk: Vec<u8> = (0..16).collect();
        let payload = b"\xaa\xaa\x03\x00\x00\x00\x08\x00flag{ccmp_frame}";
        let frame = data_frame(payload, true, false, true, false);
        let encrypted = ccmp_encrypt_frame(&tk, &frame, &[0x01, 0x10], 0).unwrap();
        let mut radiotap = vec![0x00, 0x00, 0x08, 0x00, 0, 0, 0, 0];
        radiotap.extend_from_slice(&encrypted);
        let rows = vec![
            vec!["12".to_string(), hex::encode(&radiotap), "1.5".to_string()],
            vec!["13".to_string(), "not-hex".to_string(), "1.6".to_string()],
        ];
        let results = decrypt_frames(&tk, &rows);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].frame, "12");
        assert!(results[0].tag_valid);
        assert_eq!(results[0].pn, 0x0110);
    }
}
