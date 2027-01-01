//! Native pcap / pcapng reader and packet decoding helpers.
//!
//! No external tshark is required: classic pcap (both endiannesses, µs/ns)
//! and pcapng (SHB/IDB/EPB/SPB, multiple interfaces) are parsed directly,
//! followed by a small Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP/ARP/DNS/HTTP
//! decoder used by the native fast-path features.

use std::fs::File;
use std::io::{BufReader, Read};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum PcapError {
    #[error("I/O 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("不是受支持的抓包格式: {0}")]
    InvalidFormat(String),
}

#[derive(Debug, Clone)]
pub struct Packet {
    /// 1-based frame number.
    pub frame: u64,
    /// Capture timestamp in seconds since the epoch.
    pub timestamp: f64,
    pub ts_sec: u32,
    pub ts_nsec: u32,
    pub linktype: u32,
    pub data: Vec<u8>,
    pub orig_len: u32,
    pub interface: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, bytes: &[u8]) -> u16 {
        match self {
            Endian::Little => u16::from_le_bytes([bytes[0], bytes[1]]),
            Endian::Big => u16::from_be_bytes([bytes[0], bytes[1]]),
        }
    }

    fn u32(self, bytes: &[u8]) -> u32 {
        match self {
            Endian::Little => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            Endian::Big => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        }
    }
}

#[derive(Debug, Clone)]
struct Interface {
    linktype: u32,
    snaplen: u32,
    tsresol: u8,
}

impl Default for Interface {
    fn default() -> Self {
        Interface {
            linktype: 1,
            snaplen: 0,
            tsresol: 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Classic,
    PcapNg,
}

pub struct PcapReader {
    reader: BufReader<File>,
    mode: Mode,
    linktype: u32,
    endian: Endian,
    nanos: bool,
    ng_endian: Endian,
    ng_first_shb: bool,
    interfaces: Vec<Interface>,
    frame_no: u64,
    finished: bool,
}

impl PcapReader {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, PcapError> {
        let file = File::open(path)?;
        let mut reader = BufReader::new(file);
        let mut head = [0u8; 4];
        reader.read_exact(&mut head).map_err(|_| {
            PcapError::InvalidFormat("文件为空或过短".to_string())
        })?;
        if head == [0x0a, 0x0d, 0x0d, 0x0a] {
            return Ok(PcapReader {
                reader,
                mode: Mode::PcapNg,
                linktype: 1,
                endian: Endian::Little,
                nanos: false,
                ng_endian: Endian::Little,
                ng_first_shb: true,
                interfaces: Vec::new(),
                frame_no: 0,
                finished: false,
            });
        }
        let (endian, nanos) = match head {
            [0xd4, 0xc3, 0xb2, 0xa1] => (Endian::Little, false),
            [0xa1, 0xb2, 0xc3, 0xd4] => (Endian::Big, false),
            [0x4d, 0x3c, 0xb2, 0xa1] => (Endian::Little, true),
            [0xa1, 0xb2, 0x3c, 0x4d] => (Endian::Big, true),
            _ => {
                return Err(PcapError::InvalidFormat(
                    "未知的抓包魔数".to_string(),
                ))
            }
        };
        let mut rest = [0u8; 20];
        reader.read_exact(&mut rest).map_err(|_| {
            PcapError::InvalidFormat("pcap 全局头不完整".to_string())
        })?;
        let linktype = endian.u32(&rest[16..20]);
        Ok(PcapReader {
            reader,
            mode: Mode::Classic,
            linktype,
            endian,
            nanos,
            ng_endian: Endian::Little,
            ng_first_shb: false,
            interfaces: Vec::new(),
            frame_no: 0,
            finished: false,
        })
    }

    pub fn linktype(&self) -> u32 {
        self.linktype
    }

    pub fn next_packet(&mut self) -> Option<Result<Packet, PcapError>> {
        if self.finished {
            return None;
        }
        let result = match self.mode {
            Mode::Classic => self.next_classic(),
            Mode::PcapNg => self.next_pcapng(),
        };
        match result {
            Ok(Some(packet)) => Some(Ok(packet)),
            Ok(None) => {
                self.finished = true;
                None
            }
            Err(err) => {
                self.finished = true;
                Some(Err(err))
            }
        }
    }

    fn next_classic(&mut self) -> Result<Option<Packet>, PcapError> {
        let mut header = [0u8; 16];
        let mut read = 0usize;
        while read < header.len() {
            match self.reader.read(&mut header[read..]) {
                Ok(0) => break,
                Ok(n) => read += n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err.into()),
            }
        }
        if read == 0 {
            return Ok(None);
        }
        if read < header.len() {
            return Err(PcapError::InvalidFormat("pcap 记录头被截断".to_string()));
        }
        let ts_sec = self.endian.u32(&header[0..4]);
        let ts_frac = self.endian.u32(&header[4..8]);
        let incl_len = self.endian.u32(&header[8..12]);
        let orig_len = self.endian.u32(&header[12..16]);
        if incl_len > 256 * 1024 * 1024 {
            return Err(PcapError::InvalidFormat(format!(
                "pcap 记录长度异常: {incl_len}"
            )));
        }
        let mut data = vec![0u8; incl_len as usize];
        self.reader.read_exact(&mut data)?;
        self.frame_no += 1;
        let divisor = if self.nanos { 1_000_000_000.0 } else { 1_000_000.0 };
        let timestamp = ts_sec as f64 + ts_frac as f64 / divisor;
        let ts_nsec = if self.nanos {
            ts_frac
        } else {
            ts_frac.saturating_mul(1000)
        };
        Ok(Some(Packet {
            frame: self.frame_no,
            timestamp,
            ts_sec,
            ts_nsec,
            linktype: self.linktype,
            data,
            orig_len,
            interface: 0,
        }))
    }

    fn read_block(&mut self) -> Result<Option<(Vec<u8>, Endian)>, PcapError> {
        let mut type_bytes = [0u8; 4];
        if self.ng_first_shb {
            self.ng_first_shb = false;
            type_bytes = [0x0a, 0x0d, 0x0d, 0x0a];
        } else {
            let mut read = 0usize;
            while read < 4 {
                match self.reader.read(&mut type_bytes[read..]) {
                    Ok(0) => break,
                    Ok(n) => read += n,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err.into()),
                }
            }
            if read == 0 {
                return Ok(None);
            }
            if read < 4 {
                return Err(PcapError::InvalidFormat("pcapng 块头被截断".to_string()));
            }
        }
        if type_bytes == [0x0a, 0x0d, 0x0d, 0x0a] {
            // Section Header Block: determine byte order from the BOM.
            let mut total_raw = [0u8; 4];
            let mut bom = [0u8; 4];
            self.reader.read_exact(&mut total_raw)?;
            self.reader.read_exact(&mut bom)?;
            let endian = if bom == [0x4d, 0x3c, 0x2b, 0x1a] {
                Endian::Little
            } else if bom == [0x1a, 0x2b, 0x3c, 0x4d] {
                Endian::Big
            } else {
                return Err(PcapError::InvalidFormat("pcapng 字节序魔数无效".to_string()));
            };
            let total_len = endian.u32(&total_raw);
            if total_len < 28 || total_len > 64 * 1024 * 1024 {
                return Err(PcapError::InvalidFormat(format!(
                    "pcapng SHB 长度异常: {total_len}"
                )));
            }
            let remaining = total_len as usize - 16;
            let mut body = vec![0u8; remaining];
            self.reader.read_exact(&mut body)?;
            let mut trailing = [0u8; 4];
            self.reader.read_exact(&mut trailing)?;
            self.ng_endian = endian;
            self.interfaces.clear();
            let mut full = Vec::with_capacity(total_len as usize);
            full.extend_from_slice(&type_bytes);
            full.extend_from_slice(&total_raw);
            full.extend_from_slice(&bom);
            full.extend_from_slice(&body);
            full.extend_from_slice(&trailing);
            return Ok(Some((full, endian)));
        }
        let mut len_bytes = [0u8; 4];
        self.reader.read_exact(&mut len_bytes)?;
        let total_len = self.ng_endian.u32(&len_bytes);
        if total_len < 12 || total_len > 256 * 1024 * 1024 {
            return Err(PcapError::InvalidFormat(format!(
                "pcapng 块长度异常: {total_len}"
            )));
        }
        let body_len = total_len as usize - 12;
        let mut body = vec![0u8; body_len];
        self.reader.read_exact(&mut body)?;
        let mut trailing = [0u8; 4];
        self.reader.read_exact(&mut trailing)?;
        let trailing_len = self.ng_endian.u32(&trailing);
        if trailing_len != total_len {
            return Err(PcapError::InvalidFormat(
                "pcapng 块尾长度不匹配".to_string(),
            ));
        }
        let mut full = Vec::with_capacity(total_len as usize);
        full.extend_from_slice(&type_bytes);
        full.extend_from_slice(&len_bytes);
        full.extend_from_slice(&body);
        full.extend_from_slice(&trailing);
        Ok(Some((full, self.ng_endian)))
    }

    fn next_pcapng(&mut self) -> Result<Option<Packet>, PcapError> {
        loop {
            let Some((block, endian)) = self.read_block()? else {
                return Ok(None);
            };
            if block.len() < 12 {
                continue;
            }
            if block[0..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
                // SHB: body starts at offset 8 (type+len), BOM at 8..12.
                continue;
            }
            let block_type = endian.u32(&block[0..4]);
            let total_len = endian.u32(&block[4..8]);
            let body = &block[8..block.len() - 4];
            match block_type {
                1 => {
                    // Interface Description Block
                    if body.len() < 8 {
                        continue;
                    }
                    let linktype = endian.u16(&body[0..2]) as u32;
                    let snaplen = endian.u32(&body[4..8]);
                    let mut tsresol = 6u8;
                    let mut offset = 8usize;
                    while offset + 4 <= body.len() {
                        let code = endian.u16(&body[offset..offset + 2]);
                        let len = endian.u16(&body[offset + 2..offset + 4]) as usize;
                        offset += 4;
                        if code == 0 {
                            break;
                        }
                        if offset + len > body.len() {
                            break;
                        }
                        if code == 9 && len >= 1 {
                            tsresol = body[offset];
                        }
                        let padded = (len + 3) & !3;
                        offset += padded;
                    }
                    self.interfaces.push(Interface {
                        linktype,
                        snaplen,
                        tsresol,
                    });
                }
                6 => {
                    // Enhanced Packet Block
                    if body.len() < 20 {
                        continue;
                    }
                    let interface_id = endian.u32(&body[0..4]);
                    let ts_high = endian.u32(&body[4..8]) as u64;
                    let ts_low = endian.u32(&body[8..12]) as u64;
                    let cap_len = endian.u32(&body[12..16]) as usize;
                    let orig_len = endian.u32(&body[16..20]);
                    if 20 + cap_len > body.len() {
                        continue;
                    }
                    let data = body[20..20 + cap_len].to_vec();
                    let iface = self
                        .interfaces
                        .get(interface_id as usize)
                        .cloned()
                        .unwrap_or_default();
                    let (timestamp, ts_sec, ts_nsec) =
                        pcapng_timestamp((ts_high << 32) | ts_low, iface.tsresol);
                    self.frame_no += 1;
                    return Ok(Some(Packet {
                        frame: self.frame_no,
                        timestamp,
                        ts_sec,
                        ts_nsec,
                        linktype: iface.linktype,
                        data,
                        orig_len,
                        interface: interface_id,
                    }));
                }
                3 => {
                    // Simple Packet Block
                    if body.len() < 4 {
                        continue;
                    }
                    let orig_len = endian.u32(&body[0..4]);
                    let iface = self.interfaces.first().cloned().unwrap_or_default();
                    let mut cap_len = (orig_len as usize).min(body.len() - 4);
                    if iface.snaplen > 0 {
                        cap_len = cap_len.min(iface.snaplen as usize);
                    }
                    let data = body[4..4 + cap_len].to_vec();
                    self.frame_no += 1;
                    return Ok(Some(Packet {
                        frame: self.frame_no,
                        timestamp: 0.0,
                        ts_sec: 0,
                        ts_nsec: 0,
                        linktype: iface.linktype,
                        data,
                        orig_len,
                        interface: 0,
                    }));
                }
                2 => {
                    // Obsolete Packet Block
                    if body.len() < 20 {
                        continue;
                    }
                    let interface_id = endian.u16(&body[0..2]) as u32;
                    let ts_high = endian.u32(&body[4..8]) as u64;
                    let ts_low = endian.u32(&body[8..12]) as u64;
                    let cap_len = endian.u32(&body[12..16]) as usize;
                    let orig_len = endian.u32(&body[16..20]);
                    if 20 + cap_len > body.len() {
                        continue;
                    }
                    let data = body[20..20 + cap_len].to_vec();
                    let iface = self
                        .interfaces
                        .get(interface_id as usize)
                        .cloned()
                        .unwrap_or_default();
                    let (timestamp, ts_sec, ts_nsec) =
                        pcapng_timestamp((ts_high << 32) | ts_low, iface.tsresol);
                    self.frame_no += 1;
                    return Ok(Some(Packet {
                        frame: self.frame_no,
                        timestamp,
                        ts_sec,
                        ts_nsec,
                        linktype: iface.linktype,
                        data,
                        orig_len,
                        interface: interface_id,
                    }));
                }
                _ => {
                    let _ = total_len;
                    continue;
                }
            }
        }
    }
}

impl Iterator for PcapReader {
    type Item = Result<Packet, PcapError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_packet()
    }
}

fn pcapng_timestamp(raw: u64, tsresol: u8) -> (f64, u32, u32) {
    let (timestamp, secs, nanos) = if tsresol & 0x80 != 0 {
        let exp = (tsresol & 0x7f) as i32;
        let scale = 2f64.powi(exp);
        let secs = raw >> exp.min(63) as u32;
        let frac = raw & ((1u64 << exp.min(63) as u32) - 1);
        let timestamp = raw as f64 / scale;
        let nanos = (frac as f64 / scale * 1e9) as u64;
        (timestamp, secs, nanos)
    } else {
        let exp = tsresol.min(19) as u32;
        let scale = 10u64.pow(exp);
        let secs = raw / scale;
        let frac = raw % scale;
        let timestamp = raw as f64 / scale as f64;
        let nanos = if exp <= 9 {
            frac * 10u64.pow(9 - exp)
        } else {
            frac / 10u64.pow(exp - 9)
        };
        (timestamp, secs, nanos)
    };
    (timestamp, secs as u32, nanos.min(999_999_999) as u32)
}

pub fn read_packets<P: AsRef<Path>>(path: P) -> Result<Vec<Packet>, PcapError> {
    let mut reader = PcapReader::open(path)?;
    let mut packets = Vec::new();
    while let Some(item) = reader.next_packet() {
        packets.push(item?);
    }
    Ok(packets)
}

/// Count frames using the native reader (0 when unreadable).
pub fn count_packets<P: AsRef<Path>>(path: P) -> u64 {
    match PcapReader::open(path) {
        Ok(reader) => reader.filter(|item| item.is_ok()).count() as u64,
        Err(_) => 0,
    }
}

/// Count frames without copying packet payloads.
///
/// Classic pcap records are skipped by their recorded length; pcapng falls
/// back to the streaming reader.  Returns ``None`` for malformed or
/// unsupported captures so callers can take their exact fallback path.
pub fn count_frames_fast<P: AsRef<Path>>(path: P) -> Option<u64> {
    let file = File::open(path.as_ref()).ok()?;
    let file_len = file.metadata().ok()?.len();
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut head = [0u8; 4];
    reader.read_exact(&mut head).ok()?;
    if head == [0x0a, 0x0d, 0x0d, 0x0a] {
        let mut reader = PcapReader::open(path).ok()?;
        let mut frames = 0u64;
        while let Some(item) = reader.next_packet() {
            item.ok()?;
            frames += 1;
        }
        return Some(frames);
    }
    let endian = match head {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => Endian::Little,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => Endian::Big,
        _ => return None,
    };
    let mut rest = [0u8; 20];
    reader.read_exact(&mut rest).ok()?;
    let mut offset = 24u64;
    let mut frames = 0u64;
    let mut header = [0u8; 16];
    loop {
        if offset == file_len {
            break;
        }
        if offset + 16 > file_len {
            return None;
        }
        let mut read = 0usize;
        while read < header.len() {
            match reader.read(&mut header[read..]) {
                Ok(0) => return None,
                Ok(n) => read += n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        let incl_len = endian.u32(&header[8..12]) as u64;
        if incl_len > 256 * 1024 * 1024 {
            return None;
        }
        offset += 16 + incl_len;
        if offset > file_len {
            return None;
        }
        reader.seek_relative(incl_len as i64).ok()?;
        frames += 1;
    }
    Some(frames)
}

/// Header-only scan of the transport protocols present in a capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportScan {
    /// At least one packet carries a TCP segment (HTTP can only be over TCP).
    pub any_tcp: bool,
    /// At least one packet could not be classified conservatively.
    pub ambiguous: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransportKind {
    Other,
    Tcp,
    Ambiguous,
}

fn inspect_transport(data: &[u8], linktype: u32, truncated: bool) -> TransportKind {
    let l3_offset;
    let mut ethertype;
    match linktype {
        1 => {
            if data.len() < 14 {
                return TransportKind::Ambiguous;
            }
            ethertype = u16::from_be_bytes([data[12], data[13]]);
            let mut offset = 14usize;
            while matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
                if offset + 4 > data.len() {
                    return TransportKind::Ambiguous;
                }
                ethertype = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
                offset += 4;
            }
            l3_offset = offset;
        }
        101 | 228 => {
            l3_offset = 0;
            if data.is_empty() {
                return TransportKind::Ambiguous;
            }
            ethertype = match data[0] >> 4 {
                4 => 0x0800,
                6 => 0x86dd,
                _ => return TransportKind::Ambiguous,
            };
        }
        113 => {
            if data.len() < 16 {
                return TransportKind::Ambiguous;
            }
            ethertype = u16::from_be_bytes([data[14], data[15]]);
            l3_offset = 16;
        }
        _ => return TransportKind::Ambiguous,
    }
    if l3_offset > data.len() {
        return TransportKind::Ambiguous;
    }
    match ethertype {
        0x0806 => TransportKind::Other,
        0x0800 => inspect_ipv4_transport(&data[l3_offset..], truncated),
        0x86dd => inspect_ipv6_transport(&data[l3_offset..], truncated),
        _ => TransportKind::Ambiguous,
    }
}

fn udp_cannot_carry_http(port: u16) -> bool {
    matches!(
        port,
        53 | 67 | 68 | 69 | 123 | 137 | 138 | 161 | 162 | 1900 | 5353 | 5355 | 5683 | 11211
    )
}

/// Well-known UDP encapsulation / tunnel ports whose payload tshark can
/// dissect as inner HTTP (VXLAN, Geneve, GTP-U, Teredo, L2TP, IPsec NAT-T,
/// WireGuard, OpenVPN, ...).  Always keep them on the conservative fallback.
fn udp_tunnel_port(port: u16) -> bool {
    matches!(
        port,
        500 | 1194 | 1701 | 2152 | 3544 | 4500 | 4789 | 4790 | 51820 | 6081 | 6635 | 8472
    )
}

fn ipv4_header_checksum_valid(header: &[u8]) -> bool {
    if header.len() < 20 || header.len() % 2 != 0 {
        return false;
    }
    let mut sum: u32 = 0;
    for chunk in header.chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

fn inner_ipv4_candidate(payload: &[u8], truncated: bool) -> bool {
    if payload.len() < 20 || payload[0] >> 4 != 4 {
        return false;
    }
    let ihl = ((payload[0] & 0x0f) as usize) * 4;
    if !(20..=60).contains(&ihl) {
        return false;
    }
    let total_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    if total_len < ihl {
        return false;
    }
    if !truncated && total_len > payload.len() {
        return false;
    }
    if payload.len() >= ihl && ipv4_header_checksum_valid(&payload[..ihl]) {
        return true;
    }
    let frag = u16::from_be_bytes([payload[6], payload[7]]);
    let protocol = payload[9];
    if frag & 0x3fff != 0 {
        // Fragmented inner packets are ambiguous, but without a valid header
        // checksum only trust TCP/UDP protocol numbers (rejects text payloads).
        return matches!(protocol, 6 | 17);
    }
    matches!(
        protocol,
        1 | 2 | 4 | 6 | 17 | 41 | 47 | 50 | 51 | 58 | 89 | 103 | 112 | 115 | 132 | 136 | 137
    )
}

fn inner_ipv6_candidate(payload: &[u8], truncated: bool) -> bool {
    if payload.len() < 40 || payload[0] >> 4 != 6 {
        return false;
    }
    let payload_len = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let total_len = 40 + payload_len;
    if !truncated && total_len > payload.len() {
        return false;
    }
    if payload[7] == 0 {
        return false;
    }
    matches!(
        payload[6],
        0 | 1 | 2 | 6 | 17 | 41 | 43 | 44 | 47 | 50 | 51 | 58 | 59 | 60 | 89 | 103 | 112 | 115
            | 132 | 135 | 136 | 137 | 139 | 140
    )
}

fn inner_ethernet_candidate(payload: &[u8], truncated: bool) -> bool {
    if payload.len() < 14 {
        return false;
    }
    let mut offset = 14usize;
    let mut ethertype = u16::from_be_bytes([payload[12], payload[13]]);
    let mut vlan_depth = 0usize;
    while matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
        vlan_depth += 1;
        if vlan_depth > 3 || offset + 4 > payload.len() {
            return false;
        }
        ethertype = u16::from_be_bytes([payload[offset + 2], payload[offset + 3]]);
        offset += 4;
    }
    if offset >= payload.len() {
        return false;
    }
    match ethertype {
        0x0800 => inner_ipv4_candidate(&payload[offset..], truncated),
        0x86dd => inner_ipv6_candidate(&payload[offset..], truncated),
        _ => false,
    }
}

fn udp_payload_looks_like_tunnel(payload: &[u8], truncated: bool) -> bool {
    if payload.len() < 14 {
        return false;
    }
    inner_ipv4_candidate(payload, truncated)
        || inner_ipv6_candidate(payload, truncated)
        || inner_ethernet_candidate(payload, truncated)
}

fn classify_udp(sport: u16, dport: u16, payload: &[u8], truncated: bool) -> TransportKind {
    if udp_tunnel_port(sport) || udp_tunnel_port(dport) {
        return TransportKind::Ambiguous;
    }
    if udp_cannot_carry_http(sport) || udp_cannot_carry_http(dport) {
        return TransportKind::Other;
    }
    if udp_payload_looks_like_tunnel(payload, truncated) {
        TransportKind::Ambiguous
    } else {
        TransportKind::Other
    }
}

fn inspect_ipv4_transport(data: &[u8], truncated: bool) -> TransportKind {
    if data.len() < 20 {
        return TransportKind::Ambiguous;
    }
    let ihl = ((data[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > data.len() {
        return TransportKind::Ambiguous;
    }
    let frag = u16::from_be_bytes([data[6], data[7]]);
    if frag & 0x3fff != 0 {
        return TransportKind::Ambiguous;
    }
    let total_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let end = if total_len >= ihl && total_len <= data.len() {
        total_len
    } else {
        data.len()
    };
    let payload_truncated = truncated || total_len > data.len();
    let protocol = data[9];
    match protocol {
        6 => TransportKind::Tcp,
        17 => {
            if ihl + 4 > end || ihl + 4 > data.len() {
                return TransportKind::Ambiguous;
            }
            let sport = u16::from_be_bytes([data[ihl], data[ihl + 1]]);
            let dport = u16::from_be_bytes([data[ihl + 2], data[ihl + 3]]);
            let payload_start = ihl + 8;
            let payload = if payload_start <= end {
                &data[payload_start..end]
            } else {
                &[]
            };
            classify_udp(sport, dport, payload, payload_truncated)
        }
        1 => TransportKind::Other,
        _ => TransportKind::Ambiguous,
    }
}

fn inspect_ipv6_transport(data: &[u8], truncated: bool) -> TransportKind {
    if data.len() < 40 {
        return TransportKind::Ambiguous;
    }
    let payload_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    let mut next_header = data[6];
    let declared_end = 40 + payload_len;
    let end = declared_end.min(data.len());
    let payload_truncated = truncated || declared_end > data.len();
    let mut offset = 40usize;
    let mut hops = 0usize;
    loop {
        hops += 1;
        if hops > 8 || offset >= end {
            break;
        }
        match next_header {
            0 | 43 | 60 => {
                if offset + 2 > end {
                    return TransportKind::Ambiguous;
                }
                let hdr_len = (data[offset + 1] as usize + 1) * 8;
                next_header = data[offset];
                offset += hdr_len;
            }
            44 => return TransportKind::Ambiguous,
            51 => {
                if offset + 2 > end {
                    return TransportKind::Ambiguous;
                }
                let hdr_len = (data[offset + 1] as usize + 2) * 4;
                next_header = data[offset];
                offset += hdr_len;
            }
            _ => break,
        }
    }
    if offset > end {
        return TransportKind::Ambiguous;
    }
    match next_header {
        6 => TransportKind::Tcp,
        17 => {
            if offset + 4 > end || offset + 4 > data.len() {
                return TransportKind::Ambiguous;
            }
            let sport = u16::from_be_bytes([data[offset], data[offset + 1]]);
            let dport = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
            let payload_start = offset + 8;
            let payload = if payload_start <= end {
                &data[payload_start..end]
            } else {
                &[]
            };
            classify_udp(sport, dport, payload, payload_truncated)
        }
        58 => TransportKind::Other,
        _ => TransportKind::Ambiguous,
    }
}

/// Scan capture headers to decide whether HTTP (TCP) can possibly be present.
///
/// Classic pcap records are inspected through their first 256 bytes only, so
/// large non-HTTP captures are classified without copying payloads.  Returns
/// ``None`` when the file cannot be scanned reliably.
pub fn scan_transport<P: AsRef<Path>>(path: P) -> Option<TransportScan> {
    let file = File::open(path.as_ref()).ok()?;
    let file_len = file.metadata().ok()?.len();
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut head = [0u8; 4];
    reader.read_exact(&mut head).ok()?;
    if head == [0x0a, 0x0d, 0x0d, 0x0a] {
        let mut reader = PcapReader::open(path).ok()?;
        let mut any_tcp = false;
        let mut ambiguous = false;
        while let Some(item) = reader.next_packet() {
            let packet = item.ok()?;
            let truncated = packet.orig_len as usize > packet.data.len();
            match inspect_transport(&packet.data, packet.linktype, truncated) {
                TransportKind::Tcp => any_tcp = true,
                TransportKind::Ambiguous => ambiguous = true,
                TransportKind::Other => {}
            }
            if any_tcp || ambiguous {
                break;
            }
        }
        return Some(TransportScan { any_tcp, ambiguous });
    }
    let endian = match head {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => Endian::Little,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => Endian::Big,
        _ => return None,
    };
    let mut rest = [0u8; 20];
    reader.read_exact(&mut rest).ok()?;
    let linktype = endian.u32(&rest[16..20]);
    let mut offset = 24u64;
    let mut any_tcp = false;
    let mut ambiguous = false;
    let mut header = [0u8; 16];
    let mut packet_head = [0u8; 256];
    loop {
        if offset == file_len {
            break;
        }
        if offset + 16 > file_len {
            return None;
        }
        let mut read = 0usize;
        while read < header.len() {
            match reader.read(&mut header[read..]) {
                Ok(0) => return None,
                Ok(n) => read += n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        let incl_len = endian.u32(&header[8..12]) as u64;
        let orig_len = endian.u32(&header[12..16]) as u64;
        if incl_len > 256 * 1024 * 1024 {
            return None;
        }
        if offset + 16 + incl_len > file_len {
            return None;
        }
        let head_len = incl_len.min(packet_head.len() as u64) as usize;
        if head_len > 0 {
            reader.read_exact(&mut packet_head[..head_len]).ok()?;
        }
        if incl_len > head_len as u64 {
            reader
                .seek_relative((incl_len - head_len as u64) as i64)
                .ok()?;
        }
        offset += 16 + incl_len;
        let truncated = orig_len > incl_len || incl_len > head_len as u64;
        match inspect_transport(&packet_head[..head_len], linktype, truncated) {
            TransportKind::Tcp => any_tcp = true,
            TransportKind::Ambiguous => ambiguous = true,
            TransportKind::Other => {}
        }
        if any_tcp || ambiguous {
            break;
        }
    }
    Some(TransportScan { any_tcp, ambiguous })
}

// ---------------------------------------------------------------------------
// Byte / text helpers
// ---------------------------------------------------------------------------

/// Decode a hex string, tolerating the separators tshark emits.
pub fn hex_to_bytes(value: &str) -> Vec<u8> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut text = String::new();
    for part in trimmed.split(|ch: char| {
        matches!(ch, ':' | ',' | ';' | '-') || ch.is_whitespace()
    }) {
        let cleaned = part
            .strip_prefix("0x")
            .or_else(|| part.strip_prefix("0X"))
            .unwrap_or(part);
        text.push_str(cleaned);
    }
    if text.is_empty() {
        return Vec::new();
    }
    if !text.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Vec::new();
    }
    if text.len() % 2 != 0 {
        return Vec::new();
    }
    hex::decode(text).unwrap_or_default()
}

fn latin1(data: &[u8]) -> String {
    let extra = data.iter().filter(|&&byte| byte >= 0x80).count();
    let mut out = String::with_capacity(data.len() + extra);
    for &byte in data {
        out.push(byte as char);
    }
    out
}

fn gbk_strict_valid(data: &[u8]) -> bool {
    let mut index = 0usize;
    while index < data.len() {
        let byte = data[index];
        if byte < 0x80 {
            index += 1;
            continue;
        }
        if (0x81..=0xFE).contains(&byte) {
            if index + 1 >= data.len() {
                return false;
            }
            let trail = data[index + 1];
            if !((0x40..=0x7E).contains(&trail) || (0x80..=0xFE).contains(&trail)) {
                return false;
            }
            index += 2;
        } else {
            return false;
        }
    }
    true
}

fn big5_strict_valid(data: &[u8]) -> bool {
    let mut index = 0usize;
    while index < data.len() {
        let byte = data[index];
        if byte < 0x80 {
            index += 1;
            continue;
        }
        if (0xA1..=0xF9).contains(&byte) {
            if index + 1 >= data.len() {
                return false;
            }
            let trail = data[index + 1];
            if !((0x40..=0x7E).contains(&trail) || (0xA1..=0xFE).contains(&trail)) {
                return false;
            }
            index += 2;
        } else {
            return false;
        }
    }
    true
}

/// Python-compatible strict GBK decode (``bytes.decode("gbk")``).
pub fn decode_gbk_strict(data: &[u8]) -> Option<String> {
    if !gbk_strict_valid(data) {
        return None;
    }
    let text = encoding_rs::GBK
        .decode_without_bom_handling_and_without_replacement(data)?
        .into_owned();
    if text
        .chars()
        .any(|ch| ('\u{E000}'..='\u{F8FF}').contains(&ch))
    {
        return None;
    }
    Some(text)
}

/// Python-compatible strict Big5 decode (``bytes.decode("big5")``).
pub fn decode_big5_strict(data: &[u8]) -> Option<String> {
    if !big5_strict_valid(data) {
        return None;
    }
    let text = encoding_rs::BIG5
        .decode_without_bom_handling_and_without_replacement(data)?
        .into_owned();
    if text
        .chars()
        .any(|ch| ('\u{E000}'..='\u{F8FF}').contains(&ch))
    {
        return None;
    }
    Some(text)
}

/// UTF-8 → GBK → Big5 → latin-1 text decoding (never fails).
pub fn to_text(data: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(data) {
        return text.to_string();
    }
    if let Some(text) = decode_gbk_strict(data) {
        return text;
    }
    if let Some(text) = decode_big5_strict(data) {
        return text;
    }
    latin1(data)
}

pub fn payload_text_bytes(data: &[u8]) -> String {
    to_text(data)
}

pub fn payload_text_hex(value: &str) -> String {
    to_text(&hex_to_bytes(value))
}

/// Fraction of bytes that look like real text (ASCII + tab/newline/CR).
pub fn printable_ratio(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let good = data
        .iter()
        .filter(|&&b| (32..127).contains(&b) || b == 9 || b == 10 || b == 13)
        .count();
    good as f64 / data.len() as f64
}

pub fn file_magic_bytes(head: &[u8]) -> &'static str {
    const SIGNATURES: &[(&[u8], &str)] = &[
        (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"\xff\xd8\xff", "JPEG image"),
        (b"GIF8", "GIF image"),
        (b"PK\x03\x04", "ZIP archive"),
        (b"%PDF", "PDF document"),
        (b"\x7fELF", "ELF executable"),
        (b"MZ", "PE executable"),
        (b"\x1f\x8b", "gzip data"),
        (b"BZh", "bzip2 data"),
        (b"7z\xbc\xaf\x27\x1c", "7z archive"),
        (b"Rar!\x1a\x07", "RAR archive"),
        (b"\x00\x00\x01\x00", "ICO image"),
        (b"ID3", "MP3 audio"),
        (b"\x00\x00\x00\x18ftyp", "MP4 video"),
    ];
    let head = if head.len() > 16 { &head[..16] } else { head };
    for (magic, name) in SIGNATURES {
        if head.starts_with(magic) {
            return name;
        }
    }
    if printable_ratio(head) > 0.9 {
        "text"
    } else {
        "binary"
    }
}

pub fn file_magic<P: AsRef<Path>>(path: P) -> String {
    match std::fs::read(path) {
        Ok(bytes) => file_magic_bytes(&bytes[..bytes.len().min(16)]).to_string(),
        Err(_) => "unknown".to_string(),
    }
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, Default)]
pub struct DnsAnswer {
    pub name: String,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub data: String,
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct DnsMessage {
    pub id: u16,
    pub flags: u16,
    pub is_response: bool,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsAnswer>,
    pub authorities: Vec<DnsAnswer>,
    pub additionals: Vec<DnsAnswer>,
}

pub fn dns_type_name(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        41 => "OPT",
        65 => "HTTPS",
        255 => "ANY",
        _ => "TYPE",
    }
}

fn read_dns_name(data: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut offset = start;
    let mut next_offset = start;
    let mut jumped = false;
    let mut jumps = 0;
    loop {
        if offset >= data.len() {
            return None;
        }
        let len = data[offset];
        if len == 0 {
            if !jumped {
                next_offset = offset + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if offset + 1 >= data.len() {
                return None;
            }
            let pointer = (((len & 0x3F) as usize) << 8) | data[offset + 1] as usize;
            if !jumped {
                next_offset = offset + 2;
                jumped = true;
            }
            jumps += 1;
            if jumps > 32 || pointer >= data.len() {
                return None;
            }
            offset = pointer;
            continue;
        }
        let len = len as usize;
        if offset + 1 + len > data.len() {
            return None;
        }
        let label = String::from_utf8_lossy(&data[offset + 1..offset + 1 + len]).to_string();
        labels.push(label);
        offset += 1 + len;
        if labels.len() > 128 {
            return None;
        }
    }
    Some((labels.join("."), next_offset))
}

fn parse_dns_answers(
    data: &[u8],
    offset: &mut usize,
    count: usize,
) -> Option<Vec<DnsAnswer>> {
    let mut answers = Vec::new();
    for _ in 0..count {
        let (name, next) = read_dns_name(data, *offset)?;
        *offset = next;
        if *offset + 10 > data.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([data[*offset], data[*offset + 1]]);
        let rclass = u16::from_be_bytes([data[*offset + 2], data[*offset + 3]]);
        let ttl = u32::from_be_bytes([
            data[*offset + 4],
            data[*offset + 5],
            data[*offset + 6],
            data[*offset + 7],
        ]);
        let rdlen = u16::from_be_bytes([data[*offset + 8], data[*offset + 9]]) as usize;
        *offset += 10;
        if *offset + rdlen > data.len() {
            return None;
        }
        let raw = data[*offset..*offset + rdlen].to_vec();
        let text = match rtype {
            1 if rdlen == 4 => Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]).to_string(),
            28 if rdlen == 16 => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&raw);
                Ipv6Addr::from(arr).to_string()
            }
            2 | 5 | 12 => read_dns_name(data, *offset)
                .map(|(value, _)| value)
                .unwrap_or_default(),
            15 if rdlen >= 3 => {
                let preference = u16::from_be_bytes([raw[0], raw[1]]);
                let exchange = read_dns_name(data, *offset + 2)
                    .map(|(value, _)| value)
                    .unwrap_or_default();
                format!("{preference} {exchange}")
            }
            16 => {
                let mut parts = Vec::new();
                let mut pos = 0usize;
                while pos < raw.len() {
                    let len = raw[pos] as usize;
                    if pos + 1 + len > raw.len() {
                        break;
                    }
                    parts.push(String::from_utf8_lossy(&raw[pos + 1..pos + 1 + len]).to_string());
                    pos += 1 + len;
                }
                parts.join("")
            }
            _ => hex::encode(&raw),
        };
        answers.push(DnsAnswer {
            name,
            rtype,
            rclass,
            ttl,
            data: text,
            raw,
        });
        *offset += rdlen;
    }
    Some(answers)
}

pub fn parse_dns(data: &[u8]) -> Option<DnsMessage> {
    if data.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([data[0], data[1]]);
    let flags = u16::from_be_bytes([data[2], data[3]]);
    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let ancount = u16::from_be_bytes([data[6], data[7]]) as usize;
    let nscount = u16::from_be_bytes([data[8], data[9]]) as usize;
    let arcount = u16::from_be_bytes([data[10], data[11]]) as usize;
    if qdcount > 64 || ancount > 1024 || nscount > 1024 || arcount > 1024 {
        return None;
    }
    let mut offset = 12usize;
    let mut questions = Vec::new();
    for _ in 0..qdcount {
        let (name, next) = read_dns_name(data, offset)?;
        offset = next;
        if offset + 4 > data.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let qclass = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        offset += 4;
        questions.push(DnsQuestion {
            name,
            qtype,
            qclass,
        });
    }
    let answers = parse_dns_answers(data, &mut offset, ancount)?;
    let authorities = parse_dns_answers(data, &mut offset, nscount)?;
    let additionals = parse_dns_answers(data, &mut offset, arcount)?;
    Some(DnsMessage {
        id,
        flags,
        is_response: flags & 0x8000 != 0,
        questions,
        answers,
        authorities,
        additionals,
    })
}

impl DnsMessage {
    pub fn summary(&self) -> String {
        let kind = if self.is_response {
            "Standard query response"
        } else {
            "Standard query"
        };
        let question = self
            .questions
            .first()
            .map(|q| format!("{} {}", dns_type_name(q.qtype), q.name))
            .unwrap_or_default();
        if self.is_response {
            let answer = self
                .answers
                .first()
                .map(|a| format!("{} {}", dns_type_name(a.rtype), a.data))
                .unwrap_or_default();
            if answer.is_empty() {
                format!("{kind} 0x{:04x} {question}", self.id)
            } else {
                format!("{kind} 0x{:04x} {question} {answer}", self.id)
            }
        } else {
            format!("{kind} 0x{:04x} {question}", self.id)
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct HttpMessage {
    pub is_request: bool,
    pub method: String,
    pub uri: String,
    pub version: String,
    pub status_code: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpMessage {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn host(&self) -> String {
        self.header("host").unwrap_or("").to_string()
    }

    pub fn authorization(&self) -> String {
        self.header("authorization").unwrap_or("").to_string()
    }

    pub fn cookie(&self) -> String {
        self.header("cookie").unwrap_or("").to_string()
    }

    pub fn user_agent(&self) -> String {
        self.header("user-agent").unwrap_or("").to_string()
    }

    pub fn content_type(&self) -> String {
        self.header("content-type").unwrap_or("").to_string()
    }

    pub fn referer(&self) -> String {
        self.header("referer").unwrap_or("").to_string()
    }

    pub fn full_uri(&self) -> String {
        if self.uri.starts_with("http://") || self.uri.starts_with("https://") {
            return self.uri.clone();
        }
        let host = self.host();
        if host.is_empty() {
            self.uri.clone()
        } else {
            format!("http://{}{}", host, self.uri)
        }
    }
}

fn find_header_end(data: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((pos, 4));
    }
    data.windows(2)
        .position(|w| w == b"\n\n")
        .map(|pos| (pos, 2))
}

fn parse_http_at(data: &[u8]) -> Option<(HttpMessage, usize)> {
    let (head_end, sep_len) = find_header_end(data)?;
    let head = std::str::from_utf8(&data[..head_end]).ok()?;
    let mut lines = head.split('\n').map(|line| line.trim_end_matches('\r'));
    let first = lines.next()?;
    let mut message = HttpMessage::default();
    if let Some(rest) = first.strip_prefix("HTTP/") {
        let mut parts = rest.splitn(2, ' ');
        message.version = format!("HTTP/{}", parts.next().unwrap_or(""));
        let status_part = parts.next().unwrap_or("");
        let mut status_iter = status_part.splitn(2, ' ');
        message.status_code = status_iter.next().unwrap_or("").parse::<u16>().ok()?;
        message.reason = status_iter.next().unwrap_or("").to_string();
        message.is_request = false;
    } else {
        let mut parts = first.split_whitespace();
        let method = parts.next()?;
        if !method.chars().all(|ch| ch.is_ascii_uppercase()) || method.is_empty() {
            return None;
        }
        message.is_request = true;
        message.method = method.to_string();
        message.uri = parts.next().unwrap_or("").to_string();
        message.version = parts.next().unwrap_or("").to_string();
    }
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            message
                .headers
                .push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let body_start = head_end + sep_len;
    let content_length = message
        .header("content-length")
        .and_then(|value| value.trim().parse::<usize>().ok());
    let remaining = data.len().saturating_sub(body_start);
    let body_len = match content_length {
        Some(length) => length.min(remaining),
        None => remaining,
    };
    message.body = data[body_start..body_start + body_len].to_vec();
    let consumed = body_start + body_len;
    Some((message, consumed))
}

/// Parse one HTTP request/response message from the start of ``data``.
pub fn parse_http(data: &[u8]) -> Option<HttpMessage> {
    parse_http_at(data).map(|(message, _)| message)
}

/// Parse all HTTP messages contained in a TCP payload (best effort).
pub fn extract_http_messages(data: &[u8]) -> Vec<HttpMessage> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let slice = &data[offset..];
        if slice.iter().all(|b| b.is_ascii_whitespace()) {
            break;
        }
        match parse_http_at(slice) {
            Some((message, consumed)) if consumed > 0 => {
                out.push(message);
                offset += consumed;
            }
            _ => break,
        }
    }
    out
}

fn looks_like_http(data: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ",
        b"TRACE ", b"HTTP/",
    ];
    PREFIXES.iter().any(|prefix| data.starts_with(prefix))
}

// ---------------------------------------------------------------------------
// Packet decoding
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct DecodedPacket {
    pub frame: u64,
    pub timestamp: f64,
    pub linktype: u32,
    pub protocol: String,
    pub info: String,
    pub src: String,
    pub dst: String,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub l3: String,
    pub l4: String,
    pub payload: Vec<u8>,
    pub tcp_payload: Vec<u8>,
    pub udp_payload: Vec<u8>,
    pub data_payload: Vec<u8>,
    pub http: Option<HttpMessage>,
    pub http_messages: Vec<HttpMessage>,
    pub dns: Option<DnsMessage>,
}

fn ipv4_to_string(bytes: &[u8]) -> String {
    if bytes.len() < 4 {
        return String::new();
    }
    Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()
}

fn ipv6_to_string(bytes: &[u8]) -> String {
    if bytes.len() < 16 {
        return String::new();
    }
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&bytes[..16]);
    Ipv6Addr::from(arr).to_string()
}

fn mac_to_string(bytes: &[u8]) -> String {
    if bytes.len() < 6 {
        return String::new();
    }
    bytes[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Decode one raw packet into protocol/payload views.
pub fn decode_packet(packet: &Packet) -> DecodedPacket {
    let mut out = DecodedPacket {
        frame: packet.frame,
        timestamp: packet.timestamp,
        linktype: packet.linktype,
        ..Default::default()
    };
    let data = &packet.data;
    let mut l3_offset: Option<usize> = None;
    let mut ethertype: u16 = 0;
    match packet.linktype {
        1 => {
            if data.len() < 14 {
                out.protocol = "Ethernet".into();
                out.data_payload = data.clone();
                out.payload = data.clone();
                return out;
            }
            ethertype = u16::from_be_bytes([data[12], data[13]]);
            let mut offset = 14usize;
            while matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) && offset + 4 <= data.len() {
                ethertype = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
                offset += 4;
            }
            l3_offset = Some(offset);
        }
        101 | 228 => {
            l3_offset = Some(0);
            if !data.is_empty() {
                ethertype = match data[0] >> 4 {
                    4 => 0x0800,
                    6 => 0x86DD,
                    _ => 0,
                };
            }
        }
        113 => {
            if data.len() >= 16 {
                ethertype = u16::from_be_bytes([data[14], data[15]]);
                l3_offset = Some(16);
            }
        }
        _ => {
            out.protocol = "DATA".into();
            out.data_payload = data.clone();
            out.payload = data.clone();
            return out;
        }
    }
    let Some(offset) = l3_offset else {
        out.protocol = "Ethernet".into();
        return out;
    };
    if offset >= data.len() {
        out.protocol = "Ethernet".into();
        return out;
    }
    match ethertype {
        0x0806 => decode_arp(&data[offset..], &mut out),
        0x0800 => decode_ipv4(&data[offset..], &mut out),
        0x86dd => decode_ipv6(&data[offset..], &mut out),
        _ => {
            out.protocol = "DATA".into();
            out.data_payload = data[offset..].to_vec();
            out.payload = out.data_payload.clone();
        }
    }
    out
}

fn decode_arp(data: &[u8], out: &mut DecodedPacket) {
    out.protocol = "ARP".into();
    out.l3 = "ARP".into();
    if data.len() < 28 {
        out.info = "ARP".into();
        return;
    }
    let op = u16::from_be_bytes([data[6], data[7]]);
    let sender_mac = mac_to_string(&data[8..14]);
    let sender_ip = ipv4_to_string(&data[14..18]);
    let target_mac = mac_to_string(&data[18..24]);
    let target_ip = ipv4_to_string(&data[24..28]);
    out.src = sender_ip.clone();
    out.dst = target_ip.clone();
    out.info = match op {
        1 => format!("Who has {target_ip}? Tell {sender_ip}"),
        2 => format!("{sender_ip} is at {sender_mac}"),
        _ => format!("ARP op {op} {sender_ip} -> {target_ip}"),
    };
    let _ = target_mac;
}

fn decode_ipv4(data: &[u8], out: &mut DecodedPacket) {
    if data.len() < 20 {
        out.protocol = "IPv4".into();
        out.l3 = "IPv4".into();
        return;
    }
    let ihl = ((data[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > data.len() {
        out.protocol = "IPv4".into();
        out.l3 = "IPv4".into();
        return;
    }
    let total_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let protocol = data[9];
    let src = ipv4_to_string(&data[12..16]);
    let dst = ipv4_to_string(&data[16..20]);
    out.src = src;
    out.dst = dst;
    out.l3 = "IPv4".into();
    let end = if total_len >= ihl && total_len <= data.len() {
        total_len
    } else {
        data.len()
    };
    let payload = &data[ihl..end];
    let frag_offset = u16::from_be_bytes([data[6], data[7]]) & 0x1fff;
    if frag_offset != 0 {
        out.protocol = "IPv4".into();
        out.data_payload = payload.to_vec();
        out.payload = payload.to_vec();
        out.info = format!("Fragmented IP protocol {protocol}");
        return;
    }
    match protocol {
        6 => decode_tcp(payload, out),
        17 => decode_udp(payload, out),
        1 => decode_icmp(payload, out),
        _ => {
            out.protocol = "IP".into();
            out.data_payload = payload.to_vec();
            out.payload = payload.to_vec();
            out.info = format!("IP protocol {protocol}");
        }
    }
}

fn decode_ipv6(data: &[u8], out: &mut DecodedPacket) {
    if data.len() < 40 {
        out.protocol = "IPv6".into();
        out.l3 = "IPv6".into();
        return;
    }
    let payload_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    let mut next_header = data[6];
    out.src = ipv6_to_string(&data[8..24]);
    out.dst = ipv6_to_string(&data[24..40]);
    out.l3 = "IPv6".into();
    let end = (40 + payload_len).min(data.len());
    let mut offset = 40usize;
    let mut hops = 0;
    loop {
        hops += 1;
        if hops > 8 || offset >= end {
            break;
        }
        match next_header {
            0 | 43 | 60 => {
                if offset + 2 > end {
                    break;
                }
                let hdr_len = (data[offset + 1] as usize + 1) * 8;
                next_header = data[offset];
                offset += hdr_len;
            }
            44 => {
                if offset + 8 > end {
                    break;
                }
                next_header = data[offset];
                let frag = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
                offset += 8;
                if frag & 0xfff8 != 0 {
                    out.protocol = "IPv6".into();
                    out.data_payload = data[offset.min(end)..end].to_vec();
                    out.payload = out.data_payload.clone();
                    return;
                }
            }
            51 => {
                if offset + 2 > end {
                    break;
                }
                let hdr_len = (data[offset + 1] as usize + 2) * 4;
                next_header = data[offset];
                offset += hdr_len;
            }
            _ => break,
        }
    }
    if offset > end {
        offset = end;
    }
    let payload = &data[offset..end];
    match next_header {
        6 => decode_tcp(payload, out),
        17 => decode_udp(payload, out),
        58 => decode_icmpv6(payload, out),
        _ => {
            out.protocol = "IPv6".into();
            out.data_payload = payload.to_vec();
            out.payload = payload.to_vec();
        }
    }
}

fn decode_tcp(data: &[u8], out: &mut DecodedPacket) {
    out.l4 = "TCP".into();
    if data.len() < 20 {
        out.protocol = "TCP".into();
        return;
    }
    let sport = u16::from_be_bytes([data[0], data[1]]);
    let dport = u16::from_be_bytes([data[2], data[3]]);
    let doff = ((data[12] >> 4) as usize) * 4;
    out.src_port = Some(sport);
    out.dst_port = Some(dport);
    if doff < 20 || doff > data.len() {
        out.protocol = "TCP".into();
        return;
    }
    let payload = data[doff..].to_vec();
    out.tcp_payload = payload.clone();
    out.payload = payload.clone();
    if payload.is_empty() {
        out.protocol = "TCP".into();
        out.info = format!("{sport} → {dport} [ACK] Seq=0");
        return;
    }
    let is_dns_port = sport == 53 || dport == 53;
    if is_dns_port && payload.len() >= 14 {
        let dns_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        if dns_len + 2 <= payload.len() {
            if let Some(dns) = parse_dns(&payload[2..2 + dns_len]) {
                out.info = dns.summary();
                out.protocol = "DNS".into();
                out.dns = Some(dns);
                return;
            }
        }
    }
    if looks_like_http(&payload) {
        let messages = extract_http_messages(&payload);
        if let Some(first) = messages.first() {
            if first.is_request {
                out.info = format!("{} {} {}", first.method, first.uri, first.version);
            } else {
                out.info = format!("{} {} {}", first.version, first.status_code, first.reason);
            }
            out.protocol = "HTTP".into();
            out.http = Some(first.clone());
            out.http_messages = messages;
            return;
        }
    }
    if matches!(sport, 443 | 8443) || matches!(dport, 443 | 8443) {
        out.protocol = "TLS".into();
        out.info = format!("{sport} → {dport} TLS");
        return;
    }
    out.protocol = "TCP".into();
    out.info = format!("{sport} → {dport} Len={}", payload.len());
}

fn decode_udp(data: &[u8], out: &mut DecodedPacket) {
    out.l4 = "UDP".into();
    if data.len() < 8 {
        out.protocol = "UDP".into();
        return;
    }
    let sport = u16::from_be_bytes([data[0], data[1]]);
    let dport = u16::from_be_bytes([data[2], data[3]]);
    let udp_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    out.src_port = Some(sport);
    out.dst_port = Some(dport);
    let end = if udp_len >= 8 && udp_len <= data.len() {
        udp_len
    } else {
        data.len()
    };
    let payload = data[8..end].to_vec();
    out.udp_payload = payload.clone();
    out.payload = payload.clone();
    if matches!(sport, 53 | 5353 | 5355) || matches!(dport, 53 | 5353 | 5355) {
        if let Some(dns) = parse_dns(&payload) {
            out.info = dns.summary();
            out.protocol = "DNS".into();
            out.dns = Some(dns);
            return;
        }
    }
    if matches!(sport, 443 | 8443) || matches!(dport, 443 | 8443) {
        out.protocol = "QUIC".into();
        out.info = format!("{sport} → {dport} QUIC");
        return;
    }
    out.protocol = "UDP".into();
    out.info = format!("{sport} → {dport} Len={}", payload.len());
}

fn decode_icmp(data: &[u8], out: &mut DecodedPacket) {
    out.protocol = "ICMP".into();
    out.l4 = "ICMP".into();
    if data.len() < 8 {
        return;
    }
    let icmp_type = data[0];
    let code = data[1];
    let rest = &data[8..];
    out.data_payload = rest.to_vec();
    out.payload = rest.to_vec();
    let id = u16::from_be_bytes([data[4], data[5]]);
    let seq = u16::from_be_bytes([data[6], data[7]]);
    out.info = match icmp_type {
        8 => format!("Echo (ping) request  id=0x{id:04x}, seq={seq}"),
        0 => format!("Echo (ping) reply    id=0x{id:04x}, seq={seq}"),
        _ => format!("ICMP type {icmp_type} code {code}"),
    };
}

fn decode_icmpv6(data: &[u8], out: &mut DecodedPacket) {
    out.protocol = "ICMPv6".into();
    out.l4 = "ICMPv6".into();
    if data.len() < 8 {
        return;
    }
    let icmp_type = data[0];
    let code = data[1];
    let rest = &data[8..];
    out.data_payload = rest.to_vec();
    out.payload = rest.to_vec();
    out.info = match icmp_type {
        128 => "Echo (ping) request".to_string(),
        129 => "Echo (ping) reply".to_string(),
        _ => format!("ICMPv6 type {icmp_type} code {code}"),
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn hex_to_bytes_is_tolerant_like_python() {
        assert_eq!(hex_to_bytes("0x41"), b"A");
        assert_eq!(hex_to_bytes("41"), b"A");
        assert_eq!(hex_to_bytes("4:1"), b"A");
        assert_eq!(hex_to_bytes("41 "), b"A");
        assert_eq!(hex_to_bytes("0x1301,0xc02f"), vec![0x13, 0x01, 0xc0, 0x2f]);
        assert_eq!(hex_to_bytes("0x"), Vec::<u8>::new());
        assert_eq!(hex_to_bytes("414"), Vec::<u8>::new());
        assert_eq!(hex_to_bytes("zz"), Vec::<u8>::new());
        assert_eq!(hex_to_bytes(""), Vec::<u8>::new());
        assert_eq!(hex_to_bytes("46 4c 41 47"), b"FLAG");
    }

    #[test]
    fn text_and_printable_helpers() {
        assert_eq!(to_text(b"hello"), "hello");
        assert_eq!(to_text(&[0xff, 0xfe]), "\u{00ff}\u{00fe}");
        assert_eq!(printable_ratio(b"abcd"), 1.0);
        assert_eq!(printable_ratio(&[0, 1, 2]), 0.0);
        assert_eq!(printable_ratio(b"a\t\n\r"), 1.0);
        assert_eq!(printable_ratio(&[]), 0.0);
        assert_eq!(payload_text_hex("666c6167"), "flag");
        assert_eq!(file_magic_bytes(b"\x89PNG\r\n\x1a\n...."), "PNG image");
        assert_eq!(file_magic_bytes(b"hello world"), "text");
        assert_eq!(file_magic_bytes(&[0, 1, 2, 3]), "binary");
    }

    #[test]
    fn classic_pcap_roundtrip_le_and_be() {
        let dir = tempfile::tempdir().unwrap();
        for (magic, endian) in [
            ([0xd4u8, 0xc3, 0xb2, 0xa1], "le"),
            ([0xa1u8, 0xb2, 0xc3, 0xd4], "be"),
        ] {
            let path = dir.path().join(format!("t_{endian}.pcap"));
            let mut file = std::fs::File::create(&path).unwrap();
            file.write_all(&magic).unwrap();
            let mut header = Vec::new();
            if endian == "le" {
                header.extend_from_slice(&2u16.to_le_bytes());
                header.extend_from_slice(&4u16.to_le_bytes());
                header.extend_from_slice(&0u32.to_le_bytes());
                header.extend_from_slice(&0u32.to_le_bytes());
                header.extend_from_slice(&65535u32.to_le_bytes());
                header.extend_from_slice(&1u32.to_le_bytes());
            } else {
                header.extend_from_slice(&2u16.to_be_bytes());
                header.extend_from_slice(&4u16.to_be_bytes());
                header.extend_from_slice(&0u32.to_be_bytes());
                header.extend_from_slice(&0u32.to_be_bytes());
                header.extend_from_slice(&65535u32.to_be_bytes());
                header.extend_from_slice(&1u32.to_be_bytes());
            }
            file.write_all(&header).unwrap();
            let payload = b"abcd";
            if endian == "le" {
                file.write_all(&100u32.to_le_bytes()).unwrap();
                file.write_all(&250000u32.to_le_bytes()).unwrap();
                file.write_all(&(payload.len() as u32).to_le_bytes()).unwrap();
                file.write_all(&(payload.len() as u32).to_le_bytes()).unwrap();
            } else {
                file.write_all(&100u32.to_be_bytes()).unwrap();
                file.write_all(&250000u32.to_be_bytes()).unwrap();
                file.write_all(&(payload.len() as u32).to_be_bytes()).unwrap();
                file.write_all(&(payload.len() as u32).to_be_bytes()).unwrap();
            }
            file.write_all(payload).unwrap();
            let packets = read_packets(&path).unwrap();
            assert_eq!(packets.len(), 1);
            assert_eq!(packets[0].frame, 1);
            assert_eq!(packets[0].linktype, 1);
            assert_eq!(packets[0].data, payload);
            assert!((packets[0].timestamp - 100.25).abs() < 1e-6);
        }
    }

    #[test]
    fn pcapng_roundtrip_with_idb_and_epb() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.pcapng");
        let mut buf: Vec<u8> = Vec::new();
        // SHB
        let mut shb_body = Vec::new();
        shb_body.extend_from_slice(&0x1A2B3C4Du32.to_le_bytes());
        shb_body.extend_from_slice(&1u16.to_le_bytes());
        shb_body.extend_from_slice(&0u16.to_le_bytes());
        shb_body.extend_from_slice(&(-1i64).to_le_bytes());
        let shb_len = 12 + shb_body.len() as u32;
        buf.extend_from_slice(&0x0A0D0D0Au32.to_le_bytes());
        buf.extend_from_slice(&shb_len.to_le_bytes());
        buf.extend_from_slice(&shb_body);
        buf.extend_from_slice(&shb_len.to_le_bytes());
        // IDB
        let mut idb_body = Vec::new();
        idb_body.extend_from_slice(&1u16.to_le_bytes());
        idb_body.extend_from_slice(&0u16.to_le_bytes());
        idb_body.extend_from_slice(&65535u32.to_le_bytes());
        // option if_tsresol = 9
        idb_body.extend_from_slice(&9u16.to_le_bytes());
        idb_body.extend_from_slice(&1u16.to_le_bytes());
        idb_body.extend_from_slice(&[9u8, 0, 0, 0]);
        idb_body.extend_from_slice(&0u16.to_le_bytes());
        idb_body.extend_from_slice(&0u16.to_le_bytes());
        let idb_len = 12 + idb_body.len() as u32;
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&idb_len.to_le_bytes());
        buf.extend_from_slice(&idb_body);
        buf.extend_from_slice(&idb_len.to_le_bytes());
        // EPB with 2 packets
        let payload = b"hello";
        let mut epb_body = Vec::new();
        epb_body.extend_from_slice(&0u32.to_le_bytes());
        let raw_ts: u64 = 123_000_000_000; // 123 s with nanosecond resolution
        epb_body.extend_from_slice(&((raw_ts >> 32) as u32).to_le_bytes());
        epb_body.extend_from_slice(&(raw_ts as u32).to_le_bytes());
        epb_body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        epb_body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        epb_body.extend_from_slice(payload);
        epb_body.extend_from_slice(&[0, 0, 0]);
        let epb_len = 12 + epb_body.len() as u32;
        buf.extend_from_slice(&6u32.to_le_bytes());
        buf.extend_from_slice(&epb_len.to_le_bytes());
        buf.extend_from_slice(&epb_body);
        buf.extend_from_slice(&epb_len.to_le_bytes());
        // SPB
        let spb_payload = b"xyz";
        let mut spb_body = Vec::new();
        spb_body.extend_from_slice(&3u32.to_le_bytes());
        spb_body.extend_from_slice(spb_payload);
        spb_body.push(0);
        let spb_len = 12 + spb_body.len() as u32;
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&spb_len.to_le_bytes());
        buf.extend_from_slice(&spb_body);
        buf.extend_from_slice(&spb_len.to_le_bytes());
        std::fs::write(&path, &buf).unwrap();
        let packets = read_packets(&path).unwrap();
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].frame, 1);
        assert_eq!(packets[0].data, b"hello");
        assert_eq!(packets[0].linktype, 1);
        assert!((packets[0].timestamp - 123.0).abs() < 1e-6);
        assert_eq!(packets[1].frame, 2);
        assert_eq!(packets[1].data, b"xyz");
    }

    #[test]
    fn dns_parser_extracts_question_and_answer() {
        // Build a small DNS query for flag.example.com
        let mut dns = Vec::new();
        dns.extend_from_slice(&0x1234u16.to_be_bytes());
        dns.extend_from_slice(&0x0100u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        for label in ["flag", "example", "com"] {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        let message = parse_dns(&dns).unwrap();
        assert!(!message.is_response);
        assert_eq!(message.questions[0].name, "flag.example.com");
        assert_eq!(message.questions[0].qtype, 1);
        assert_eq!(message.summary(), "Standard query 0x1234 A flag.example.com");
    }

    #[test]
    fn http_parser_extracts_request() {
        let raw = b"GET /admin/ HTTP/1.1\r\nHost: ctf.local\r\nAuthorization: Basic YWRtaW46cGFzcw==\r\n\r\n";
        let message = parse_http(raw).unwrap();
        assert!(message.is_request);
        assert_eq!(message.method, "GET");
        assert_eq!(message.uri, "/admin/");
        assert_eq!(message.host(), "ctf.local");
        assert_eq!(message.authorization(), "Basic YWRtaW46cGFzcw==");
        assert_eq!(message.full_uri(), "http://ctf.local/admin/");
    }

    #[test]
    fn decodes_ethernet_ipv4_icmp_payload() {
        // Ethernet + IPv4 + ICMP echo request with "flag{x}" payload.
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0u8; 12]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let mut ip = vec![0x45, 0x00];
        let total = (20 + 8 + 7) as u16;
        ip.extend_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&[0, 0, 0, 0, 64, 1, 0, 0]);
        ip.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
        frame.extend_from_slice(b"flag{x}");
        let packet = Packet {
            frame: 1,
            timestamp: 0.0,
            ts_sec: 0,
            ts_nsec: 0,
            linktype: 1,
            data: frame,
            orig_len: 0,
            interface: 0,
        };
        let decoded = decode_packet(&packet);
        assert_eq!(decoded.protocol, "ICMP");
        assert_eq!(decoded.src, "10.0.0.1");
        assert_eq!(decoded.dst, "10.0.0.2");
        assert_eq!(decoded.data_payload, b"flag{x}");
        assert_eq!(decoded.payload, b"flag{x}");
    }

    fn write_pcap_frames(path: &Path, frames: &[Vec<u8>]) {
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&0xA1B2C3D4u32.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&65535u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        for frame in frames {
            buf.extend_from_slice(&1u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            buf.extend_from_slice(frame);
        }
        std::fs::write(path, buf).unwrap();
    }

    fn ethernet_ipv4(protocol: u8, transport: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0u8; 12]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let total = (20 + transport.len()) as u16;
        frame.push(0x45);
        frame.push(0);
        frame.extend_from_slice(&total.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0x40, 0, 64, protocol, 0, 0]);
        frame.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        frame.extend_from_slice(transport);
        frame
    }

    #[test]
    fn count_frames_fast_and_transport_scan() {
        let dir = tempfile::tempdir().unwrap();
        let udp = ethernet_ipv4(17, &[0x9c, 0x40, 0x00, 0x35, 0x00, 0x0a, 0x00, 0x00, 1, 2]);
        let tcp = ethernet_ipv4(6, &[0x00, 0x50, 0x00, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0]);
        let path = dir.path().join("udp.pcap");
        write_pcap_frames(&path, &[udp.clone(), udp.clone()]);
        assert_eq!(count_frames_fast(&path), Some(2));
        assert_eq!(count_packets(&path), 2);
        let scan = scan_transport(&path).unwrap();
        assert!(!scan.any_tcp);
        assert!(!scan.ambiguous);
        let tcp_path = dir.path().join("tcp.pcap");
        write_pcap_frames(&tcp_path, &[udp, tcp]);
        let scan = scan_transport(&tcp_path).unwrap();
        assert!(scan.any_tcp);
        // Unknown UDP (e.g. VXLAN port 4789) may tunnel inner HTTP and must
        // stay on the conservative fallback path.
        let vxlan = ethernet_ipv4(17, &[0x12, 0xb5, 0x12, 0xb5, 0x00, 0x0a, 0x00, 0x00, 1, 2]);
        let vxlan_path = dir.path().join("vxlan.pcap");
        write_pcap_frames(&vxlan_path, &[vxlan]);
        let scan = scan_transport(&vxlan_path).unwrap();
        assert!(!scan.any_tcp);
        assert!(scan.ambiguous);
        let raw = std::fs::read(&path).unwrap();
        std::fs::write(&path, &raw[..raw.len() - 1]).unwrap();
        assert_eq!(count_frames_fast(&path), None);
        assert_eq!(scan_transport(&path), None);
    }

    fn udp_frame(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut udp = Vec::with_capacity(8 + payload.len());
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(payload);
        ethernet_ipv4(17, &udp)
    }

    fn ipv4_header_with_checksum(protocol: u8, total_len: u16, frag: u16) -> Vec<u8> {
        let mut header = vec![
            0x45, 0x00, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        header[2..4].copy_from_slice(&total_len.to_be_bytes());
        header[6..8].copy_from_slice(&frag.to_be_bytes());
        let mut sum: u32 = 0;
        for chunk in header.chunks(2) {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let checksum = !(sum as u16);
        header[10..12].copy_from_slice(&checksum.to_be_bytes());
        header
    }

    fn inner_ipv4_tcp(frag: u16) -> Vec<u8> {
        let mut packet = ipv4_header_with_checksum(6, 40, frag);
        packet.extend_from_slice(&[
            0x00, 0x50, 0x00, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0,
        ]);
        packet
    }

    fn inner_ipv6_tcp() -> Vec<u8> {
        let mut packet = vec![0x60, 0, 0, 0, 0, 20, 6, 64];
        packet.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]);
        packet.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ]);
        packet.extend_from_slice(&[
            0x00, 0x50, 0x00, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0,
        ]);
        packet
    }

    fn inner_ethernet_ipv4_tcp() -> Vec<u8> {
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&inner_ipv4_tcp(0));
        frame
    }

    fn scan_single(frame: &[u8]) -> TransportScan {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("single.pcap");
        write_pcap_frames(&path, &[frame.to_vec()]);
        scan_transport(&path).unwrap()
    }

    #[test]
    fn transport_scan_refines_unknown_udp_payloads() {
        let plaintext = b"GET / HTTP/1.1\r\nHost: bench.local\r\n\r\n";
        let lowercase_http = b"http/1.1 200 OK\r\nContent-Length: 0\r\nHost: bench.local\r\n\r\n";
        assert!(lowercase_http.len() >= 40);
        for frame in [
            udp_frame(40001, 40002, plaintext),
            udp_frame(40001, 80, plaintext),
            udp_frame(40001, 40002, lowercase_http),
            udp_frame(40001, 40002, b""),
            udp_frame(40001, 40002, b"hi"),
        ] {
            let scan = scan_single(&frame);
            assert!(!scan.any_tcp);
            assert!(
                !scan.ambiguous,
                "plaintext/short UDP payload must not be treated as a tunnel"
            );
        }
        for frame in [
            udp_frame(40001, 40002, &inner_ipv4_tcp(0)),
            udp_frame(40001, 40002, &inner_ipv6_tcp()),
            udp_frame(40001, 40002, &inner_ipv4_tcp(0x2000)),
            udp_frame(40001, 40002, &inner_ethernet_ipv4_tcp()),
        ] {
            let scan = scan_single(&frame);
            assert!(!scan.any_tcp);
            assert!(
                scan.ambiguous,
                "inner IP/TCP UDP payload must stay on the conservative fallback"
            );
        }
        let mut offloaded = inner_ipv4_tcp(0);
        offloaded[10..12].copy_from_slice(&[0, 0]);
        assert!(scan_single(&udp_frame(40001, 40002, &offloaded)).ambiguous);
        let mut bad_frag = inner_ipv4_tcp(0x2000);
        bad_frag[10..12].copy_from_slice(&[0, 0]);
        assert!(scan_single(&udp_frame(40001, 40002, &bad_frag)).ambiguous);
        let mut truncated_inner = ipv4_header_with_checksum(6, 1500, 0);
        truncated_inner.extend_from_slice(&[0u8; 200]);
        let frame = udp_frame(40001, 40002, &truncated_inner);
        assert!(frame.len() > 256);
        assert!(scan_single(&frame).ambiguous);
        for port in [4789u16, 8472, 6081, 2152, 3544, 1701, 4500, 51820] {
            for payload in [&b""[..], &b"GET / HTTP/1.1\r\n\r\n"[..], &b"xx"[..]] {
                assert!(
                    scan_single(&udp_frame(40001, port, payload)).ambiguous,
                    "tunnel port {port} must stay ambiguous"
                );
                assert!(
                    scan_single(&udp_frame(port, 40001, payload)).ambiguous,
                    "tunnel port {port} must stay ambiguous"
                );
            }
        }
        let scan = scan_single(&udp_frame(40001, 53, &inner_ipv4_tcp(0)));
        assert!(!scan.any_tcp);
        assert!(!scan.ambiguous);
    }
}
