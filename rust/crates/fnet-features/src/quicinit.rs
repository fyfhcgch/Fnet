//! QUIC Initial forensics without a keylog (RFC 9000 / 9001 / 9369).
//!
//! Port of ``fnet/utils/quicinit.py``.

use std::collections::HashMap;

use crate::crypto_w1f as crypto;
use crate::tlsdeep::{self, Hello};

pub const QUIC_V1: u32 = 0x00000001;
pub const QUIC_V2: u32 = 0x6B3343CF;
pub const QUIC_V2_DRAFT: u32 = 0x709A50C4;
pub const DRAFT_29: u32 = 0xFF00001D;

pub const QUIC_V2_VERSIONS: &[u32] = &[QUIC_V2, QUIC_V2_DRAFT];

pub const QUIC_INITIAL_SALTS: &[(u32, &str)] = &[
    (QUIC_V1, "38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
    (QUIC_V2, "0dede3def700a6db819381be6e269dcbf9bd2ed9"),
    (QUIC_V2_DRAFT, "0dede3def700a6db819381be6e269dcbf9bd2ed9"),
    (DRAFT_29, "afbfec289943d24c9a5e5fee14bd0efa5dfab56f"),
];

pub const RETRY_INTEGRITY: &[(u32, (&str, &str))] = &[
    (
        QUIC_V1,
        ("be0c690b9f66575a1d766b54e368c84e", "461599d35d632bf2239825bb"),
    ),
    (
        QUIC_V2,
        ("8fb4b01b56ac48e260fbcbcead7ccc92", "d86969bc2d7c6d9990efb04a"),
    ),
];

pub fn version_name(version: u32) -> String {
    tlsdeep::quic_version_name_num(version)
}

// ---------------------------------------------------------------------------
// HKDF (RFC 8446 §7.1)
// ---------------------------------------------------------------------------

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    crypto::hmac_sha256(salt, ikm)
}

pub fn hkdf_expand(secret: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut block: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < length {
        let mut input = block.clone();
        input.extend_from_slice(info);
        input.push(counter);
        block = crypto::hmac_sha256(secret, &input);
        out.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    out.truncate(length);
    out
}

pub fn hkdf_expand_label(
    secret: &[u8],
    label: &str,
    length: usize,
    context: &[u8],
) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let mut info = Vec::new();
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(secret, &info, length)
}

#[derive(Debug, Clone)]
pub struct InitialKeys {
    pub secret: Vec<u8>,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub hp: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct InitialSecrets {
    pub client: InitialKeys,
    pub server: InitialKeys,
}

fn salt_for(version: u32) -> Option<Vec<u8>> {
    QUIC_INITIAL_SALTS
        .iter()
        .find(|(value, _)| *value == version)
        .and_then(|(_, text)| hex::decode(text).ok())
}

pub fn initial_secrets(version: u32, dcid: &[u8]) -> Result<InitialSecrets, String> {
    let Some(salt) = salt_for(version) else {
        return Err(format!("不支持的 QUIC 版本: 0x{version:08x}"));
    };
    let prefix = if QUIC_V2_VERSIONS.contains(&version) {
        "quicv2 "
    } else {
        "quic "
    };
    let initial_secret = hkdf_extract(&salt, dcid);
    let build = |role: &str| InitialKeys {
        secret: hkdf_expand_label(&initial_secret, &format!("{role} in"), 32, &[]),
        key: hkdf_expand_label(
            &hkdf_expand_label(&initial_secret, &format!("{role} in"), 32, &[]),
            &format!("{prefix}key"),
            16,
            &[],
        ),
        iv: hkdf_expand_label(
            &hkdf_expand_label(&initial_secret, &format!("{role} in"), 32, &[]),
            &format!("{prefix}iv"),
            12,
            &[],
        ),
        hp: hkdf_expand_label(
            &hkdf_expand_label(&initial_secret, &format!("{role} in"), 32, &[]),
            &format!("{prefix}hp"),
            16,
            &[],
        ),
    };
    Ok(InitialSecrets {
        client: build("client"),
        server: build("server"),
    })
}

// ---------------------------------------------------------------------------
// Long header parsing
// ---------------------------------------------------------------------------

fn varint(data: &[u8], offset: usize) -> Option<(u64, usize)> {
    if offset >= data.len() {
        return None;
    }
    let first = data[offset];
    let length = 1usize << (first >> 6);
    if offset + length > data.len() {
        return None;
    }
    let mut value = (first & 0x3F) as u64;
    for index in 1..length {
        value = (value << 8) | data[offset + index] as u64;
    }
    Some((value, offset + length))
}

#[derive(Debug, Clone, Default)]
pub struct LongHeader {
    pub packet_type: String,
    pub version: u32,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub token: Vec<u8>,
    pub pn_offset: usize,
    pub payload_len: u64,
    pub packet_end: usize,
}

pub fn parse_long_header(packet: &[u8]) -> Option<LongHeader> {
    if packet.len() < 6 || packet[0] & 0x80 == 0 {
        return None;
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    if version == 0 {
        let mut offset = 5usize;
        let dcid_len = *packet.get(offset)? as usize;
        offset += 1;
        if offset + dcid_len > packet.len() {
            return None;
        }
        let dcid = packet[offset..offset + dcid_len].to_vec();
        offset += dcid_len;
        let scid_len = *packet.get(offset)? as usize;
        offset += 1;
        if offset + scid_len > packet.len() {
            return None;
        }
        let scid = packet[offset..offset + scid_len].to_vec();
        offset += scid_len;
        return Some(LongHeader {
            packet_type: "Version Negotiation".to_string(),
            version: 0,
            dcid,
            scid,
            token: Vec::new(),
            pn_offset: offset,
            payload_len: (packet.len() - offset) as u64,
            packet_end: packet.len(),
        });
    }
    let type_bits = (packet[0] >> 4) & 0x03;
    let packet_type = if QUIC_V2_VERSIONS.contains(&version) {
        match type_bits {
            0 => "Retry",
            1 => "Initial",
            2 => "Handshake",
            _ => "0-RTT",
        }
    } else {
        match type_bits {
            0 => "Initial",
            1 => "0-RTT",
            2 => "Handshake",
            _ => "Retry",
        }
    }
    .to_string();
    let mut offset = 5usize;
    let dcid_len = *packet.get(offset)? as usize;
    offset += 1;
    if offset + dcid_len > packet.len() {
        return None;
    }
    let dcid = packet[offset..offset + dcid_len].to_vec();
    offset += dcid_len;
    let scid_len = *packet.get(offset)? as usize;
    offset += 1;
    if offset + scid_len > packet.len() {
        return None;
    }
    let scid = packet[offset..offset + scid_len].to_vec();
    offset += scid_len;
    let mut token = Vec::new();
    if packet_type == "Initial" || packet_type == "0-RTT" {
        let (token_len, next) = varint(packet, offset)?;
        offset = next;
        if offset + token_len as usize > packet.len() {
            return None;
        }
        token = packet[offset..offset + token_len as usize].to_vec();
        offset += token_len as usize;
    }
    if packet_type == "Retry" {
        if packet.len() < 17 {
            return None;
        }
        let token_stop = packet.len().saturating_sub(16);
        let token = if offset < token_stop {
            packet[offset..token_stop].to_vec()
        } else {
            Vec::new()
        };
        return Some(LongHeader {
            packet_type,
            version,
            dcid,
            scid,
            token,
            pn_offset: offset,
            payload_len: (packet.len() - offset) as u64,
            packet_end: packet.len(),
        });
    }
    let (payload_len, next) = varint(packet, offset)?;
    offset = next;
    let packet_end = (offset as u64 + payload_len).min(packet.len() as u64) as usize;
    Some(LongHeader {
        packet_type,
        version,
        dcid,
        scid,
        token,
        pn_offset: offset,
        payload_len,
        packet_end,
    })
}

// ---------------------------------------------------------------------------
// Header protection removal + AEAD decryption
// ---------------------------------------------------------------------------

fn decrypt_payload(
    packet: &[u8],
    hdr: &LongHeader,
    keys: &InitialKeys,
) -> Option<(Vec<u8>, u64)> {
    let pn_offset = hdr.pn_offset;
    if pn_offset + 4 + 16 > packet.len() || pn_offset + 21 > packet.len() {
        return None;
    }
    let sample = &packet[pn_offset + 4..pn_offset + 20];
    let mask = crypto::aes_encrypt_block(sample, &keys.hp).ok()?;
    let first = packet[0] ^ (mask[0] & 0x0F);
    let pn_len = ((first & 0x03) + 1) as usize;
    if pn_offset + pn_len + 16 > packet.len() {
        return None;
    }
    let mut pn_raw = Vec::with_capacity(pn_len);
    for index in 0..pn_len {
        pn_raw.push(packet[pn_offset + index] ^ mask[1 + index]);
    }
    let mut pn: u64 = 0;
    for &byte in &pn_raw {
        pn = (pn << 8) | byte as u64;
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&keys.iv[..12.min(keys.iv.len())]);
    let pn_bytes = pn.to_be_bytes();
    for index in 0..12 {
        let pn_byte = if index >= 4 { pn_bytes[index - 4] } else { 0 };
        nonce[index] ^= pn_byte;
    }
    let mut aad = Vec::new();
    aad.push(first);
    aad.extend_from_slice(&packet[1..pn_offset]);
    aad.extend_from_slice(&pn_raw);
    let end = hdr.packet_end.min(packet.len());
    if pn_offset + pn_len > end {
        return None;
    }
    let ciphertext = &packet[pn_offset + pn_len..end];
    let (plain, valid) =
        crypto::aes_gcm_decrypt(ciphertext, &keys.key, &nonce, &aad, 16, true).ok()?;
    if valid {
        Some((plain, pn))
    } else {
        None
    }
}

#[derive(Debug, Clone)]
pub struct DecryptedInitial {
    pub version: u32,
    pub packet_type: String,
    pub dcid: String,
    pub scid: String,
    pub token: String,
    pub key_cid: String,
    pub role: String,
    pub packet_number: u64,
    pub crypto: Vec<(u64, Vec<u8>)>,
    pub packet_end: usize,
}

pub fn decrypt_initial(packet: &[u8], original_dcid: Option<&[u8]>) -> Option<DecryptedInitial> {
    let hdr = parse_long_header(packet)?;
    if hdr.packet_type != "Initial" {
        return None;
    }
    let version = hdr.version;
    if salt_for(version).is_none() {
        return None;
    }
    let mut candidates: Vec<Vec<u8>> = vec![hdr.dcid.clone()];
    if let Some(odcid) = original_dcid {
        if !odcid.is_empty() && !candidates.iter().any(|item| item == odcid) {
            candidates.push(odcid.to_vec());
        }
    }
    for key_cid in candidates {
        if key_cid.is_empty() && !hdr.dcid.is_empty() {
            continue;
        }
        let Ok(secrets) = initial_secrets(version, &key_cid) else {
            continue;
        };
        for (role, keys) in [("client", &secrets.client), ("server", &secrets.server)] {
            if let Some((plain, pn)) = decrypt_payload(packet, &hdr, keys) {
                return Some(DecryptedInitial {
                    version,
                    packet_type: "Initial".to_string(),
                    dcid: hex::encode(&hdr.dcid),
                    scid: hex::encode(&hdr.scid),
                    token: hex::encode(&hdr.token),
                    key_cid: hex::encode(&key_cid),
                    role: role.to_string(),
                    packet_number: pn,
                    crypto: crypto_frames(&plain),
                    packet_end: hdr.packet_end,
                });
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// CRYPTO frames and handshake stream reassembly
// ---------------------------------------------------------------------------

pub fn crypto_frames(plain: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut chunks = Vec::new();
    let mut pos = 0usize;
    while pos < plain.len() {
        let Some((frame_type, next)) = varint(plain, pos) else {
            return chunks;
        };
        pos = next;
        match frame_type {
            0x00 | 0x01 => continue,
            0x02 | 0x03 => {
                let Some((_, next)) = varint(plain, pos) else {
                    return chunks;
                };
                pos = next;
                let Some((_, next)) = varint(plain, pos) else {
                    return chunks;
                };
                pos = next;
                let Some((count, next)) = varint(plain, pos) else {
                    return chunks;
                };
                pos = next;
                for _ in 0..count.min(64) {
                    let Some((_, next)) = varint(plain, pos) else {
                        return chunks;
                    };
                    pos = next;
                    let Some((_, next)) = varint(plain, pos) else {
                        return chunks;
                    };
                    pos = next;
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        let Some((_, next)) = varint(plain, pos) else {
                            return chunks;
                        };
                        pos = next;
                    }
                }
                continue;
            }
            0x04 => {
                let Some((_, next)) = varint(plain, pos) else {
                    return chunks;
                };
                pos = next;
                continue;
            }
            0x07 => {
                let Some((length, next)) = varint(plain, pos) else {
                    return chunks;
                };
                pos = next + length as usize;
                if pos > plain.len() {
                    return chunks;
                }
                continue;
            }
            0x08 => {
                if pos + 8 > plain.len() {
                    return chunks;
                }
                pos += 8;
                continue;
            }
            0x06 => {
                let Some((offset, next)) = varint(plain, pos) else {
                    return chunks;
                };
                pos = next;
                let Some((length, next)) = varint(plain, pos) else {
                    return chunks;
                };
                pos = next;
                let length = length as usize;
                if pos + length > plain.len() {
                    break;
                }
                chunks.push((offset, plain[pos..pos + length].to_vec()));
                pos += length;
                continue;
            }
            _ => break,
        }
    }
    chunks
}

pub const MAX_CRYPTO_STREAM: usize = 4 * 1024 * 1024;

pub fn reassemble_crypto(chunks: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut bucket: std::collections::BTreeMap<usize, Vec<u8>> = std::collections::BTreeMap::new();
    for (offset, raw) in chunks {
        let offset = *offset as usize;
        if offset > MAX_CRYPTO_STREAM {
            continue;
        }
        let take = raw.len().min(MAX_CRYPTO_STREAM - offset);
        if take > 0 {
            bucket.insert(offset, raw[..take].to_vec());
        }
    }
    let mut stream: Vec<u8> = Vec::new();
    for (offset, data) in bucket {
        if offset + data.len() <= stream.len() {
            continue;
        }
        if offset > stream.len() {
            let gap = offset - stream.len();
            if stream.len() + gap > MAX_CRYPTO_STREAM {
                break;
            }
            stream.extend(std::iter::repeat(0u8).take(gap));
        }
        if stream.len() > offset {
            stream.truncate(offset);
        }
        stream.extend_from_slice(&data);
        if stream.len() > MAX_CRYPTO_STREAM {
            stream.truncate(MAX_CRYPTO_STREAM);
        }
    }
    stream
}

// ---------------------------------------------------------------------------
// Version negotiation and Retry
// ---------------------------------------------------------------------------

fn is_version_grease(version: u32) -> bool {
    version & 0x0F0F0F0F == 0x0A0A0A0A
}

#[derive(Debug, Clone, Default)]
pub struct VersionNegotiation {
    pub dcid: String,
    pub scid: String,
    pub versions: Vec<u32>,
    pub frames: Vec<String>,
}

pub fn parse_version_negotiation(packet: &[u8]) -> Option<VersionNegotiation> {
    let hdr = parse_long_header(packet)?;
    if hdr.packet_type != "Version Negotiation" {
        return None;
    }
    let mut versions = Vec::new();
    let mut offset = hdr.pn_offset;
    while offset + 4 <= packet.len() {
        let value = u32::from_be_bytes([
            packet[offset],
            packet[offset + 1],
            packet[offset + 2],
            packet[offset + 3],
        ]);
        offset += 4;
        if value != 0 && !is_version_grease(value) && !versions.contains(&value) {
            versions.push(value);
        }
    }
    Some(VersionNegotiation {
        dcid: hex::encode(&hdr.dcid),
        scid: hex::encode(&hdr.scid),
        versions,
        frames: Vec::new(),
    })
}

#[derive(Debug, Clone, Default)]
pub struct RetryInfo {
    pub version: u32,
    pub version_name: String,
    pub dcid: String,
    pub scid: String,
    pub token: String,
    pub integrity: bool,
    pub frames: Vec<String>,
}

pub fn verify_retry(packet: &[u8], original_dcid: &[u8]) -> Option<RetryInfo> {
    let hdr = parse_long_header(packet)?;
    if hdr.packet_type != "Retry" {
        return None;
    }
    let constants = RETRY_INTEGRITY
        .iter()
        .find(|(version, _)| *version == hdr.version)
        .map(|(_, value)| *value)?;
    let key = hex::decode(constants.0).ok()?;
    let nonce = hex::decode(constants.1).ok()?;
    if packet.len() < 16 {
        return None;
    }
    let mut pseudo = vec![original_dcid.len() as u8];
    pseudo.extend_from_slice(original_dcid);
    pseudo.extend_from_slice(&packet[..packet.len() - 16]);
    let tag = &packet[packet.len() - 16..];
    let valid = crypto::aes_gcm_decrypt(tag, &key, &nonce, &pseudo, 16, true)
        .map(|(_, ok)| ok)
        .unwrap_or(false);
    Some(RetryInfo {
        version: hdr.version,
        version_name: version_name(hdr.version),
        dcid: hex::encode(&hdr.dcid),
        scid: hex::encode(&hdr.scid),
        token: hex::encode(&hdr.token),
        integrity: valid,
        frames: Vec::new(),
    })
}

// ---------------------------------------------------------------------------
// Top-level forensics summary
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct HelloSummary {
    pub sni: String,
    pub alpn: Vec<String>,
    pub tls_versions: Vec<String>,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
}

fn tls_version_names(supported: &[u16]) -> Vec<String> {
    let mut result = Vec::new();
    for value in supported {
        let name = match *value {
            0x0304 => "TLS 1.3",
            0x0303 => "TLS 1.2",
            0x0302 => "TLS 1.1",
            0x0301 => "TLS 1.0",
            _ => continue,
        };
        if !result.iter().any(|item| item == name) {
            result.push(name.to_string());
        }
    }
    result
}

pub fn client_hello_summary(hello: Option<&Hello>) -> HelloSummary {
    match hello {
        Some(hello) => HelloSummary {
            sni: hello.sni.clone(),
            alpn: hello.alpn.clone(),
            tls_versions: tls_version_names(&hello.supported_versions),
            cipher_suites: hello.ciphers.clone(),
            extensions: hello.extensions.clone(),
        },
        None => HelloSummary::default(),
    }
}

#[derive(Debug, Clone, Default)]
pub struct ForensicsConnection {
    pub version: u32,
    pub version_name: String,
    pub dcid: String,
    pub scid: String,
    pub sni: String,
    pub alpn: Vec<String>,
    pub tls_versions: Vec<String>,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub frames: Vec<String>,
    pub crypto_bytes: usize,
    pub hello_decrypted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct InitialForensics {
    pub connections: Vec<ForensicsConnection>,
    pub version_negotiations: Vec<VersionNegotiation>,
    pub retries: Vec<RetryInfo>,
    pub undecrypted: usize,
    pub packets_seen: usize,
}

struct ConnAccum {
    scid: String,
    crypto: Vec<(u64, Vec<u8>)>,
    frames: Vec<String>,
}

pub fn initial_forensics(packets: &[(String, Vec<u8>)], limit: usize) -> InitialForensics {
    let mut connections: Vec<(u32, String, ConnAccum)> = Vec::new();
    let mut index_by_key: HashMap<(u32, String), usize> = HashMap::new();
    let mut negotiations: Vec<VersionNegotiation> = Vec::new();
    let mut retries: Vec<RetryInfo> = Vec::new();
    let mut undecrypted = 0usize;
    let mut seen = 0usize;

    let connection = |connections: &mut Vec<(u32, String, ConnAccum)>,
                      index_by_key: &mut HashMap<(u32, String), usize>,
                      version: u32,
                      dcid: String|
     -> usize {
        let key = (version, dcid.clone());
        if let Some(index) = index_by_key.get(&key) {
            return *index;
        }
        connections.push((
            version,
            dcid.clone(),
            ConnAccum {
                scid: String::new(),
                crypto: Vec::new(),
                frames: Vec::new(),
            },
        ));
        let index = connections.len() - 1;
        index_by_key.insert(key, index);
        index
    };

    for (label, raw) in packets {
        let mut offset = 0usize;
        while offset < raw.len() {
            let chunk = &raw[offset..];
            let Some(hdr) = parse_long_header(chunk) else {
                break;
            };
            seen += 1;
            let end = hdr.packet_end;
            if hdr.packet_type == "Version Negotiation" {
                if let Some(mut parsed) = parse_version_negotiation(chunk) {
                    if !label.is_empty() {
                        parsed.frames.push(label.clone());
                    }
                    negotiations.push(parsed);
                }
                offset = raw.len();
                continue;
            }
            if hdr.packet_type == "Retry" {
                let mut odcids: Vec<Vec<u8>> = connections
                    .iter()
                    .filter_map(|(_, dcid, _)| hex::decode(dcid).ok())
                    .collect();
                if !hdr.dcid.is_empty() {
                    odcids.push(hdr.dcid.clone());
                }
                let mut verified: Option<RetryInfo> = None;
                for odcid in &odcids {
                    if let Some(result) = verify_retry(chunk, odcid) {
                        let ok = result.integrity;
                        verified = Some(result);
                        if ok {
                            break;
                        }
                    }
                }
                let mut item = verified.unwrap_or_else(|| RetryInfo {
                    version: hdr.version,
                    version_name: version_name(hdr.version),
                    dcid: hex::encode(&hdr.dcid),
                    scid: hex::encode(&hdr.scid),
                    token: hex::encode(&hdr.token),
                    integrity: false,
                    frames: Vec::new(),
                });
                if !label.is_empty() {
                    item.frames.push(label.clone());
                }
                retries.push(item);
                offset = raw.len();
                continue;
            }
            if hdr.packet_type == "Initial" {
                let known: Vec<Vec<u8>> = connections
                    .iter()
                    .filter_map(|(_, dcid, _)| hex::decode(dcid).ok())
                    .collect();
                let mut parsed: Option<DecryptedInitial> = None;
                let mut candidates = vec![hdr.dcid.clone()];
                candidates.extend(known);
                for candidate in candidates {
                    if let Some(result) = decrypt_initial(chunk, Some(&candidate)) {
                        parsed = Some(result);
                        break;
                    }
                }
                match parsed {
                    None => undecrypted += 1,
                    Some(parsed) => {
                        let key = (parsed.version, parsed.key_cid.clone());
                        let index = connection(
                            &mut connections,
                            &mut index_by_key,
                            parsed.version,
                            parsed.key_cid.clone(),
                        );
                        let _ = key;
                        let conn = &mut connections[index].2;
                        if conn.scid.is_empty() {
                            conn.scid = parsed.scid.clone();
                        }
                        conn.crypto.extend(parsed.crypto);
                        if !label.is_empty() && !conn.frames.contains(label) {
                            conn.frames.push(label.clone());
                        }
                    }
                }
            }
            if end == 0 {
                break;
            }
            offset += end;
        }
    }

    let mut results = Vec::new();
    for (version, dcid, conn) in connections.into_iter().take(limit) {
        let stream = reassemble_crypto(&conn.crypto);
        let hello = if stream.starts_with(&[0x01]) {
            tlsdeep::parse_client_hello(&stream)
        } else {
            None
        };
        let summary = client_hello_summary(hello.as_ref());
        let hello_decrypted = !summary.sni.is_empty()
            || !summary.alpn.is_empty()
            || !summary.cipher_suites.is_empty();
        results.push(ForensicsConnection {
            version,
            version_name: version_name(version),
            dcid,
            scid: conn.scid,
            sni: summary.sni,
            alpn: summary.alpn,
            tls_versions: summary.tls_versions,
            cipher_suites: summary.cipher_suites,
            extensions: summary.extensions,
            frames: conn.frames,
            crypto_bytes: stream.len(),
            hello_decrypted,
        });
    }
    InitialForensics {
        connections: results,
        version_negotiations: negotiations,
        retries,
        undecrypted,
        packets_seen: seen,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ODCID: &str = "8394c8f03e515708";
    const V1_CH_PAYLOAD: &str = "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d0017001800100007000504616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d00020101001c00024001003900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e51570806048000ffff";
    const V1_SERVER_INITIAL: &str = "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee";
    const V1_RETRY: &str = "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba";
    const V2_RETRY: &str = "cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6";

    #[test]
    fn rfc9001_initial_keys() {
        let secrets = initial_secrets(1, &hex::decode(ODCID).unwrap()).unwrap();
        assert_eq!(
            hex::encode(&secrets.client.secret),
            "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
        );
        assert_eq!(hex::encode(&secrets.client.key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex::encode(&secrets.client.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex::encode(&secrets.client.hp), "9f50449e04a0e810283a1e9933adedd2");
        assert_eq!(hex::encode(&secrets.server.key), "cf3a5331653c364c88f0f379b6067e37");
    }

    #[test]
    fn rfc9369_initial_keys() {
        let secrets = initial_secrets(0x6B3343CF, &hex::decode(ODCID).unwrap()).unwrap();
        assert_eq!(
            hex::encode(&secrets.client.secret),
            "14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b"
        );
        assert_eq!(hex::encode(&secrets.client.key), "8b1a0bc121284290a29e0971b5cd045d");
        assert_eq!(hex::encode(&secrets.client.iv), "91f73e2351d8fa91660e909f");
        assert_eq!(hex::encode(&secrets.server.key), "82db637861d55e1d011f19ea71d5d2a7");
        assert!(initial_secrets(0x1A2B3C4D, &[]).is_err());
    }

    fn varint_encode(value: u64) -> Vec<u8> {
        if value < 64 {
            vec![value as u8]
        } else if value < 16384 {
            ((value as u16) | 0x4000).to_be_bytes().to_vec()
        } else if value < (1 << 30) {
            ((value as u32) | 0x80000000).to_be_bytes().to_vec()
        } else {
            (value | 0xC000000000000000).to_be_bytes().to_vec()
        }
    }

    fn seal_initial(
        version: u32,
        dcid: &[u8],
        scid: &[u8],
        payload: &[u8],
        role: &str,
        pn: u64,
        token: &[u8],
    ) -> Vec<u8> {
        let secrets = initial_secrets(version, dcid).unwrap();
        let keys = if role == "client" { &secrets.client } else { &secrets.server };
        let type_bits: u8 = if QUIC_V2_VERSIONS.contains(&version) { 1 } else { 0 };
        let pn_len = 4usize;
        let first = 0xC0 | (type_bits << 4) | (pn_len as u8 - 1);
        let mut header = vec![first];
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(scid.len() as u8);
        header.extend_from_slice(scid);
        header.extend_from_slice(&varint_encode(token.len() as u64));
        header.extend_from_slice(token);
        let length = pn_len + payload.len() + 16;
        header.extend_from_slice(&varint_encode(length as u64));
        header.extend_from_slice(&pn.to_be_bytes()[4..]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&keys.iv);
        let pn12 = pn.to_be_bytes();
        for index in 0..12 {
            let pn_byte = if index >= 4 { pn12[index - 4] } else { 0 };
            nonce[index] ^= pn_byte;
        }
        let mut packet = header.clone();
        packet.extend_from_slice(
            &crypto::aes_gcm_encrypt(payload, &keys.key, &nonce, &header, 16).unwrap(),
        );
        let pn_offset = header.len() - pn_len;
        let sample = packet[pn_offset + 4..pn_offset + 20].to_vec();
        let mask = crypto::aes_encrypt_block(&sample, &keys.hp).unwrap();
        packet[0] ^= mask[0] & 0x0F;
        for index in 0..pn_len {
            packet[pn_offset + index] ^= mask[1 + index];
        }
        packet
    }

    #[test]
    fn decrypt_v1_client_and_server_initial() {
        let payload = hex::decode(V1_CH_PAYLOAD).unwrap();
        let mut padded = payload.clone();
        padded.resize(1162, 0);
        let packet = seal_initial(1, &hex::decode(ODCID).unwrap(), b"servercid", &padded, "client", 0, b"");
        let parsed = decrypt_initial(&packet, None).unwrap();
        assert_eq!(parsed.role, "client");
        assert_eq!(parsed.packet_number, 0);
        let stream = reassemble_crypto(&parsed.crypto);
        let hello = tlsdeep::parse_client_hello(&stream).unwrap();
        assert_eq!(hello.sni, "example.com");
        assert_eq!(hello.alpn, vec!["alpn".to_string()]);
        assert!(hello.ciphers.contains(&0x1301));

        let server = hex::decode(V1_SERVER_INITIAL).unwrap();
        let parsed = decrypt_initial(&server, Some(&hex::decode(ODCID).unwrap())).unwrap();
        assert_eq!(parsed.role, "server");
        assert_eq!(parsed.dcid, "");
        assert_eq!(parsed.packet_number, 1);
        let stream = reassemble_crypto(&parsed.crypto);
        assert!(stream.starts_with(&[0x02]));
        assert!(decrypt_initial(&server, None).is_none());
    }

    #[test]
    fn retry_and_negotiation_vectors() {
        let retry = hex::decode(V1_RETRY).unwrap();
        let result = verify_retry(&retry, &hex::decode(ODCID).unwrap()).unwrap();
        assert!(result.integrity);
        assert_eq!(result.version, 1);
        assert_eq!(result.scid, "f067a5502a4262b5");
        assert_eq!(result.token, "746f6b656e");
        let v2 = hex::decode(V2_RETRY).unwrap();
        assert!(verify_retry(&v2, &hex::decode(ODCID).unwrap()).unwrap().integrity);
        assert!(!verify_retry(&retry, &[0u8; 8]).unwrap().integrity);
        let mut broken = retry.clone();
        let last = broken.len() - 1;
        broken[last] ^= 1;
        assert!(!verify_retry(&broken, &hex::decode(ODCID).unwrap()).unwrap().integrity);
    }
}
