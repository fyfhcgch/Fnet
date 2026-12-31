//! Cryptographic primitives used by the crypto / decryption handlers.
//!
//! Port of ``fnet/utils/crypto.py`` backed by RustCrypto (``aes``, ``md-5``,
//! ``sha1``, ``sha2``, ``hmac``, ``pbkdf2``, ``rc4``) and ``num-bigint`` for
//! the RSA PKCS#1 v1.5 helpers.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use cipher::generic_array::GenericArray;
use hmac::{Hmac, Mac};
use md5::Md5;
use num_bigint::BigUint;
use num_traits::Zero;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

// ---------------------------------------------------------------------------
// AES block / modes (FIPS-197)
// ---------------------------------------------------------------------------

fn aes_encrypt_block_inner(block: &[u8], key: &[u8]) -> Result<[u8; 16], String> {
    if block.len() != 16 {
        return Err("block must be 16 bytes".to_string());
    }
    let mut buf = [0u8; 16];
    buf.copy_from_slice(block);
    let block_ga = GenericArray::from_mut_slice(&mut buf);
    match key.len() {
        16 => Aes128::new_from_slice(key)
            .map_err(|_| "AES key must be 16, 24 or 32 bytes".to_string())?
            .encrypt_block(block_ga),
        24 => Aes192::new_from_slice(key)
            .map_err(|_| "AES key must be 16, 24 or 32 bytes".to_string())?
            .encrypt_block(block_ga),
        32 => Aes256::new_from_slice(key)
            .map_err(|_| "AES key must be 16, 24 or 32 bytes".to_string())?
            .encrypt_block(block_ga),
        _ => return Err("AES key must be 16, 24 or 32 bytes".to_string()),
    }
    Ok(buf)
}

fn aes_decrypt_block_inner(block: &[u8], key: &[u8]) -> Result<[u8; 16], String> {
    if block.len() != 16 {
        return Err("block must be 16 bytes".to_string());
    }
    let mut buf = [0u8; 16];
    buf.copy_from_slice(block);
    let block_ga = GenericArray::from_mut_slice(&mut buf);
    match key.len() {
        16 => Aes128::new_from_slice(key)
            .map_err(|_| "AES key must be 16, 24 or 32 bytes".to_string())?
            .decrypt_block(block_ga),
        24 => Aes192::new_from_slice(key)
            .map_err(|_| "AES key must be 16, 24 or 32 bytes".to_string())?
            .decrypt_block(block_ga),
        32 => Aes256::new_from_slice(key)
            .map_err(|_| "AES key must be 16, 24 or 32 bytes".to_string())?
            .decrypt_block(block_ga),
        _ => return Err("AES key must be 16, 24 or 32 bytes".to_string()),
    }
    Ok(buf)
}

pub fn aes_encrypt_block(block: &[u8], key: &[u8]) -> Result<Vec<u8>, String> {
    Ok(aes_encrypt_block_inner(block, key)?.to_vec())
}

pub fn aes_decrypt_block(block: &[u8], key: &[u8]) -> Result<Vec<u8>, String> {
    Ok(aes_decrypt_block_inner(block, key)?.to_vec())
}

pub fn pkcs7_pad(data: &[u8], block: usize) -> Vec<u8> {
    let pad = block - data.len() % block;
    let mut out = data.to_vec();
    out.extend(std::iter::repeat(pad as u8).take(pad));
    out
}

pub fn pkcs7_unpad(data: &[u8], block: usize) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let pad = data[data.len() - 1] as usize;
    if (1..=block).contains(&pad) && data.len() >= pad {
        if data[data.len() - pad..].iter().all(|&b| b as usize == pad) {
            return data[..data.len() - pad].to_vec();
        }
    }
    data.to_vec()
}

pub fn aes_cbc_encrypt(
    data: &[u8],
    key: &[u8],
    iv: &[u8],
    pad: bool,
) -> Result<Vec<u8>, String> {
    if iv.len() != 16 {
        return Err("IV must be 16 bytes".to_string());
    }
    let body = if pad { pkcs7_pad(data, 16) } else { data.to_vec() };
    let mut prev = iv.to_vec();
    let mut out = Vec::with_capacity(body.len());
    for chunk in body.chunks(16) {
        if chunk.len() != 16 {
            return Err("block must be 16 bytes".to_string());
        }
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        let encrypted = aes_encrypt_block_inner(&block, key)?;
        out.extend_from_slice(&encrypted);
        prev = encrypted.to_vec();
    }
    Ok(out)
}

pub fn aes_cbc_decrypt(
    data: &[u8],
    key: &[u8],
    iv: &[u8],
    unpad: bool,
) -> Result<Vec<u8>, String> {
    if iv.len() != 16 {
        return Err("IV must be 16 bytes".to_string());
    }
    let usable = data.len() - data.len() % 16;
    let mut prev = iv.to_vec();
    let mut out = Vec::with_capacity(usable);
    let mut offset = 0;
    while offset < usable {
        let block = &data[offset..offset + 16];
        let decrypted = aes_decrypt_block_inner(block, key)?;
        for i in 0..16 {
            out.push(decrypted[i] ^ prev[i]);
        }
        prev = block.to_vec();
        offset += 16;
    }
    if unpad {
        Ok(pkcs7_unpad(&out, 16))
    } else {
        Ok(out)
    }
}

pub fn aes_ecb_encrypt(data: &[u8], key: &[u8], pad: bool) -> Result<Vec<u8>, String> {
    let body = if pad { pkcs7_pad(data, 16) } else { data.to_vec() };
    let mut out = Vec::with_capacity(body.len());
    for chunk in body.chunks(16) {
        if chunk.len() != 16 {
            return Err("block must be 16 bytes".to_string());
        }
        out.extend_from_slice(&aes_encrypt_block_inner(chunk, key)?);
    }
    Ok(out)
}

pub fn aes_ecb_decrypt(data: &[u8], key: &[u8], unpad: bool) -> Result<Vec<u8>, String> {
    let usable = data.len() - data.len() % 16;
    let mut out = Vec::with_capacity(usable);
    let mut offset = 0;
    while offset < usable {
        out.extend_from_slice(&aes_decrypt_block_inner(&data[offset..offset + 16], key)?);
        offset += 16;
    }
    if unpad {
        Ok(pkcs7_unpad(&out, 16))
    } else {
        Ok(out)
    }
}

pub fn aes_ctr_crypt(data: &[u8], key: &[u8], counter: &[u8]) -> Result<Vec<u8>, String> {
    if !matches!(key.len(), 16 | 24 | 32) {
        return Err("AES key must be 16, 24 or 32 bytes".to_string());
    }
    if counter.len() != 16 {
        return Err("AES-CTR counter must be 16 bytes".to_string());
    }
    let mut block_counter = [0u8; 16];
    block_counter.copy_from_slice(counter);
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let stream = aes_encrypt_block_inner(&block_counter, key)?;
        for (i, &byte) in chunk.iter().enumerate() {
            out.push(byte ^ stream[i]);
        }
        // 128-bit big-endian increment mod 2**128.
        for i in (0..16).rev() {
            block_counter[i] = block_counter[i].wrapping_add(1);
            if block_counter[i] != 0 {
                break;
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// AES-GCM (Shiro GCM, modern Java/JWT payloads, QUIC)
// ---------------------------------------------------------------------------

const GCM_R: u128 = 0xE1000000000000000000000000000000;

fn gf128_mul(mut x: u128, mut y: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v = y;
    for i in (0..128).rev() {
        if (x >> i) & 1 != 0 {
            z ^= v;
        }
        if v & 1 != 0 {
            v = (v >> 1) ^ GCM_R;
        } else {
            v >>= 1;
        }
    }
    let _ = &mut x;
    let _ = &mut y;
    z
}

fn ghash(h: u128, aad: &[u8], ciphertext: &[u8]) -> u128 {
    let mut y: u128 = 0;
    for chunk in aad.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        y = gf128_mul(y ^ u128::from_be_bytes(block), h);
    }
    for chunk in ciphertext.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        y = gf128_mul(y ^ u128::from_be_bytes(block), h);
    }
    let length = ((aad.len() as u128 * 8) << 64) | (ciphertext.len() as u128 * 8);
    gf128_mul(y ^ length, h)
}

fn ctr32(counter: &mut [u8; 16]) {
    let last = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    let next = last.wrapping_add(1);
    counter[12..16].copy_from_slice(&next.to_be_bytes());
}

fn gcm_j0(h: u128, iv: &[u8]) -> [u8; 16] {
    if iv.len() == 12 {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(iv);
        j0[15] = 1;
        j0
    } else {
        ghash(h, &[], iv).to_be_bytes()
    }
}

pub fn aes_gcm_decrypt(
    data: &[u8],
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    tag_len: usize,
    _check_tag: bool,
) -> Result<(Vec<u8>, bool), String> {
    if data.len() < tag_len {
        return Ok((Vec::new(), false));
    }
    let (ciphertext, tag) = data.split_at(data.len() - tag_len);
    let h = u128::from_be_bytes(aes_encrypt_block_inner(&[0u8; 16], key)?);
    let j0 = gcm_j0(h, iv);
    let mut counter = j0;
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks(16) {
        ctr32(&mut counter);
        let stream = aes_encrypt_block_inner(&counter, key)?;
        for (i, &byte) in chunk.iter().enumerate() {
            out.push(byte ^ stream[i]);
        }
    }
    let s0 = u128::from_be_bytes(aes_encrypt_block_inner(&j0, key)?);
    let expected = (s0 ^ ghash(h, aad, ciphertext)).to_be_bytes();
    let valid = &expected[..tag_len] == tag;
    Ok((out, valid))
}

pub fn aes_gcm_encrypt(
    data: &[u8],
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    tag_len: usize,
) -> Result<Vec<u8>, String> {
    let h = u128::from_be_bytes(aes_encrypt_block_inner(&[0u8; 16], key)?);
    let j0 = gcm_j0(h, iv);
    let mut counter = j0;
    let mut out = Vec::with_capacity(data.len() + tag_len);
    for chunk in data.chunks(16) {
        ctr32(&mut counter);
        let stream = aes_encrypt_block_inner(&counter, key)?;
        for (i, &byte) in chunk.iter().enumerate() {
            out.push(byte ^ stream[i]);
        }
    }
    let s0 = u128::from_be_bytes(aes_encrypt_block_inner(&j0, key)?);
    let tag = (s0 ^ ghash(h, aad, &out)).to_be_bytes();
    out.extend_from_slice(&tag[..tag_len]);
    Ok(out)
}

// ---------------------------------------------------------------------------
// RC4 / MD4 / HMAC
// ---------------------------------------------------------------------------

pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    let mut state: [u8; 256] = [0; 256];
    for (index, slot) in state.iter_mut().enumerate() {
        *slot = index as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + state[i] as usize + key[i % key.len()] as usize) & 0xFF;
        state.swap(i, j);
    }
    let mut i = 0usize;
    j = 0usize;
    let mut out = Vec::with_capacity(data.len());
    for &byte in data {
        i = (i + 1) & 0xFF;
        j = (j + state[i] as usize) & 0xFF;
        state.swap(i, j);
        let key_byte = state[(state[i] as usize + state[j] as usize) & 0xFF];
        out.push(byte ^ key_byte);
    }
    out
}

pub fn md4(data: &[u8]) -> [u8; 16] {
    fn left_rotate(x: u32, n: u32) -> u32 {
        x.rotate_left(n)
    }
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let mut h: [u32; 4] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476];
    for chunk in msg.chunks(64) {
        let mut x = [0u32; 16];
        for i in 0..16 {
            x[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        let s1 = [3u32, 7, 11, 19];
        for i in 0..16 {
            let k = i;
            let s = s1[i % 4];
            let f = (b & c) | ((!b) & d);
            a = left_rotate(a.wrapping_add(f).wrapping_add(x[k]), s);
            let tmp = d;
            d = c;
            c = b;
            b = a;
            a = tmp;
        }
        let s2 = [3u32, 5, 9, 13];
        for i in 0..16 {
            let k = (i % 4) * 4 + i / 4;
            let s = s2[i % 4];
            let f = (b & c) | (b & d) | (c & d);
            a = left_rotate(
                a.wrapping_add(f).wrapping_add(x[k]).wrapping_add(0x5A827999),
                s,
            );
            let tmp = d;
            d = c;
            c = b;
            b = a;
            a = tmp;
        }
        let order = [0usize, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        let s3 = [3u32, 9, 11, 15];
        for i in 0..16 {
            let k = order[i];
            let s = s3[i % 4];
            let f = b ^ c ^ d;
            a = left_rotate(
                a.wrapping_add(f).wrapping_add(x[k]).wrapping_add(0x6ED9EBA1),
                s,
            );
            let tmp = d;
            d = c;
            c = b;
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, value) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    out
}

pub fn nt_hash(password: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for unit in password.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    md4(&bytes).to_vec()
}

pub fn hmac_md5(key: &[u8], data: &[u8]) -> Vec<u8> {
    type HmacMd5 = Hmac<Md5>;
    let mut mac = <HmacMd5 as Mac>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

// ---------------------------------------------------------------------------
// Minimal DER / RSA PKCS#1 v1.5
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RsaKey {
    pub n: BigUint,
    pub e: BigUint,
    pub d: BigUint,
}

impl RsaKey {
    pub fn bit_length(&self) -> usize {
        self.n.bits() as usize
    }

    pub fn size_bytes(&self) -> usize {
        (self.bit_length() + 7) / 8
    }
}

fn read_tlv(data: &[u8], pos: usize) -> Result<(u8, Vec<u8>, usize), String> {
    if pos >= data.len() {
        return Err("truncated DER".to_string());
    }
    let tag = data[pos];
    let mut pos = pos + 1;
    if pos >= data.len() {
        return Err("truncated DER length".to_string());
    }
    let first = data[pos];
    pos += 1;
    let length: usize;
    if first & 0x80 != 0 {
        let count = (first & 0x7F) as usize;
        if count == 0 || pos + count > data.len() {
            return Err("invalid DER length".to_string());
        }
        let mut value: usize = 0;
        for &byte in &data[pos..pos + count] {
            value = (value << 8) | byte as usize;
        }
        pos += count;
        length = value;
    } else {
        length = first as usize;
    }
    if pos + length > data.len() {
        return Err("DER value out of range".to_string());
    }
    Ok((tag, data[pos..pos + length].to_vec(), pos + length))
}

fn parse_rsa_private(der: &[u8]) -> Option<RsaKey> {
    let (tag, seq, _) = read_tlv(der, 0).ok()?;
    if tag != 0x30 {
        return None;
    }
    let mut pos = 0usize;
    let mut ints: Vec<BigUint> = Vec::new();
    while pos < seq.len() {
        let (tag, value, next) = read_tlv(&seq, pos).ok()?;
        pos = next;
        if tag == 0x02 {
            ints.push(BigUint::from_bytes_be(&value));
        } else if tag == 0x30 && ints.len() == 1 && value.len() > 8 {
            continue;
        } else if tag == 0x04 {
            if let Some(nested) = parse_rsa_private(&value) {
                return Some(nested);
            }
        }
    }
    if ints.len() >= 4 {
        return Some(RsaKey {
            n: ints[1].clone(),
            e: ints[2].clone(),
            d: ints[3].clone(),
        });
    }
    None
}

pub fn tolerant_base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut cleaned: Vec<u8> = Vec::with_capacity(input.len());
    for &byte in input {
        if byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/' || byte == b'=' {
            cleaned.push(byte);
        }
    }
    let data: Vec<u8> = cleaned.iter().copied().filter(|&b| b != b'=').collect();
    let trailing_pad = cleaned.iter().rev().take_while(|&&b| b == b'=').count();
    let remainder = data.len() % 4;
    match remainder {
        1 => return None,
        2 if trailing_pad < 2 => return None,
        3 if trailing_pad < 1 => return None,
        _ => {}
    }
    let value = |ch: u8| -> Option<u8> {
        match ch {
            b'A'..=b'Z' => Some(ch - b'A'),
            b'a'..=b'z' => Some(ch - b'a' + 26),
            b'0'..=b'9' => Some(ch - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(data.len() / 4 * 3);
    let mut index = 0usize;
    while index + 4 <= data.len() {
        let a = value(data[index])? as u32;
        let b = value(data[index + 1])? as u32;
        let c = value(data[index + 2])? as u32;
        let d = value(data[index + 3])? as u32;
        let combined = (a << 18) | (b << 12) | (c << 6) | d;
        out.push((combined >> 16) as u8);
        out.push((combined >> 8) as u8);
        out.push(combined as u8);
        index += 4;
    }
    let remaining = data.len() - index;
    if remaining == 2 {
        let a = value(data[index])? as u32;
        let b = value(data[index + 1])? as u32;
        out.push((((a << 18) | (b << 12)) >> 16) as u8);
    } else if remaining == 3 {
        let a = value(data[index])? as u32;
        let b = value(data[index + 1])? as u32;
        let c = value(data[index + 2])? as u32;
        let combined = (a << 18) | (b << 12) | (c << 6);
        out.push((combined >> 16) as u8);
        out.push((combined >> 8) as u8);
    }
    Some(out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn load_rsa_private_key(data: &[u8]) -> Option<RsaKey> {
    let mut owned: Vec<u8> = data.to_vec();
    if find_subslice(&owned, b"-----BEGIN").is_some() {
        for label in ["RSA PRIVATE KEY", "PRIVATE KEY"] {
            let begin = format!("-----BEGIN {label}-----");
            let end = format!("-----END {label}-----");
            let Some(start) = find_subslice(&owned, begin.as_bytes()) else {
                continue;
            };
            let body_start = start + begin.len();
            let Some(rel_end) = find_subslice(&owned[body_start..], end.as_bytes()) else {
                continue;
            };
            let body = &owned[body_start..body_start + rel_end];
            if let Some(decoded) = tolerant_base64_decode(body) {
                owned = decoded;
                break;
            }
        }
    }
    if let Some(key) = parse_rsa_private(&owned) {
        return Some(key);
    }
    // Java serialization wraps the key; hunt for plausible DER sequences.
    let mut index = 0usize;
    while index + 8 <= owned.len() {
        if owned[index] == 0x30
            && owned[index + 1] == 0x82
            && owned[index + 4] == 0x02
            && owned[index + 5] == 0x01
            && owned[index + 6] == 0x00
            && owned[index + 7] == 0x02
        {
            if let Some(key) = parse_rsa_private(&owned[index..]) {
                if key.bit_length() >= 512 {
                    return Some(key);
                }
            }
        }
        index += 1;
    }
    let mut index = 0usize;
    while index + 2 <= owned.len() {
        if owned[index] == 0x30 && matches!(owned[index + 1], 0x81 | 0x82 | 0x83 | 0x84) {
            if let Some(key) = parse_rsa_private(&owned[index..]) {
                if key.bit_length() >= 512 {
                    return Some(key);
                }
            }
        }
        index += 1;
    }
    None
}

pub fn rsa_decrypt_pkcs1v15(ciphertext: &[u8], key: &RsaKey) -> Option<Vec<u8>> {
    let size = key.size_bytes();
    if size == 0 {
        return None;
    }
    let mut body = ciphertext;
    if body.len() > size {
        body = &body[body.len() - size..];
    }
    let value = BigUint::from_bytes_be(body);
    if value >= key.n || value.is_zero() {
        // pow(0, d, n) == 0; Python still goes on and fails the 00 02 check.
    }
    if value >= key.n {
        return None;
    }
    let plain_int = value.modpow(&key.d, &key.n);
    let plain_bytes = plain_int.to_bytes_be();
    if plain_bytes.len() > size {
        return None;
    }
    let mut plain = vec![0u8; size - plain_bytes.len()];
    plain.extend_from_slice(&plain_bytes);
    if plain.len() < 11 || plain[0] != 0 || plain[1] != 2 {
        return None;
    }
    let end = plain[2..].iter().position(|&b| b == 0).map(|p| p + 2)?;
    if end < 10 {
        return None;
    }
    Some(plain[end + 1..].to_vec())
}

// ---------------------------------------------------------------------------
// Digest / EVP_BytesToKey / PBKDF2
// ---------------------------------------------------------------------------

fn digest_bytes(dgst: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let lowered = (if dgst.is_empty() { "md5" } else { dgst }).to_lowercase();
    match lowered.as_str() {
        "md5" => Ok(Md5::digest(data).to_vec()),
        "sha1" => Ok(Sha1::digest(data).to_vec()),
        "sha256" => Ok(Sha256::digest(data).to_vec()),
        "sha384" => Ok(Sha384::digest(data).to_vec()),
        "sha512" => Ok(Sha512::digest(data).to_vec()),
        _ => Err(format!("不支持的摘要算法: {dgst}")),
    }
}

pub fn evp_bytes_to_key(
    password: &[u8],
    salt: Option<&[u8]>,
    key_len: usize,
    iv_len: usize,
    dgst: &str,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let material: &[u8] = match salt {
        Some(value) if !value.is_empty() => value,
        _ => &[],
    };
    let mut d: Vec<u8> = Vec::new();
    let mut data: Vec<u8> = Vec::new();
    let total = key_len + iv_len;
    while data.len() < total {
        let mut block = Vec::with_capacity(d.len() + password.len() + material.len());
        block.extend_from_slice(&d);
        block.extend_from_slice(password);
        block.extend_from_slice(material);
        d = digest_bytes(dgst, &block)?;
        data.extend_from_slice(&d);
    }
    let key = data[..key_len].to_vec();
    let iv = data[key_len..key_len + iv_len].to_vec();
    Ok((key, iv))
}

pub fn pbkdf2_hmac(
    dgst: &str,
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    dklen: usize,
) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; dklen];
    match dgst {
        "md5" => pbkdf2::pbkdf2_hmac::<Md5>(password, salt, rounds, &mut out),
        "sha1" => pbkdf2::pbkdf2_hmac::<Sha1>(password, salt, rounds, &mut out),
        "sha256" => pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, rounds, &mut out),
        "sha384" => pbkdf2::pbkdf2_hmac::<Sha384>(password, salt, rounds, &mut out),
        "sha512" => pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, rounds, &mut out),
        _ => return Err(format!("不支持的摘要算法: {dgst}")),
    }
    Ok(out)
}

pub fn digest_sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

pub fn digest_md5(data: &[u8]) -> Vec<u8> {
    Md5::digest(data).to_vec()
}

pub fn digest_sha1(data: &[u8]) -> Vec<u8> {
    Sha1::digest(data).to_vec()
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    type HmacSha1 = Hmac<Sha1>;
    let mut mac = <HmacSha1 as Mac>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hexd(text: &str) -> Vec<u8> {
        hex::decode(text).unwrap()
    }

    #[test]
    fn aes_block_vectors() {
        let key128 = hexd("000102030405060708090a0b0c0d0e0f");
        let plain = hexd("00112233445566778899aabbccddeeff");
        let cipher = hexd("69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(aes_encrypt_block(&plain, &key128).unwrap(), cipher);
        assert_eq!(aes_decrypt_block(&cipher, &key128).unwrap(), plain);
        let key256 = hexd("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let cipher256 = hexd("8ea2b7ca516745bfeafc49904b496089");
        assert_eq!(aes_encrypt_block(&plain, &key256).unwrap(), cipher256);
        assert_eq!(aes_decrypt_block(&cipher256, &key256).unwrap(), plain);
    }

    #[test]
    fn cbc_ecb_roundtrip_and_padding() {
        let key = b"0123456789abcdef";
        let iv = b"fedcba9876543210";
        let data = b"flag{cbc_roundtrip}\x00\x01\x02";
        let encrypted = aes_cbc_encrypt(data, key, iv, true).unwrap();
        assert_eq!(encrypted.len() % 16, 0);
        assert_eq!(aes_cbc_decrypt(&encrypted, key, iv, true).unwrap(), data);
        let data2 = b"the quick brown fox jumps over the lazy dog";
        let enc = aes_ecb_encrypt(data2, key, true).unwrap();
        assert_eq!(aes_ecb_decrypt(&enc, key, true).unwrap(), data2);
    }

    #[test]
    fn ctr_roundtrip() {
        let key = b"\x01".repeat(32);
        for size in [0usize, 1, 15, 16, 17, 31, 32, 100, 1024] {
            let plain: Vec<u8> = (0..size).map(|i| (i * 7 + 3) as u8).collect();
            let ct = aes_ctr_crypt(&plain, &key, &[0u8; 16]).unwrap();
            assert_eq!(aes_ctr_crypt(&ct, &key, &[0u8; 16]).unwrap(), plain);
        }
    }

    #[test]
    fn gcm_nist_vectors() {
        let key = [0u8; 16];
        let iv = [0u8; 12];
        let empty = aes_gcm_encrypt(&[], &key, &iv, &[], 16).unwrap();
        assert_eq!(hex::encode(&empty), "58e2fccefa7e3061367f1d57a4e7455a");
        let sealed = aes_gcm_encrypt(&[0u8; 16], &key, &iv, &[], 16).unwrap();
        assert_eq!(hex::encode(&sealed[..16]), "0388dace60b6a392f328c2b971b2fe78");
        assert_eq!(hex::encode(&sealed[16..]), "ab6e47d42cec13bdf53a67b21257bddf");
        let (plain, valid) = aes_gcm_decrypt(&sealed, &key, &iv, &[], 16, true).unwrap();
        assert!(valid);
        assert_eq!(plain, vec![0u8; 16]);
        let key16 = b"0123456789abcdef";
        let iv16 = b"0123456789abcdef";
        let data = b"shiro gcm payload";
        let sealed = aes_gcm_encrypt(data, key16, iv16, &[], 16).unwrap();
        let (plain, valid) = aes_gcm_decrypt(&sealed, key16, iv16, &[], 16, true).unwrap();
        assert!(valid);
        assert_eq!(plain, data);
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        let (plain, valid) = aes_gcm_decrypt(&tampered, key16, iv16, &[], 16, true).unwrap();
        assert!(!valid);
        assert_eq!(plain, data);
    }

    #[test]
    fn md4_rc4_hmac_vectors() {
        assert_eq!(hex::encode(md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex::encode(md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(
            hex::encode(nt_hash("password")).to_uppercase(),
            "8846F7EAEE8FB117AD06BDD830B7586C"
        );
        assert_eq!(hex::encode(rc4(b"Key", b"Plaintext")), "bbf316e8d940af0ad3");
        assert_eq!(hex::encode(rc4(b"Wiki", b"pedia")), "1021bf0420");
        assert_eq!(
            hex::encode(rc4(b"Secret", b"Attack at dawn")),
            "45a01f645fc35b383552544b9bf5"
        );
        assert_eq!(
            hex::encode(hmac_md5(
                b"key",
                b"The quick brown fox jumps over the lazy dog"
            )),
            "80070713463e7749b90c2dc24911e275"
        );
    }

    #[test]
    fn evp_and_pbkdf2_vectors() {
        let (key, iv) = evp_bytes_to_key(b"example", None, 32, 16, "md5").unwrap();
        let d1 = Md5::digest(b"example");
        let d2 = Md5::digest([d1.as_slice(), b"example"].concat());
        assert_eq!(&key[..16], d1.as_slice());
        assert_eq!(&key[16..], d2.as_slice());
        assert_eq!(iv, Md5::digest([d2.as_slice(), b"example"].concat())[..16]);
        let (key, iv) = evp_bytes_to_key(b"secret", Some(b"\x12\x34\x56\x78\x9a\xbc\xde\xf0"), 32, 16, "md5").unwrap();
        assert_eq!(key.len(), 32);
        assert_eq!(iv.len(), 16);
        let material = pbkdf2_hmac("sha256", b"secret", &[0u8; 8], 137, 48).unwrap();
        assert_eq!(material.len(), 48);
        assert!(evp_bytes_to_key(b"p", None, 32, 16, "no-such-digest").is_err());
    }

    #[test]
    fn rsa_pkcs1_vector() {
        let der = tolerant_base64_decode(
            b"MIIBOgIBAAJBAIX2gqhJm0W2i1MhBoSAKvTSMhSkq4wdWzkVYj6wWgPkD0v5I1Om\
              69EclRa2sRkrfwbCFzpH5wLW8tAPD13KtbkCAwEAAQJAcAaeasbrDxhBWKoUfjeE\
              NKmWccbnIkvmXk0wlEX7cKZK3l66LR5FCzF/cwx5HTijSjCC1TFnCjqYbNGyYfig\
              tQIhAN6O3guoXG5KAEtvq/z1YYjTLm3Ng7yUeN1qx7hneAQ7AiEAmheoOQRQxbCF\
              odX1cdgePqpHp0lxOEX5Nm/lQT48EpsCIA7Ng9lUpmkzhNd/ovndPFKEcVceTz/Q\
              xEU93/DU+PeXAiBzG1DypqKfymlIp0eeL08IiLLV6CrHWp37aELdJdxCGQIhAL9s\
              bDevMyeIBqixcyf8tMSXawIRXbA4mysXvN5j/ot6",
        )
        .unwrap();
        let key = load_rsa_private_key(&der).unwrap();
        let ct = hexd(
            "6d4e6e6db56a584def3c6d9f55f062d02e3103806b384a7e81bd66e4296096ce\
             6a98938ff4c88b9d9f0797ffcaa571e44ba60b128f0f22663ec00184ec5aad91",
        );
        assert_eq!(
            rsa_decrypt_pkcs1v15(&ct, &key).unwrap(),
            b"flag{rsa_pkcs1v15_test}"
        );
        assert!(load_rsa_private_key(b"not a key").is_none());
    }
}
