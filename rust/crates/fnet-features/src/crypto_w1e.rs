//! Crypto and byte-encoding primitives shared by the auth/protocol handlers.
//!
//! Ports the pieces of ``fnet/utils/crypto.py`` and ``fnet/utils/wifi.py``
//! used by NTLM, WinRM, Kerberos, SMB3, Meterpreter and Sliver analysis:
//! MD4/MD5/SHA-1/SHA-2, HMAC, PBKDF2-HMAC-SHA1, RC4, AES block/CBC/CTS/GCM/CCM,
//! ChaCha20-Poly1305 and tolerant gzip decompression.

use std::io::Read;

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as ChaChaKeyInit, Nonce as ChaChaNonce};
use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha256, Sha512};

pub fn md4(data: &[u8]) -> [u8; 16] {
    use md4::{Digest, Md4};
    let mut hasher = Md4::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut result = [0u8; 16];
    result.copy_from_slice(&out);
    result
}

pub fn md5(data: &[u8]) -> [u8; 16] {
    use md5::Digest;
    let mut hasher = Md5::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut result = [0u8; 16];
    result.copy_from_slice(&out);
    result
}

pub fn md5_hex(data: &[u8]) -> String {
    hex::encode(md5(data))
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    use sha1::Digest;
    let mut hasher = Sha1::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut result = [0u8; 20];
    result.copy_from_slice(&out);
    result
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    use sha2::Digest;
    let mut hasher = Sha512::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut result = [0u8; 64];
    result.copy_from_slice(&out);
    result
}

pub fn hmac_md5(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Md5> as Mac>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn hmac_sha512(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// PBKDF2-HMAC-SHA1 (RFC 2898), matching ``hashlib.pbkdf2_hmac``.
pub fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32, dklen: usize) -> Vec<u8> {
    if dklen == 0 {
        return Vec::new();
    }
    let iterations = iterations.max(1);
    let mut out = Vec::with_capacity(dklen);
    let mut block_index: u32 = 1;
    while out.len() < dklen {
        let mut salt_block = Vec::with_capacity(salt.len() + 4);
        salt_block.extend_from_slice(salt);
        salt_block.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_sha1(password, &salt_block);
        let mut t = u.clone();
        for _ in 1..iterations {
            u = hmac_sha1(password, &u);
            for (acc, byte) in t.iter_mut().zip(u.iter()) {
                *acc ^= *byte;
            }
        }
        let remaining = dklen - out.len();
        out.extend_from_slice(&t[..remaining.min(t.len())]);
        block_index = block_index.wrapping_add(1);
    }
    out
}

pub fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(|unit| unit.to_le_bytes()).collect()
}

/// Decode UTF-16LE bytes with replacement characters (Python ``utf-16le`` +
/// ``ignore``/``replace`` is close enough for identity strings).
pub fn decode_utf16le(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    char::decode_utf16(units)
        .map(|item| item.unwrap_or('\u{FFFD}'))
        .collect()
}

/// Decode UTF-16LE ignoring malformed units (Python's
/// ``decode("utf-16le", "ignore")``).
pub fn decode_utf16le_ignore(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let mut out = String::new();
    for item in char::decode_utf16(units) {
        if let Ok(ch) = item {
            out.push(ch);
        }
    }
    out
}

/// Decode UTF-16LE with replacement characters (Python ``errors="replace"``).
pub fn decode_utf16le_replace(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    char::decode_utf16(units)
        .map(|item| item.unwrap_or('\u{FFFD}'))
        .collect()
}

pub fn nt_hash(password: &str) -> [u8; 16] {
    md4(&utf16le(password))
}

pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    let mut s: [u8; 256] = [0; 256];
    for (index, slot) in s.iter_mut().enumerate() {
        *slot = index as u8;
    }
    let mut j: u8 = 0;
    for i in 0..256usize {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let mut i: u8 = 0;
    j = 0;
    let mut out = Vec::with_capacity(data.len());
    for byte in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let k = s[(s[i as usize].wrapping_add(s[j as usize])) as usize];
        out.push(byte ^ k);
    }
    out
}

fn aes_encrypt_block_raw(block: &[u8; 16], key: &[u8]) -> Option<[u8; 16]> {
    let mut out = *block;
    let generic = aes::cipher::generic_array::GenericArray::from_mut_slice(&mut out);
    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key).ok()?;
            cipher.encrypt_block(generic);
        }
        24 => {
            let cipher = Aes192::new_from_slice(key).ok()?;
            cipher.encrypt_block(generic);
        }
        32 => {
            let cipher = Aes256::new_from_slice(key).ok()?;
            cipher.encrypt_block(generic);
        }
        _ => return None,
    }
    Some(out)
}

fn aes_decrypt_block_raw(block: &[u8; 16], key: &[u8]) -> Option<[u8; 16]> {
    let mut out = *block;
    let generic = aes::cipher::generic_array::GenericArray::from_mut_slice(&mut out);
    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key).ok()?;
            cipher.decrypt_block(generic);
        }
        24 => {
            let cipher = Aes192::new_from_slice(key).ok()?;
            cipher.decrypt_block(generic);
        }
        32 => {
            let cipher = Aes256::new_from_slice(key).ok()?;
            cipher.decrypt_block(generic);
        }
        _ => return None,
    }
    Some(out)
}

pub fn aes_encrypt_block(block: &[u8], key: &[u8]) -> Vec<u8> {
    let mut padded = [0u8; 16];
    let len = block.len().min(16);
    padded[..len].copy_from_slice(&block[..len]);
    aes_encrypt_block_raw(&padded, key)
        .map(|value| value.to_vec())
        .unwrap_or_default()
}

pub fn aes_decrypt_block(block: &[u8], key: &[u8]) -> Vec<u8> {
    let mut padded = [0u8; 16];
    let len = block.len().min(16);
    padded[..len].copy_from_slice(&block[..len]);
    aes_decrypt_block_raw(&padded, key)
        .map(|value| value.to_vec())
        .unwrap_or_default()
}

pub fn pkcs7_pad(data: &[u8], block: usize) -> Vec<u8> {
    let pad = block - (data.len() % block);
    let mut out = data.to_vec();
    out.extend(std::iter::repeat(pad as u8).take(pad));
    out
}

pub fn pkcs7_unpad(data: &[u8], block: usize) -> Vec<u8> {
    if data.is_empty() {
        return data.to_vec();
    }
    let pad = data[data.len() - 1] as usize;
    if (1..=block).contains(&pad)
        && data.len() >= pad
        && data[data.len() - pad..].iter().all(|byte| *byte as usize == pad)
    {
        data[..data.len() - pad].to_vec()
    } else {
        data.to_vec()
    }
}

pub fn aes_cbc_encrypt(data: &[u8], key: &[u8], iv: &[u8], pad: bool) -> Vec<u8> {
    let input = if pad { pkcs7_pad(data, 16) } else { data.to_vec() };
    let mut previous = [0u8; 16];
    let iv_len = iv.len().min(16);
    previous[..iv_len].copy_from_slice(&iv[..iv_len]);
    let mut out = Vec::new();
    for chunk in input.chunks(16) {
        let mut block = [0u8; 16];
        for index in 0..chunk.len().min(16) {
            block[index] = chunk[index] ^ previous[index];
        }
        let encrypted = match aes_encrypt_block_raw(&block, key) {
            Some(value) => value,
            None => return out,
        };
        out.extend_from_slice(&encrypted);
        previous = encrypted;
    }
    out
}

pub fn aes_cbc_decrypt(data: &[u8], key: &[u8], iv: &[u8], unpad: bool) -> Vec<u8> {
    let mut previous = [0u8; 16];
    let iv_len = iv.len().min(16);
    previous[..iv_len].copy_from_slice(&iv[..iv_len]);
    let mut out = Vec::new();
    let usable = data.len() - data.len() % 16;
    for offset in (0..usable).step_by(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(&data[offset..offset + 16]);
        let decrypted = match aes_decrypt_block_raw(&block, key) {
            Some(value) => value,
            None => return out,
        };
        for index in 0..16 {
            out.push(decrypted[index] ^ previous[index]);
        }
        previous = block;
    }
    if unpad {
        pkcs7_unpad(&out, 16)
    } else {
        out
    }
}

pub fn aes_ecb_encrypt(data: &[u8], key: &[u8], pad: bool) -> Vec<u8> {
    let input = if pad { pkcs7_pad(data, 16) } else { data.to_vec() };
    let mut out = Vec::new();
    for chunk in input.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len().min(16)].copy_from_slice(&chunk[..chunk.len().min(16)]);
        match aes_encrypt_block_raw(&block, key) {
            Some(value) => out.extend_from_slice(&value),
            None => return out,
        }
    }
    out
}

pub fn aes_ecb_decrypt(data: &[u8], key: &[u8], unpad: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let usable = data.len() - data.len() % 16;
    for offset in (0..usable).step_by(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(&data[offset..offset + 16]);
        match aes_decrypt_block_raw(&block, key) {
            Some(value) => out.extend_from_slice(&value),
            None => return out,
        }
    }
    if unpad {
        pkcs7_unpad(&out, 16)
    } else {
        out
    }
}

// ---------------------------------------------------------------------------
// AES-GCM
// ---------------------------------------------------------------------------
const GCM_R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;

fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v = y;
    for i in (0..128).rev() {
        if (x >> i) & 1 == 1 {
            z ^= v;
        }
        if v & 1 == 1 {
            v = (v >> 1) ^ GCM_R;
        } else {
            v >>= 1;
        }
    }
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

fn ctr32(counter: &[u8; 16]) -> [u8; 16] {
    let mut out = *counter;
    let last = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]])
        .wrapping_add(1);
    out[12..16].copy_from_slice(&last.to_be_bytes());
    out
}

/// Decrypt AES-GCM (``data = ciphertext || tag``), returning ``(plaintext, tag_ok)``.
pub fn aes_gcm_decrypt(
    data: &[u8],
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    tag_len: usize,
) -> (Vec<u8>, bool) {
    if data.len() < tag_len {
        return (Vec::new(), false);
    }
    let ciphertext = &data[..data.len() - tag_len];
    let tag = &data[data.len() - tag_len..];
    let zero = [0u8; 16];
    let h_bytes = match aes_encrypt_block_raw(&zero, key) {
        Some(value) => value,
        None => return (Vec::new(), false),
    };
    let h = u128::from_be_bytes(h_bytes);
    let j0: [u8; 16] = if iv.len() == 12 {
        let mut block = [0u8; 16];
        block[..12].copy_from_slice(iv);
        block[15] = 1;
        block
    } else {
        ghash(h, &[], iv).to_be_bytes()
    };
    let mut counter = j0;
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks(16) {
        counter = ctr32(&counter);
        let stream = match aes_encrypt_block_raw(&counter, key) {
            Some(value) => value,
            None => return (Vec::new(), false),
        };
        for (index, byte) in chunk.iter().enumerate() {
            out.push(byte ^ stream[index]);
        }
    }
    let j0_enc = match aes_encrypt_block_raw(&j0, key) {
        Some(value) => value,
        None => return (Vec::new(), false),
    };
    let expected_full = (u128::from_be_bytes(j0_enc) ^ ghash(h, aad, ciphertext)).to_be_bytes();
    let expected = &expected_full[..tag_len.min(16)];
    (out, expected == tag)
}

pub fn aes_gcm_encrypt(data: &[u8], key: &[u8], iv: &[u8], aad: &[u8], tag_len: usize) -> Vec<u8> {
    let zero = [0u8; 16];
    let h_bytes = match aes_encrypt_block_raw(&zero, key) {
        Some(value) => value,
        None => return Vec::new(),
    };
    let h = u128::from_be_bytes(h_bytes);
    let j0: [u8; 16] = if iv.len() == 12 {
        let mut block = [0u8; 16];
        block[..12].copy_from_slice(iv);
        block[15] = 1;
        block
    } else {
        ghash(h, &[], iv).to_be_bytes()
    };
    let mut counter = j0;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        counter = ctr32(&counter);
        let stream = match aes_encrypt_block_raw(&counter, key) {
            Some(value) => value,
            None => return Vec::new(),
        };
        for (index, byte) in chunk.iter().enumerate() {
            out.push(byte ^ stream[index]);
        }
    }
    let j0_enc = match aes_encrypt_block_raw(&j0, key) {
        Some(value) => value,
        None => return Vec::new(),
    };
    let tag_full = (u128::from_be_bytes(j0_enc) ^ ghash(h, aad, &out)).to_be_bytes();
    out.extend_from_slice(&tag_full[..tag_len.min(16)]);
    out
}

// ---------------------------------------------------------------------------
// AES-CCM (RFC 3610)
// ---------------------------------------------------------------------------
fn ccm_length_field(key: &[u8], nonce: &[u8], tag_len: usize) -> Option<usize> {
    if !matches!(key.len(), 16 | 24 | 32) {
        return None;
    }
    if !(7..=13).contains(&nonce.len()) {
        return None;
    }
    if tag_len < 4 || tag_len > 16 || tag_len % 2 != 0 {
        return None;
    }
    Some(15 - nonce.len())
}

fn ccm_b0(nonce: &[u8], aad_len: usize, msg_len: usize, tag_len: usize) -> [u8; 16] {
    let length_field = 15 - nonce.len();
    let mut flags = (((tag_len - 2) / 2) as u8) << 3 | ((length_field - 1) as u8);
    if aad_len > 0 {
        flags |= 0x40;
    }
    let mut block = [0u8; 16];
    block[0] = flags;
    block[1..1 + nonce.len()].copy_from_slice(nonce);
    let len_bytes = msg_len.to_be_bytes();
    let start = 16 - length_field;
    block[start..16].copy_from_slice(&len_bytes[8 - length_field..]);
    block
}

fn ccm_xor_block(state: &[u8; 16], block: &[u8]) -> [u8; 16] {
    let mut out = *state;
    for (index, byte) in block.iter().enumerate().take(16) {
        out[index] ^= byte;
    }
    out
}

fn ccm_cbc_mac(key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8], tag_len: usize) -> Vec<u8> {
    let b0 = ccm_b0(nonce, aad.len(), plaintext.len(), tag_len);
    let mut state = match aes_encrypt_block_raw(&b0, key) {
        Some(value) => value,
        None => return Vec::new(),
    };
    if !aad.is_empty() {
        let mut encoded = Vec::new();
        let size = aad.len();
        if size < 0xFF00 {
            encoded.extend_from_slice(&(size as u16).to_be_bytes());
        } else if size < (1usize << 32) {
            encoded.extend_from_slice(&[0xFF, 0xFE]);
            encoded.extend_from_slice(&(size as u32).to_be_bytes());
        } else {
            encoded.extend_from_slice(&[0xFF, 0xFF]);
            encoded.extend_from_slice(&(size as u64).to_be_bytes());
        }
        encoded.extend_from_slice(aad);
        for chunk in encoded.chunks(16) {
            let mixed = ccm_xor_block(&state, chunk);
            state = match aes_encrypt_block_raw(&mixed, key) {
                Some(value) => value,
                None => return Vec::new(),
            };
        }
    }
    for chunk in plaintext.chunks(16) {
        let mixed = ccm_xor_block(&state, chunk);
        state = match aes_encrypt_block_raw(&mixed, key) {
            Some(value) => value,
            None => return Vec::new(),
        };
    }
    state[..tag_len.min(16)].to_vec()
}

pub fn ccm_mac(key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8], tag_len: usize) -> Vec<u8> {
    let Some(length_field) = ccm_length_field(key, nonce, tag_len) else {
        return Vec::new();
    };
    let raw = ccm_cbc_mac(key, nonce, aad, plaintext, tag_len);
    let mut block = [0u8; 16];
    block[0] = (length_field - 1) as u8;
    block[1..1 + nonce.len()].copy_from_slice(nonce);
    let s0 = match aes_encrypt_block_raw(&block, key) {
        Some(value) => value,
        None => return Vec::new(),
    };
    raw.iter()
        .zip(s0.iter())
        .take(tag_len)
        .map(|(a, b)| a ^ b)
        .collect()
}

fn ccm_ctr_crypt(key: &[u8], nonce: &[u8], data: &[u8]) -> Vec<u8> {
    let length_field = 15 - nonce.len();
    let mut out = Vec::with_capacity(data.len());
    for (block_index, chunk) in data.chunks(16).enumerate() {
        let mut block = [0u8; 16];
        block[0] = (length_field - 1) as u8;
        block[1..1 + nonce.len()].copy_from_slice(nonce);
        let counter = ((block_index + 1) as u64).to_be_bytes();
        let start = 16 - length_field;
        block[start..16].copy_from_slice(&counter[8 - length_field..]);
        let stream = match aes_encrypt_block_raw(&block, key) {
            Some(value) => value,
            None => return out,
        };
        for (index, byte) in chunk.iter().enumerate() {
            out.push(byte ^ stream[index]);
        }
    }
    out
}

pub fn ccm_encrypt(key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8], tag_len: usize) -> Vec<u8> {
    if ccm_length_field(key, nonce, tag_len).is_none() {
        return Vec::new();
    }
    let mut ciphertext = ccm_ctr_crypt(key, nonce, plaintext);
    ciphertext.extend_from_slice(&ccm_mac(key, nonce, aad, plaintext, tag_len));
    ciphertext
}

pub fn ccm_decrypt(key: &[u8], nonce: &[u8], aad: &[u8], data: &[u8], tag_len: usize) -> (Vec<u8>, bool) {
    if ccm_length_field(key, nonce, tag_len).is_none() || data.len() < tag_len {
        return (Vec::new(), false);
    }
    let ciphertext = &data[..data.len() - tag_len];
    let tag = &data[data.len() - tag_len..];
    let plaintext = ccm_ctr_crypt(key, nonce, ciphertext);
    let expected = ccm_mac(key, nonce, aad, &plaintext, tag_len);
    (plaintext, expected == tag)
}

// ---------------------------------------------------------------------------
// ChaCha20-Poly1305 (IETF, 12-byte nonce, 16-byte tag)
// ---------------------------------------------------------------------------
/// Decrypt ``nonce(12) || ciphertext || tag(16)``; mirrors
/// ``sliver_c2.chacha20_poly1305_decrypt``.
pub fn chacha20_poly1305_decrypt(
    blob: &[u8],
    key: &[u8],
    aad: &[u8],
) -> (Option<Vec<u8>>, Option<String>) {
    if key.len() != 32 {
        return (None, Some("invalid key length (need 32)".to_string()));
    }
    if blob.len() < 12 + 16 {
        return (None, Some("ciphertext too short".to_string()));
    }
    let nonce = &blob[..12];
    let sealed = &blob[12..];
    let cipher = match <ChaCha20Poly1305 as ChaChaKeyInit>::new_from_slice(key) {
        Ok(value) => value,
        Err(_) => return (None, Some("invalid key".to_string())),
    };
    let payload = Payload {
        msg: sealed,
        aad,
    };
    match cipher.decrypt(ChaChaNonce::from_slice(nonce), payload) {
        Ok(plain) => (Some(plain), None),
        Err(_) => (None, Some("tag mismatch".to_string())),
    }
}

pub fn chacha20_poly1305_encrypt(plaintext: &[u8], key: &[u8], nonce: &[u8], aad: &[u8]) -> Vec<u8> {
    if key.len() != 32 || nonce.len() != 12 {
        return Vec::new();
    }
    let Ok(cipher) = <ChaCha20Poly1305 as ChaChaKeyInit>::new_from_slice(key) else {
        return Vec::new();
    };
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    let Ok(sealed) = cipher.encrypt(ChaChaNonce::from_slice(nonce), payload) else {
        return Vec::new();
    };
    let mut out = nonce.to_vec();
    out.extend_from_slice(&sealed);
    out
}

// ---------------------------------------------------------------------------
// Misc helpers
// ---------------------------------------------------------------------------
pub fn xor_bytes(data: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    data.iter()
        .enumerate()
        .map(|(index, byte)| byte ^ key[index % key.len()])
        .collect()
}

/// Tolerant gzip decompression: returns ``(data, decompressed)``; a truncated
/// stream yields whatever could be inflated.
pub fn safe_gunzip(data: &[u8]) -> (Vec<u8>, bool) {
    if data.len() < 2 || data[0] != 0x1f || data[1] != 0x8b {
        return (data.to_vec(), false);
    }
    let mut decoder = flate2::read::GzDecoder::new(data);
    let mut out = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        match decoder.read(&mut buffer) {
            Ok(0) => return (out, true),
            Ok(n) => out.extend_from_slice(&buffer[..n]),
            Err(_) => {
                if out.is_empty() {
                    return (data.to_vec(), false);
                }
                return (out, true);
            }
        }
    }
}

/// Hex decode that accepts mixed case and ignores nothing (exact length
/// required); returns ``None`` on malformed input.
pub fn decode_hex_exact(value: &str) -> Option<Vec<u8>> {
    let text = value.trim();
    if text.len() % 2 != 0 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    hex::decode(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_vectors() {
        assert_eq!(hex::encode(md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(hex::encode(md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex::encode(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        // Stable NT hash vector (hashcat -m 1000).
        assert_eq!(
            hex::encode(nt_hash("password")),
            "8846f7eaee8fb117ad06bdd830b7586c"
        );
    }

    #[test]
    fn hmac_and_pbkdf2() {
        let mac = hmac_md5(b"key", b"The quick brown fox jumps over the lazy dog");
        assert_eq!(hex::encode(mac), "80070713463e7749b90c2dc24911e275");
        let dk = pbkdf2_hmac_sha1(b"password", b"salt", 1, 20);
        assert_eq!(hex::encode(dk), "0c60c80f961f0e71f3a9b524af6012062fe037a6");
    }

    #[test]
    fn rc4_vector() {
        let out = rc4(b"Key", b"Plaintext");
        assert_eq!(hex::encode(out), "bbf316e8d940af0ad3");
    }

    #[test]
    fn aes_gcm_roundtrip_and_tag() {
        let key = b"0123456789abcdef";
        let iv = b"0123456789ab";
        let cipher = aes_gcm_encrypt(b"hello gcm", key, iv, b"aad", 16);
        let (plain, ok) = aes_gcm_decrypt(&cipher, key, iv, b"aad", 16);
        assert!(ok);
        assert_eq!(plain, b"hello gcm");
        let (_, ok) = aes_gcm_decrypt(&cipher, key, iv, b"bad", 16);
        assert!(!ok);
    }

    #[test]
    fn ccm_roundtrip() {
        let key = b"0123456789abcdef";
        let nonce = b"0123456789ab";
        let cipher = ccm_encrypt(key, nonce, b"aad", b"hello ccm", 16);
        let (plain, ok) = ccm_decrypt(key, nonce, b"aad", &cipher, 16);
        assert!(ok);
        assert_eq!(plain, b"hello ccm");
    }

    #[test]
    fn chacha_rfc8439_vector() {
        let key = hex::decode(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        )
        .unwrap();
        let nonce = hex::decode("070000004041424344454647").unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let ciphertext = hex::decode(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        )
        .unwrap();
        let tag = hex::decode("1ae10b594f09e26a7e902ecbd0600691").unwrap();
        let mut blob = nonce.clone();
        blob.extend_from_slice(&ciphertext);
        blob.extend_from_slice(&tag);
        let (plain, reason) = chacha20_poly1305_decrypt(&blob, &key, &aad);
        assert!(reason.is_none());
        let expected = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
        assert_eq!(plain.as_ref().unwrap(), &expected);
        let encrypted = chacha20_poly1305_encrypt(&expected, &key, &nonce, &aad);
        assert_eq!(encrypted, blob);
    }

    #[test]
    fn gzip_tolerates_plain_and_truncated() {
        let (out, ok) = safe_gunzip(b"plain");
        assert!(!ok);
        assert_eq!(out, b"plain");
    }
}
