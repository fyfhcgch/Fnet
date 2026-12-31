//! Pure-Rust crypto primitives matching ``fnet/utils/crypto.py`` semantics.
//!
//! The Python helpers intentionally tolerate invalid PKCS#7 padding (they
//! return the raw plaintext instead of raising) and decrypt AES-GCM without
//! insisting on a valid tag, so the Rust versions do the same.

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use md5::{Digest, Md5};
use sha2::Sha256;

use crate::pyutil::hex_lower;

pub fn md5_digest(data: &[u8]) -> [u8; 16] {
    let digest = Md5::digest(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

pub fn md5_hex(data: &[u8]) -> String {
    hex_lower(&md5_digest(data))
}

pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

enum Cipher {
    A128(Aes128),
    A192(Aes192),
    A256(Aes256),
}

impl Cipher {
    fn new(key: &[u8]) -> Option<Self> {
        match key.len() {
            16 => Aes128::new_from_slice(key).ok().map(Cipher::A128),
            24 => Aes192::new_from_slice(key).ok().map(Cipher::A192),
            32 => Aes256::new_from_slice(key).ok().map(Cipher::A256),
            _ => None,
        }
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let generic = GenericArray::from_mut_slice(block);
        match self {
            Cipher::A128(cipher) => cipher.encrypt_block(generic),
            Cipher::A192(cipher) => cipher.encrypt_block(generic),
            Cipher::A256(cipher) => cipher.encrypt_block(generic),
        }
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        let generic = GenericArray::from_mut_slice(block);
        match self {
            Cipher::A128(cipher) => cipher.decrypt_block(generic),
            Cipher::A192(cipher) => cipher.decrypt_block(generic),
            Cipher::A256(cipher) => cipher.decrypt_block(generic),
        }
    }
}

fn encrypt_block_with(cipher: &Cipher, block: [u8; 16]) -> [u8; 16] {
    let mut out = block;
    cipher.encrypt_block(&mut out);
    out
}

fn pkcs7_unpad(mut data: Vec<u8>) -> Vec<u8> {
    if data.is_empty() {
        return data;
    }
    let pad = *data.last().unwrap() as usize;
    if (1..=16).contains(&pad)
        && data.len() >= pad
        && data[data.len() - pad..].iter().all(|&byte| byte == pad as u8)
    {
        data.truncate(data.len() - pad);
    }
    data
}

pub fn aes_cbc_decrypt(data: &[u8], key: &[u8], iv: &[u8]) -> Vec<u8> {
    let Some(cipher) = Cipher::new(key) else {
        return Vec::new();
    };
    let mut prev = [0u8; 16];
    let iv_len = iv.len().min(16);
    prev[..iv_len].copy_from_slice(&iv[..iv_len]);
    let mut out = Vec::with_capacity(data.len() / 16 * 16);
    for block in data.chunks_exact(16) {
        let mut decrypted = [0u8; 16];
        decrypted.copy_from_slice(block);
        cipher.decrypt_block(&mut decrypted);
        for index in 0..16 {
            out.push(decrypted[index] ^ prev[index]);
        }
        prev.copy_from_slice(block);
    }
    pkcs7_unpad(out)
}

pub fn aes_ecb_decrypt(data: &[u8], key: &[u8]) -> Vec<u8> {
    let Some(cipher) = Cipher::new(key) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(data.len() / 16 * 16);
    for block in data.chunks_exact(16) {
        let mut decrypted = [0u8; 16];
        decrypted.copy_from_slice(block);
        cipher.decrypt_block(&mut decrypted);
        out.extend_from_slice(&decrypted);
    }
    pkcs7_unpad(out)
}

// -- AES-GCM -----------------------------------------------------------------

const GCM_R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;

fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v = y;
    for shift in (0..128).rev() {
        if (x >> shift) & 1 == 1 {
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

fn padded_block_u128(chunk: &[u8]) -> u128 {
    let mut buffer = [0u8; 16];
    buffer[..chunk.len()].copy_from_slice(chunk);
    u128::from_be_bytes(buffer)
}

fn ghash(h: u128, aad: &[u8], ciphertext: &[u8]) -> u128 {
    let mut y: u128 = 0;
    for chunk in aad.chunks(16) {
        y = gf128_mul(y ^ padded_block_u128(chunk), h);
    }
    for chunk in ciphertext.chunks(16) {
        y = gf128_mul(y ^ padded_block_u128(chunk), h);
    }
    let length = ((aad.len() as u128 * 8) << 64) | (ciphertext.len() as u128 * 8);
    gf128_mul(y ^ length, h)
}

fn ctr32(counter: u128) -> u128 {
    let last = (counter as u32).wrapping_add(1);
    (counter & !0xFFFF_FFFFu128) | last as u128
}

/// Decrypt AES-GCM and return ``(plaintext, tag_valid)``.
pub fn aes_gcm_decrypt(data: &[u8], key: &[u8], iv: &[u8]) -> (Vec<u8>, bool) {
    let tag_len = 16usize;
    if data.len() < tag_len {
        return (Vec::new(), false);
    }
    let Some(cipher) = Cipher::new(key) else {
        return (Vec::new(), false);
    };
    let (ciphertext, tag) = data.split_at(data.len() - tag_len);
    let h = u128::from_be_bytes(encrypt_block_with(&cipher, [0u8; 16]));
    let j0 = if iv.len() == 12 {
        let mut buffer = [0u8; 16];
        buffer[..12].copy_from_slice(iv);
        buffer[15] = 1;
        u128::from_be_bytes(buffer)
    } else {
        ghash(h, &[], iv)
    };
    let mut counter = j0;
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks(16) {
        counter = ctr32(counter);
        let stream = encrypt_block_with(&cipher, counter.to_be_bytes());
        for (index, &byte) in chunk.iter().enumerate() {
            out.push(byte ^ stream[index]);
        }
    }
    let expected = u128::from_be_bytes(encrypt_block_with(&cipher, j0.to_be_bytes()))
        ^ ghash(h, &[], ciphertext);
    let valid = expected.to_be_bytes() == tag;
    (out, valid)
}

// -- RC4 / helpers -----------------------------------------------------------

pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return Vec::new();
    }
    let mut s: [u8; 256] = [0; 256];
    for (index, slot) in s.iter_mut().enumerate() {
        *slot = index as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xff;
        s.swap(i, j);
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    let mut j = 0usize;
    for &byte in data {
        i = (i + 1) & 0xff;
        j = (j + s[i] as usize) & 0xff;
        s.swap(i, j);
        let index = (s[i] as usize + s[j] as usize) & 0xff;
        out.push(byte ^ s[index]);
    }
    out
}

pub fn xor_bytes(data: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return Vec::new();
    }
    data.iter()
        .enumerate()
        .map(|(index, &byte)| byte ^ key[index % key.len()])
        .collect()
}

/// ``looks_printable`` from ``fnet/utils/crypto.py``: bytes above 127 count
/// as printable here (unlike ``printable_ratio``).
pub fn looks_printable(data: &[u8], threshold: f64) -> bool {
    if data.is_empty() {
        return false;
    }
    let good = data
        .iter()
        .filter(|&&byte| (32..127).contains(&byte) || byte == 9 || byte == 10 || byte == 13 || byte > 127)
        .count();
    good as f64 / data.len() as f64 >= threshold
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        for pair in bytes.chunks(2) {
            let high = (pair[0] as char).to_digit(16).unwrap() as u8;
            let low = (pair[1] as char).to_digit(16).unwrap() as u8;
            out.push((high << 4) | low);
        }
        out
    }

    #[test]
    fn md5_and_sha256_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex_lower(&sha256_digest(b"abc")[..8]),
            "ba7816bf8f01cfea"
        );
    }

    #[test]
    fn aes_cbc_matches_python_and_tolerates_bad_padding() {
        // AES-128-CBC, key = 16 * 0x00, iv = 16 * 0x00, plaintext
        // "hello shiro cbc", produced by fnet.utils.crypto.aes_cbc_encrypt.
        let key = [0u8; 16];
        let iv = [0u8; 16];
        let ciphertext = unhex("3d768ceaef738989f928ca534af7a90f");
        assert_eq!(aes_cbc_decrypt(&ciphertext, &key, &iv), b"hello shiro cbc");
        assert_eq!(aes_ecb_decrypt(&ciphertext, &key).len(), 15);
        let block_key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let block_plain = unhex("6bc1bee22e409f96e93d7e117393172a");
        let cipher = Cipher::new(&block_key).unwrap();
        let mut block = [0u8; 16];
        block.copy_from_slice(&block_plain);
        cipher.encrypt_block(&mut block);
        assert_eq!(block.to_vec(), unhex("3ad77bb40d7a3660a89ecaf32466ef97"));
        // Invalid padding must be returned unchanged, like pkcs7_unpad.
        let raw = pkcs7_unpad(vec![1, 2, 3, 4]);
        assert_eq!(raw, vec![1, 2, 3, 4]);
        let padded = pkcs7_unpad(vec![1, 2, 3, 4, 4, 4, 4, 4]);
        assert_eq!(padded, vec![1, 2, 3, 4]);
        assert!(aes_cbc_decrypt(&[0u8; 8], &key, &iv).is_empty());
    }

    #[test]
    fn aes_gcm_matches_python_vector() {
        // Generated with fnet.utils.crypto.aes_gcm_encrypt:
        // key = base64("kPH+bIxk5D2deZiIxcaaaA=="), iv = b"0123456789abcdef",
        // plaintext = b"flag{shiro_gcm_unit}".
        let key = crate::pyutil::tolerant_b64_decode(b"kPH+bIxk5D2deZiIxcaaaA==").unwrap();
        let iv = b"0123456789abcdef";
        let data = unhex("6057528990f50c5560bea291155272e1e67c6e84997717fe8451c0fd5559e5c935ab384a");
        let (plain, valid) = aes_gcm_decrypt(&data, &key, iv);
        assert!(valid);
        assert_eq!(plain, b"flag{shiro_gcm_unit}");
        // Wrong key still decrypts when the tag is ignored, with valid=false.
        let bad_key = b"0123456789abcdeF";
        let (_, bad_valid) = aes_gcm_decrypt(&data, bad_key, iv);
        assert!(!bad_valid);
    }

    #[test]
    fn rc4_matches_rfc6229() {
        let key = unhex("0102030405");
        let out = rc4(&key, &[0u8; 16]);
        assert_eq!(&out[..8], &unhex("b2396305f03dc027")[..]);
    }

    #[test]
    fn printable_check_counts_high_bytes() {
        assert!(!looks_printable(b"", 0.8));
        assert!(looks_printable(&[0xff; 10], 0.8));
        assert!(!looks_printable(&[0u8, 0, 0, 0, b'a'], 0.8));
    }
}
