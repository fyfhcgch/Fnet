//! Byte-level Shannon entropy analysis (port of ``fnet/utils/entropy.py``).

pub const HIGH_ENTROPY: f64 = 7.2;

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0;
    for count in counts {
        if count > 0 {
            let p = count as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub fn entropy_ratio(data: &[u8]) -> f64 {
    shannon_entropy(data) / 8.0
}

fn printable_ratio(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let good = data
        .iter()
        .filter(|&&b| (32..127).contains(&b) || b == 9 || b == 10 || b == 13)
        .count();
    good as f64 / data.len() as f64
}

fn round4(value: f64) -> f64 {
    (value * 10000.0).round() / 10000.0
}

#[derive(Debug, Clone)]
pub struct EntropyClass {
    pub entropy: f64,
    pub ratio: f64,
    pub am_i_encrypted: bool,
    pub hint: String,
}

pub fn classify(data: &[u8]) -> EntropyClass {
    if data.is_empty() {
        return EntropyClass {
            entropy: 0.0,
            ratio: 0.0,
            am_i_encrypted: false,
            hint: "空文件，无可分析内容".to_string(),
        };
    }
    let entropy = shannon_entropy(data);
    let ratio = entropy / 8.0;
    let printable = printable_ratio(data);
    let (am_i, hint) = if entropy > HIGH_ENTROPY && printable < 0.60 {
        (
            true,
            "高熵，疑似加密/压缩，可尝试 AES-CTR 解密（提供 password/cipher 参数）",
        )
    } else if entropy > HIGH_ENTROPY {
        (true, "高熵，可能为加密/压缩数据（含较多随机可打印字节）")
    } else if entropy < 5.0 && printable > 0.70 {
        (false, "低熵且多为可打印文本，疑似明文")
    } else {
        (entropy > 6.0, "熵值中等，结合上下文判断是否为加密数据")
    };
    EntropyClass {
        entropy: round4(entropy),
        ratio: round4(ratio),
        am_i_encrypted: am_i,
        hint: hint.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_basics() {
        assert_eq!(shannon_entropy(b"\x00\x00\x00"), 0.0);
        assert_eq!(entropy_ratio(b""), 0.0);
        let cls = classify(b"");
        assert!(!cls.am_i_encrypted);
        let plain = classify(&vec![b'A'; 100]);
        assert!(plain.entropy < 5.0);
        assert!(plain.hint.contains("明文"));
    }
}
