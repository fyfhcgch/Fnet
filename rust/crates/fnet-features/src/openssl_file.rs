//! OpenSSL encrypted file detection and decryption.
//!
//! Port of ``fnet/features/openssl_file.py``.

use std::fs;
use std::path::{Path, PathBuf};

use fnet_core::context::FeatureContext;
use serde_json::{Map, Value};

use crate::codec_w1f as codec;
use crate::entropy;
use crate::openssl_enc::{self, Recipe, Spec};

const MIN_ENTROPY_SIZE: usize = 32;
const MAX_RECIPES: usize = 24;
const PRINTABLE_LIMIT: f64 = 0.60;
const ENVELOPE_MAGIC: &[u8] = b"Salted__";
const BASE64_MAGIC: &[u8] = b"U2FsdGVkX1";

fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().map(|n| n != 0.0).unwrap_or(false),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

fn py_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(flag) => codec::python_bool_str(*flag).to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn truthy_value<'a>(params: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    params.get(key).filter(|value| is_truthy(value))
}

fn read_bytes(path: &Path) -> Option<Vec<u8>> {
    if !path.is_file() {
        return None;
    }
    fs::read(path).ok()
}

fn normalise_hex(value: &Value) -> String {
    let text = py_string(value)
        .trim()
        .replace(' ', "")
        .replace(':', "")
        .replace('-', "");
    let text = if text.to_lowercase().starts_with("0x") {
        text[2..].to_string()
    } else {
        text
    };
    text.to_lowercase()
}

fn file_candidates(ctx: &FeatureContext) -> (Vec<(String, Vec<u8>)>, Vec<String>) {
    let mut candidates: Vec<(String, Vec<u8>)> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let out_dir = &ctx.output_dir;
    if out_dir.is_dir() {
        let mut paths: Vec<PathBuf> = fs::read_dir(out_dir)
            .map(|entries| {
                entries
                    .flatten()
                    .map(|entry| entry.path())
                    .filter(|path| path.is_file())
                    .collect()
            })
            .unwrap_or_default();
        paths.sort();
        for path in paths {
            let Some(data) = read_bytes(&path) else {
                continue;
            };
            if data.is_empty() {
                continue;
            }
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if name.starts_with("icmp_tunnel_") {
                skipped.push(name);
                continue;
            }
            if openssl_enc::looks_like_generated_text(&name, &data) {
                skipped.push(name);
                continue;
            }
            candidates.push((name, data));
        }
    }
    if let Some(value) = ctx.params.get("path").filter(|value| is_truthy(value)) {
        let p = PathBuf::from(py_string(value));
        if p.is_file() {
            if let Some(data) = read_bytes(&p) {
                if !data.is_empty() {
                    let name = p
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    if name.starts_with("icmp_tunnel_") {
                        skipped.push(name);
                    } else if openssl_enc::looks_like_generated_text(&name, &data) {
                        skipped.push(name);
                    } else if !candidates.iter().any(|(existing, _)| existing == &name) {
                        candidates.push((name, data));
                    }
                }
            }
        }
    }
    (candidates, skipped)
}

fn marker_present(data: &[u8]) -> bool {
    let head: &[u8] = {
        let mut start = 0usize;
        while start < data.len() && data[start].is_ascii_whitespace() {
            start += 1;
        }
        &data[start..]
    };
    head.starts_with(ENVELOPE_MAGIC) || head.starts_with(BASE64_MAGIC)
}

fn printable_ratio_for(data: &[u8]) -> f64 {
    let info = openssl_enc::classify_payload(data);
    let value = info.printable_ratio;
    let value = if value > 1.0 {
        value / data.len().max(1) as f64
    } else {
        value
    };
    value.clamp(0.0, 1.0)
}

fn entropy_report(ctx: &mut FeatureContext, candidates: &[(String, Vec<u8>)]) {
    let mut scored = Vec::new();
    for (name, data) in candidates {
        if data.is_empty() || data.len() <= MIN_ENTROPY_SIZE {
            continue;
        }
        let cls = entropy::classify(data);
        let marker = marker_present(data);
        let printable = printable_ratio_for(data);
        let high = cls.entropy >= entropy::HIGH_ENTROPY && printable < PRINTABLE_LIMIT;
        scored.push((
            cls.entropy,
            name.clone(),
            data.len(),
            cls,
            marker,
            high,
            printable,
        ));
    }
    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    if scored.is_empty() {
        ctx.report("没有足够大的二进制文件可进行熵值分析", "info");
        return;
    }
    ctx.report("===== 疑似加密文件熵值排行（最高熵在前）=====", "good");
    for (entropy_value, name, size, cls, marker, high, printable) in &scored {
        ctx.report(
            &format!(
                "{name} (size={size}) 熵={entropy_value:.4} ratio={:.2} printable={printable:.2} -> {}",
                cls.ratio, cls.hint
            ),
            if *marker { "warn" } else { "info" },
        );
        if !(*marker || *high) {
            continue;
        }
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("path".to_string(), name.clone());
        extra.insert("size".to_string(), size.to_string());
        extra.insert("entropy".to_string(), codec::python_float_str(cls.entropy));
        extra.insert("ratio".to_string(), codec::python_float_str(cls.ratio));
        extra.insert("marker".to_string(), codec::python_bool_str(*marker).to_string());
        extra.insert("printable".to_string(), codec::python_float_str(*printable));
        ctx.add_finding(
            "file",
            &format!("疑似加密文件 {name}"),
            "",
            &format!(
                "熵 {entropy_value:.4}（ratio {:.2}, printable {printable:.2}） {}",
                cls.ratio, cls.hint
            ),
            "info",
            Some(extra),
        );
    }
    ctx.report("若需解密，请提供 password（及可选 cipher/kdf 参数）", "info");
}

fn envelope_finding(
    ctx: &mut FeatureContext,
    name: &str,
    env: &openssl_enc::OpenSslEnvelope,
    encoding_override: Option<&str>,
) {
    let salt_hex = hex::encode(&env.salt);
    let marker = env.marker.clone();
    let enc = match encoding_override {
        Some(value) if !value.is_empty() => value.to_string(),
        _ => {
            if env.encoding.is_empty() {
                "raw".to_string()
            } else {
                env.encoding.clone()
            }
        }
    };
    let salt_len = env.salt_len;
    let size = env.ciphertext.len();
    let level = if marker.is_empty() { "info" } else { "warn" };
    let detail = format!(
        "编码={enc}, salt={}, salt 长度={salt_len}, 密文大小={size}, 标记={}",
        if salt_hex.is_empty() { "无" } else { &salt_hex },
        if marker.is_empty() { "无" } else { &marker }
    );
    ctx.report(
        &format!("检测到 OpenSSL 信封 {name}: {detail}"),
        level,
    );
    let mut extra = std::collections::BTreeMap::new();
    extra.insert("path".to_string(), name.to_string());
    extra.insert("encoding".to_string(), enc);
    extra.insert("salt".to_string(), salt_hex);
    extra.insert("salt_len".to_string(), salt_len.to_string());
    extra.insert("size".to_string(), size.to_string());
    extra.insert("marker".to_string(), marker);
    ctx.add_finding(
        "file",
        &format!("OpenSSL 密文信封 {name}"),
        "",
        &detail,
        level,
        Some(extra),
    );
}

fn report_envelopes(ctx: &mut FeatureContext, candidates: &[(String, Vec<u8>)]) {
    for (name, data) in candidates {
        if ctx.check_cancel().is_err() {
            return;
        }
        if let Some(env) = openssl_enc::detect_envelope(data, 8, None) {
            envelope_finding(ctx, name, &env, None);
        }
        let decoded = openssl_enc::decode_base64_candidates(data);
        for (plain, label) in decoded {
            if ctx.check_cancel().is_err() {
                return;
            }
            if let Some(env2) = openssl_enc::detect_envelope(&plain, 8, None) {
                envelope_finding(ctx, name, &env2, Some(&label));
            }
        }
    }
}

fn resolve_password(ctx: &FeatureContext, params: &Map<String, Value>) -> String {
    if let Some(pw) = params.get("password") {
        if !matches!(pw, Value::Null) {
            let text = py_string(pw);
            if !text.is_empty() {
                return text;
            }
        }
    }
    if let Some(pf) = truthy_value(params, "password_file") {
        let path = PathBuf::from(py_string(pf));
        match fs::read(&path) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes).to_string();
                for line in text.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        return trimmed.to_string();
                    }
                }
            }
            Err(err) => {
                ctx.report(&format!("读取 password_file 失败: {err}"), "warn");
            }
        }
    }
    String::new()
}

fn int_param(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|f| f as i64)),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        Value::Bool(flag) => Some(if *flag { 1 } else { 0 }),
        _ => None,
    }
}

fn build_spec(params: &Map<String, Value>) -> Spec {
    let mut spec = Spec::default();
    if let Some(value) = truthy_value(params, "cipher") {
        let name = py_string(value);
        spec.cipher = Some(name.clone());
        let parsed = openssl_enc::parse_cipher(Some(&name));
        spec.key_len = Some(parsed.key_len);
        spec.iv_len = Some(parsed.iv_len);
        spec.mode = Some(parsed.mode);
    }
    if let Some(value) = truthy_value(params, "kdf") {
        spec.kdf = Some(py_string(value).to_lowercase());
    }
    if let Some(value) = truthy_value(params, "digest").or_else(|| truthy_value(params, "md")) {
        spec.digest = Some(py_string(value).to_lowercase());
    }
    let iterations_value = if params.contains_key("iterations") {
        params.get("iterations")
    } else {
        params.get("iter")
    };
    if let Some(value) = iterations_value {
        if !matches!(value, Value::Null) {
            if let Some(number) = int_param(value) {
                spec.iterations = Some(number);
            }
        }
    }
    if let Some(value) = params.get("saltlen") {
        if !matches!(value, Value::Null) {
            if let Some(number) = int_param(value) {
                spec.salt_len = Some(number);
            }
        }
    }
    if params.contains_key("nosalt") {
        spec.nosalt = Some(is_truthy(&params["nosalt"]));
    }
    for key in ["base64", "zlib", "nopad"] {
        if params.contains_key(key) {
            let value = is_truthy(&params[key]);
            match key {
                "base64" => spec.base64 = Some(value),
                "zlib" => spec.zlib = Some(value),
                _ => spec.nopad = Some(value),
            }
        }
    }
    if let Some(value) = truthy_value(params, "key_hex").or_else(|| truthy_value(params, "key")) {
        spec.key_hex = Some(normalise_hex(value));
    }
    if let Some(value) = truthy_value(params, "iv_hex").or_else(|| truthy_value(params, "iv")) {
        spec.iv_hex = Some(normalise_hex(value));
    }
    spec
}

fn explicit_salt(params: &Map<String, Value>) -> Vec<u8> {
    if let Some(value) = truthy_value(params, "salt_hex") {
        let cleaned = normalise_hex(value);
        if let Ok(salt) = hex::decode(&cleaned) {
            if !salt.is_empty() {
                return salt;
            }
        }
    }
    if let Some(value) = params.get("salt") {
        if !matches!(value, Value::Null) {
            let text = py_string(value);
            if !text.is_empty() {
                return text.into_bytes();
            }
        }
    }
    Vec::new()
}

fn with_explicit_salt(data: &[u8], salt: &[u8]) -> Vec<u8> {
    if salt.is_empty() {
        return data.to_vec();
    }
    if data.starts_with(ENVELOPE_MAGIC) {
        let mut out = ENVELOPE_MAGIC.to_vec();
        out.extend_from_slice(salt);
        let skip = (ENVELOPE_MAGIC.len() + salt.len()).min(data.len());
        out.extend_from_slice(&data[skip..]);
        out
    } else {
        let mut out = ENVELOPE_MAGIC.to_vec();
        out.extend_from_slice(salt);
        out.extend_from_slice(data);
        out
    }
}

fn count_recipes(spec: &Spec) -> usize {
    let recipes = openssl_enc::recipe_candidates(Some(spec));
    if recipes.is_empty() {
        1
    } else {
        recipes.len().min(MAX_RECIPES)
    }
}

fn decrypt_target(
    ctx: &FeatureContext,
    raw: &[u8],
    password: &str,
    spec: &Spec,
    salt: &[u8],
    max_recipes: usize,
) -> Option<openssl_enc::DecryptResult> {
    let mut variants: Vec<(Vec<u8>, String, Spec)> = vec![(raw.to_vec(), "raw".to_string(), spec.clone())];
    for (decoded, label) in openssl_enc::decode_base64_candidates(raw) {
        let mut local = spec.clone();
        if label != "raw" {
            local.base64 = Some(false);
        }
        variants.push((decoded, label, local));
    }
    if spec.zlib.unwrap_or(false) {
        if let Some(expanded) = openssl_enc::safe_inflate(raw, openssl_enc::MAX_INFLATE_BYTES) {
            if expanded != raw {
                let mut local = spec.clone();
                local.zlib = Some(false);
                variants.insert(0, (expanded, "zlib-outer".to_string(), local));
            }
        }
    }
    for (data, _label, local_spec) in variants {
        if ctx.check_cancel().is_err() {
            return None;
        }
        let payload = if !salt.is_empty() {
            with_explicit_salt(&data, salt)
        } else {
            data
        };
        if let Some(result) = openssl_enc::decrypt_envelope(
            &payload,
            password.as_bytes(),
            Some(&local_spec),
            max_recipes,
        ) {
            return Some(result);
        }
    }
    None
}

fn python_recipe_str(recipe: &Recipe) -> String {
    let salt = if recipe.salt.is_empty() {
        "''".to_string()
    } else {
        codec::python_bytes_repr(&recipe.salt)
    };
    format!(
        "{{'cipher': {}, 'key_len': {}, 'mode': {}, 'iv_len': {}, 'kdf': {}, 'digest': {}, 'iterations': {}, 'salt_len': {}, 'nosalt': {}, 'base64': {}, 'zlib': {}, 'nopad': {}, 'key_hex': {}, 'iv_hex': {}, 'salt_hex': {}, 'salt': {}}}",
        codec::python_str_repr(&recipe.cipher),
        recipe.key_len,
        codec::python_str_repr(&recipe.mode),
        recipe.iv_len,
        codec::python_str_repr(&recipe.kdf),
        codec::python_str_repr(&recipe.digest),
        recipe.iterations,
        recipe.salt_len,
        codec::python_bool_str(recipe.nosalt),
        codec::python_bool_str(recipe.base64),
        codec::python_bool_str(recipe.zlib),
        codec::python_bool_str(recipe.nopad),
        codec::python_str_repr(&recipe.key_hex),
        codec::python_str_repr(&recipe.iv_hex),
        codec::python_str_repr(&recipe.salt_hex),
        salt
    )
}

fn report_success(ctx: &mut FeatureContext, name: &str, result: &openssl_enc::DecryptResult) {
    let plain = &result.plaintext;
    let recipe = &result.recipe;
    let mut flags = result.flags.clone();
    if flags.is_empty() {
        flags = codec::tunnel_find_flags_bytes(plain);
    }
    let signatures = result.signatures.clone();
    let env = &result.envelope;
    let salt_hex = hex::encode(&env.salt);
    let encoding = env.encoding.clone();
    let flags_str = codec::python_list_str(&flags);
    let signatures_str = codec::python_list_str(&signatures);
    ctx.report(
        &format!(
            "解密成功: {name} ({} bytes), cipher={} mode={} kdf={} digest={} iter={} salt={} encoding={} flags={flags_str}",
            plain.len(),
            if recipe.cipher.is_empty() { "?" } else { &recipe.cipher },
            if recipe.mode.is_empty() { "?" } else { &recipe.mode },
            if recipe.kdf.is_empty() { "?" } else { &recipe.kdf },
            if recipe.digest.is_empty() { "?" } else { &recipe.digest },
            recipe.iterations,
            if salt_hex.is_empty() { "无" } else { &salt_hex },
            if encoding.is_empty() { "raw" } else { &encoding },
        ),
        "good",
    );
    let _ = ctx.write_output("decrypted.bin", plain);
    let stem = Path::new(name)
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_string())
        .filter(|stem| !stem.is_empty())
        .unwrap_or_else(|| "decrypted".to_string());
    let _ = ctx.write_output(&format!("{stem}.decrypted"), plain);
    let detail = format!(
        "cipher={} mode={} kdf={} digest={} iterations={} salt={} encoding={} flags={flags_str} signatures={signatures_str} 口令已脱敏",
        if recipe.cipher.is_empty() { "?" } else { &recipe.cipher },
        if recipe.mode.is_empty() { "?" } else { &recipe.mode },
        if recipe.kdf.is_empty() { "?" } else { &recipe.kdf },
        if recipe.digest.is_empty() { "?" } else { &recipe.digest },
        recipe.iterations,
        if salt_hex.is_empty() { "无" } else { &salt_hex },
        if encoding.is_empty() { "raw" } else { &encoding },
    );
    let mut extra = std::collections::BTreeMap::new();
    extra.insert("path".to_string(), name.to_string());
    extra.insert("recipe".to_string(), python_recipe_str(recipe));
    extra.insert("salt".to_string(), salt_hex);
    extra.insert("encoding".to_string(), encoding);
    extra.insert("flags".to_string(), flags_str);
    extra.insert("signatures".to_string(), signatures_str);
    ctx.add_finding(
        "file",
        &format!("OpenSSL 解密成功 {name}"),
        "",
        &detail,
        "info",
        Some(extra),
    );
}

fn optional_auto_str(value: Option<&String>) -> String {
    value
        .map(|item| item.clone())
        .unwrap_or_else(|| "auto".to_string())
}

fn optional_auto_bool(value: Option<bool>) -> String {
    match value {
        Some(flag) => codec::python_bool_str(flag).to_string(),
        None => "auto".to_string(),
    }
}

pub fn detect_encrypted_files(ctx: &mut FeatureContext) {
    ctx.set_progress(5);
    let params = ctx.params.clone();
    if ctx.check_cancel().is_err() {
        return;
    }
    let (candidates, skipped) = file_candidates(ctx);
    if !skipped.is_empty() {
        let shown: Vec<String> = skipped.iter().take(5).cloned().collect();
        ctx.report(
            &format!(
                "已跳过 {} 个生成/明文工件（{}），不参与熵值与解密分析",
                skipped.len(),
                shown.join(", ")
            ),
            "info",
        );
    }
    if candidates.is_empty() {
        ctx.report("未找到可分析的二进制文件（请用 path 参数指定文件）", "warn");
        return;
    }
    ctx.set_progress(15);
    entropy_report(ctx, &candidates);
    if ctx.check_cancel().is_err() {
        return;
    }
    ctx.set_progress(30);
    report_envelopes(ctx, &candidates);
    if ctx.check_cancel().is_err() {
        return;
    }
    ctx.set_progress(45);

    let spec = build_spec(&params);
    let salt = explicit_salt(&params);
    let password = resolve_password(ctx, &params);
    let has_key = spec
        .key_hex
        .as_ref()
        .map(|value| !value.is_empty())
        .unwrap_or(false);
    let recipe_count = count_recipes(&spec);
    ctx.report(
        &format!(
            "解密配置: kdf={} cipher={} digest={} base64={} zlib={} 候选配方={recipe_count}（口令已脱敏）",
            optional_auto_str(spec.kdf.as_ref()),
            optional_auto_str(spec.cipher.as_ref()),
            optional_auto_str(spec.digest.as_ref()),
            optional_auto_bool(spec.base64),
            optional_auto_bool(spec.zlib),
        ),
        "info",
    );
    if password.is_empty() && !has_key {
        ctx.report("未提供 password/password_file 或原始 key，仅执行检测与熵值分析", "info");
        ctx.report(
            "已知口令可用 password/path 重试；支持 pbkdf2/iter/saltlen、Base64、zlib、key/iv 等 openssl enc 参数",
            "info",
        );
        ctx.set_progress(100);
        return;
    }
    let target_path = params
        .get("path")
        .filter(|value| is_truthy(value))
        .map(py_string);
    let wanted = target_path
        .as_ref()
        .map(|value| {
            Path::new(value)
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    let mut targets: Vec<(String, Vec<u8>)> = if !wanted.is_empty() {
        candidates
            .iter()
            .filter(|(name, _)| name == &wanted)
            .cloned()
            .collect()
    } else {
        candidates.clone()
    };
    if targets.is_empty() && !wanted.is_empty() {
        ctx.report(
            &format!(
                "未找到指定文件: {}，将遍历所有候选文件尝试",
                target_path.unwrap_or_default()
            ),
            "warn",
        );
        targets = candidates.clone();
    }
    let mut success = false;
    let total = targets.len();
    for (index, (name, raw)) in targets.iter().enumerate() {
        if ctx.check_cancel().is_err() {
            return;
        }
        let step = index + 1;
        ctx.report(
            &format!("[{step}/{total}] 尝试解密: {name}（最多 {recipe_count} 种配方）"),
            "info",
        );
        if let Some(result) = decrypt_target(ctx, raw, &password, &spec, &salt, MAX_RECIPES) {
            report_success(ctx, name, &result);
            success = true;
            break;
        }
        ctx.report(&format!("{name} 解密失败（口令或配方不匹配）"), "debug");
        if total > 0 {
            ctx.set_progress(45 + (50 * step as i32 / total as i32));
        }
    }
    if !success {
        ctx.report(
            &format!(
                "未能成功解密（已尝试最多 {recipe_count} 种配方）。口令可能不正确或 cipher/kdf/salt 参数不符；CTF 可改用 generate_candidates/hashcat 生成口令字典"
            ),
            "warn",
        );
    }
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_w1f::{aes_cbc_encrypt, evp_bytes_to_key};
    use fnet_core::config::Config;
    use fnet_core::context::{CancelToken, FeatureContext};
    use fnet_core::logger::JobLog;
    use serde_json::json;
    use std::sync::Arc;

    fn make_ctx(dir: &Path, params: Value) -> (FeatureContext, Arc<JobLog>) {
        let config = Arc::new(Config::new(Some(dir.join("config.ini"))));
        let log = Arc::new(JobLog::new("test", 10_000));
        let sink: Arc<dyn fnet_core::logger::LogSink> = log.clone();
        let mut ctx = FeatureContext::new(
            config,
            sink,
            None,
            String::new(),
            Map::new(),
            None,
            CancelToken::new(),
            dir.to_path_buf(),
            "pcap".into(),
        );
        if let Value::Object(map) = params {
            ctx.params = map;
        }
        (ctx, log)
    }

    #[test]
    fn decrypts_pbkdf2_base64_and_reports_success() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let password = "hunter2";
        let plaintext = b"flag{base64-pbkdf2-aes256cbc}\n";
        let salt = [0x11u8; 8];
        let material = crate::crypto_w1f::pbkdf2_hmac(
            "sha256",
            password.as_bytes(),
            &salt,
            10000,
            48,
        )
        .unwrap();
        let key = &material[..32];
        let iv = &material[32..48];
        let body = aes_cbc_encrypt(plaintext, key, iv, true).unwrap();
        let mut blob = b"Salted__".to_vec();
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&body);
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
        fs::write(root.join("secret.enc"), b64.as_bytes()).unwrap();
        let (mut ctx, log) = make_ctx(
            root,
            json!({
                "password": password,
                "cipher": "aes-256-cbc",
                "kdf": "pbkdf2",
                "digest": "sha256",
                "iter": 10000,
                "base64": true,
                "saltlen": 8
            }),
        );
        detect_encrypted_files(&mut ctx);
        let summaries: Vec<String> = ctx.findings.iter().map(|f| f.summary.clone()).collect();
        assert!(summaries.contains(&"OpenSSL 解密成功 secret.enc".to_string()), "{summaries:?}");
        assert_eq!(fs::read(root.join("decrypted.bin")).unwrap(), plaintext);
        assert_eq!(fs::read(root.join("secret.decrypted")).unwrap(), plaintext);
        let log = log.records();
        let log_text: String = log.iter().map(|r| r.text.clone()).collect::<Vec<_>>().join("\n");
        assert!(!log_text.contains(password));
    }

    #[test]
    fn nosalt_ctr_decrypts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let password = "haha";
        let plaintext = b"flag{evp-md5-nosalt-ctr}\n";
        let (key, iv) = evp_bytes_to_key(password.as_bytes(), None, 32, 16, "md5").unwrap();
        let body = crate::crypto_w1f::aes_ctr_crypt(plaintext, &key, &iv).unwrap();
        fs::write(root.join("flag.bin"), &body).unwrap();
        let (mut ctx, _log) = make_ctx(
            root,
            json!({
                "password": password,
                "cipher": "aes-256-ctr",
                "kdf": "evp",
                "md": "md5",
                "nosalt": true
            }),
        );
        detect_encrypted_files(&mut ctx);
        let summaries: Vec<String> = ctx.findings.iter().map(|f| f.summary.clone()).collect();
        assert!(summaries.contains(&"OpenSSL 解密成功 flag.bin".to_string()), "{summaries:?}");
        assert_eq!(fs::read(root.join("decrypted.bin")).unwrap(), plaintext);
    }

    #[test]
    fn generated_text_is_skipped_and_no_password_logs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("c2_README.txt"),
            "# C2 notes\nthis is generated help text\n",
        )
        .unwrap();
        let (mut ctx, log) = make_ctx(root, json!({}));
        detect_encrypted_files(&mut ctx);
        assert!(ctx.findings.is_empty());
        let log = log.records();
        assert!(log.iter().any(|r| r.text.contains("跳过") && r.text.contains("生成")));
    }
}
