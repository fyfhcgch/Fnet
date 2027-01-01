//! Generic flow / protocol summaries (port of ``fnet/features/flows.py``).

use std::collections::{BTreeSet, HashMap, HashSet};
use fnet_core::context::FeatureContext;
use fnet_core::pcap::hex_to_bytes;
use fnet_core::flag::find_flags as core_find_flags;

use crate::codec;
use crate::common::{clean_cell, table};
use crate::payload_bin;
use crate::query_cache;
use crate::tunnel;
use crate::util::{
    is_public_ip, py_float_str, py_list_int, py_list_str, py_or_zero_num, py_round, OrderedMap,
};

pub const MAX_ROWS: usize = 300;

fn fields_vec(fields: &[&str]) -> Vec<String> {
    fields.iter().map(|item| item.to_string()).collect()
}

fn rows(ctx: &FeatureContext, fields: &[&str], display_filter: &str, limit: usize) -> Vec<Vec<String>> {
    let list = fields_vec(fields);
    query_cache::rows(ctx, &list, display_filter, limit, None)
}

fn dump(
    ctx: &FeatureContext,
    title: &str,
    fields: &[&str],
    display_filter: &str,
    limit: usize,
) -> Vec<Vec<String>> {
    let list = fields_vec(fields);
    let data = rows(ctx, fields, display_filter, 100_000);
    table(ctx, title, &list, &data, limit, 160);
    data
}

fn payload_rows(
    ctx: &FeatureContext,
    title: &str,
    display_filter: &str,
    fields: &[&str],
    max_lines: usize,
) {
    let list = fields_vec(fields);
    query_cache::payload_lines(ctx, title, display_filter, &list, max_lines, 0.55);
}

fn bool_str(value: bool) -> String {
    if value { "True".to_string() } else { "False".to_string() }
}

fn printable_text(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() < 4 {
        return false;
    }
    let good = chars
        .iter()
        .filter(|ch| {
            let code = **ch as u32;
            (32..127).contains(&code) || matches!(**ch, '\t' | '\r' | '\n')
        })
        .count();
    good as f64 / chars.len() as f64 > 0.85
}

fn decode_label(label: &str) -> Vec<(String, String)> {
    let mut results: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut add = |method: &str, value: &str| {
        let value = value.trim().to_string();
        if !value.is_empty()
            && value != label
            && !seen.contains(&value)
            && printable_text(&value)
        {
            seen.insert(value.clone());
            results.push((method.to_string(), value));
        }
    };
    let raw = label.replace('-', "+").replace('_', "/");
    if raw.chars().count() >= 8 {
        let trimmed = raw.trim_end_matches('=');
        add("base64", &codec::b64decode_text(trimmed));
    }
    if label.chars().count() >= 8
        && label.chars().count() % 2 == 0
        && label.chars().all(|ch| ch.is_ascii_hexdigit())
    {
        add("hex", &codec::hexdecode_text(label));
    }
    let upper = label.to_uppercase();
    let b32_ok = {
        let mut prefix = 0usize;
        let chars: Vec<char> = upper.chars().collect();
        while prefix < chars.len() && matches!(chars[prefix], 'A'..='Z' | '2'..='7') {
            prefix += 1;
        }
        prefix >= 8 && chars[prefix..].iter().all(|ch| *ch == '=')
    };
    if b32_ok {
        let text = codec::b32decode_text(label);
        if text
            .chars()
            .any(|ch| ch.is_ascii_lowercase() || ch.is_whitespace() || ch == '{' || ch == '}')
        {
            add("base32", &text);
        }
    }
    if label.contains('%') {
        add("url", &codec::urldecode_text(label));
    }
    results
}

fn counter_most_common(map: &OrderedMap<String, i64>, limit: Option<usize>) -> Vec<(String, i64)> {
    let mut items: Vec<(String, i64)> = map
        .iter()
        .map(|(key, value)| (key.clone(), *value))
        .collect();
    items.sort_by(|a, b| b.1.cmp(&a.1));
    if let Some(limit) = limit {
        items.truncate(limit);
    }
    items
}

fn epoch(value: &str) -> f64 {
    match value.trim().parse::<f64>() {
        Ok(number) if number >= 0.0 => number,
        _ => 0.0,
    }
}

fn has_epoch(value: &str) -> bool {
    let text = value.trim();
    if text.is_empty() {
        return false;
    }
    text.parse::<f64>().is_ok()
}

pub fn dns(ctx: &mut FeatureContext) {
    let field_list = [
        "frame.number",
        "dns.qry.name",
        "dns.qry.type",
        "dns.a",
        "dns.aaaa",
        "dns.flags.rcode",
    ];
    let data = dump(ctx, "DNS 查询", &field_list, "dns", MAX_ROWS);
    let names: Vec<String> = data
        .iter()
        .filter_map(|row| row.get(1).filter(|value| !value.is_empty()).cloned())
        .collect();
    let long_names: Vec<String> = names
        .iter()
        .filter(|name| name.chars().count() > 40)
        .cloned()
        .collect();
    if !long_names.is_empty() {
        ctx.report("疑似 DNS 隐蔽隧道（长域名）:", "warn");
        let mut seen: HashSet<String> = HashSet::new();
        for name in long_names {
            if seen.insert(name.clone()) {
                ctx.report(&format!("  {name}"), "warn");
                ctx.add_finding(
                    "dns",
                    &name,
                    "",
                    "长域名，疑似 DNS 隐蔽隧道",
                    "warn",
                    None,
                );
                if seen.len() >= 50 {
                    break;
                }
            }
        }
    }
    let mut labels: OrderedMap<String, i64> = OrderedMap::new();
    let mut decoded: Vec<(String, String, String)> = Vec::new();
    let mut seen_decoded: HashSet<String> = HashSet::new();
    for name in &names {
        let label = name.split('.').next().unwrap_or("").to_string();
        if let Some(count) = labels.get_mut(&label) {
            *count += 1;
        } else {
            labels.insert(label.clone(), 1);
        }
        if label.chars().count() < 8 {
            continue;
        }
        for (method, value) in decode_label(&label) {
            let key = format!("{method}:{value}");
            if seen_decoded.insert(key) {
                decoded.push((label.clone(), method, value));
            }
        }
    }
    let suspicious: Vec<(String, i64)> = labels
        .iter()
        .filter(|(label, count)| label.chars().count() >= 24 && *count > 1)
        .map(|(label, count)| (label.clone(), *count))
        .collect();
    if !suspicious.is_empty() {
        ctx.report("重复的长标签（可能是隧道数据）:", "warn");
        for (label, count) in suspicious.iter().take(30) {
            ctx.report(&format!("  {label} x{count}"), "warn");
        }
    }
    let long_labels: Vec<String> = labels
        .keys()
        .filter(|label| label.chars().count() >= 16)
        .cloned()
        .collect();
    if !long_labels.is_empty() || !decoded.is_empty() {
        ctx.report("===== 长标签解码结果 =====", "good");
        for (label, method, value) in decoded.iter().take(80) {
            ctx.report(
                &format!(
                    "  [{method}] {label} -> {}",
                    clean_cell(value, 200)
                ),
                "good",
            );
            ctx.add_finding(
                "dns",
                &format!("[{method}] {}", clean_cell(value, 120)),
                "",
                &format!("标签: {label}"),
                "good",
                None,
            );
            for flag in core_find_flags(value) {
                ctx.report(&format!("  发现 flag: {flag}"), "good");
                ctx.add_finding(
                    "flag",
                    &flag,
                    "",
                    &format!("DNS 标签 {label} {method} 解码"),
                    "good",
                    None,
                );
            }
        }
        if decoded.is_empty() {
            ctx.report("  长标签未解出可读内容，仅记录原始数据", "info");
        }
    }
    let mut types: OrderedMap<String, i64> = OrderedMap::new();
    for row in &data {
        if let Some(value) = row.get(2).filter(|value| !value.is_empty()) {
            if let Some(count) = types.get_mut(value) {
                *count += 1;
            } else {
                types.insert(value.clone(), 1);
            }
        }
    }
    if !types.is_empty() {
        let parts: Vec<String> = counter_most_common(&types, None)
            .into_iter()
            .map(|(key, count)| format!("{key}={count}"))
            .collect();
        ctx.report(&format!("查询类型: {}", parts.join(", ")), "info");
    }
    dns_tunnel(ctx);
}

fn dns_tunnel(ctx: &mut FeatureContext) {
    let rows = rows(
        ctx,
        &[
            "frame.number",
            "dns.qry.name",
            "frame.time_epoch",
            "dns.flags.response",
        ],
        "dns",
        200_000,
    );
    if rows.is_empty() {
        return;
    }
    let mut seen_flags: HashSet<String> = HashSet::new();
    report_dns_channels(ctx, &rows, &mut seen_flags);
    let result = tunnel::analyse_dns(&rows);
    let decoded = &result.decoded;
    if decoded.is_empty() {
        return;
    }
    ctx.report("===== DNS 隧道分块重组 =====", "good");
    let mut chunks: Vec<tunnel::TimelineChunk> = Vec::new();
    for row in &rows {
        let qname = row.get(1).cloned().unwrap_or_default();
        if qname.is_empty() {
            continue;
        }
        let frame = row.first().cloned().unwrap_or_default();
        let mut time = epoch(row.get(2).map(|s| s.as_str()).unwrap_or(""));
        if time == 0.0 {
            time = frame.trim().parse::<f64>().unwrap_or(0.0);
        }
        chunks.push(tunnel::TimelineChunk {
            frame,
            time,
            data_len: qname.len(),
        });
    }
    let timeline = tunnel::timeline(&chunks, 20);
    let peak = timeline.iter().map(|item| item.bytes).max().unwrap_or(0);
    if !timeline.is_empty() {
        ctx.report(
            &format!(
                "隧道时间线: {} 个区间，峰值 {} 字节/区间",
                timeline.len(),
                peak
            ),
            "info",
        );
        for item in &timeline {
            if item.bytes == 0 {
                continue;
            }
            ctx.report(
                &format!(
                    "  {:.3}-{:.3}s {} 条 / {} 字节",
                    item.start, item.end, item.frames, item.bytes
                ),
                "debug",
            );
        }
    }
    for entry in decoded {
        let text = clean_cell(&entry.text, 400);
        let state = if entry.complete {
            "完整".to_string()
        } else {
            format!("缺块 {}", entry.missing.len())
        };
        ctx.report(
            &format!("域 {}: {} 块，{}", entry.session, entry.chunks, state),
            "good",
        );
        if !text.is_empty() {
            ctx.report(&format!("  {text}"), "good");
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("complete".to_string(), bool_str(entry.complete));
            extra.insert("chunks".to_string(), entry.chunks.to_string());
            ctx.add_finding(
                "dns",
                &format!("DNS 隧道重组 {}", entry.session),
                "",
                &text,
                "good",
                Some(extra),
            );
        }
        for flag in &entry.flags {
            let canonical = tunnel::canonicalise(flag);
            if !seen_flags.insert(canonical.clone()) {
                continue;
            }
            ctx.report(&format!("  发现 flag: {canonical}"), "good");
            let extra = if flag != &canonical {
                let mut map = std::collections::BTreeMap::new();
                map.insert("raw_flag".to_string(), flag.clone());
                Some(map)
            } else {
                None
            };
            ctx.add_finding(
                "flag",
                flag,
                "",
                &format!("DNS 隧道 {}", entry.session),
                "good",
                extra,
            );
        }
    }
    let entries: Vec<(String, Vec<u8>)> = decoded
        .iter()
        .map(|item| (item.session.clone(), item.data.clone()))
        .collect();
    let outdir = ctx.output_dir.clone();
    for item in tunnel::write_decoded(&entries, &outdir, "dns_tunnel") {
        ctx.report(
            &format!("隧道数据已保存: {} ({} 字节)", item.path, item.size),
            "info",
        );
    }
    for flag in &result.flags {
        let canonical = tunnel::canonicalise(flag);
        if !seen_flags.insert(canonical.clone()) {
            continue;
        }
        let extra = if flag != &canonical {
            let mut map = std::collections::BTreeMap::new();
            map.insert("raw_flag".to_string(), flag.clone());
            Some(map)
        } else {
            None
        };
        ctx.add_finding(
            "flag",
            flag,
            "",
            "DNS 隧道重组",
            "good",
            extra,
        );
    }
}

pub fn icmp(ctx: &mut FeatureContext) {
    payload_rows(ctx, "ICMP 载荷", "icmp", &["data.data", "icmp.type"], 800);
    let data = rows(
        ctx,
        &[
            "frame.number",
            "ip.src",
            "ip.dst",
            "icmp.type",
            "icmp.seq",
            "data.len",
        ],
        "icmp",
        100_000,
    );
    if !data.is_empty() {
        let sizes: Vec<i64> = data
            .iter()
            .filter_map(|row| {
                row.get(5)
                    .filter(|value| value.chars().all(|ch| ch.is_ascii_digit()) && !value.is_empty())
                    .and_then(|value| value.parse::<i64>().ok())
            })
            .collect();
        if !sizes.is_empty() {
            let min = sizes.iter().min().unwrap();
            let max = sizes.iter().max().unwrap();
            ctx.report(
                &format!(
                    "ICMP 数量 {}，载荷长度范围 {}..{}",
                    data.len(),
                    min,
                    max
                ),
                "info",
            );
        }
        let distinct: HashSet<i64> = sizes.iter().copied().collect();
        if distinct.len() > 5 && sizes.len() > 20 {
            ctx.report("载荷长度变化较大，可能存在 ICMP 隧道", "warn");
        }
    }
    icmp_tunnel(ctx);
}

fn icmp_bin_name(session: &str) -> String {
    let safe = sanitize_keep(session, 80);
    format!(
        "icmp_tunnel_{}.bin",
        if safe.is_empty() { "session" } else { &safe }
    )
}

fn mine_pcap_passwords(path: &str) -> Vec<String> {
    use std::io::Read;
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let mut bytes = Vec::new();
    if file
        .take(payload_bin::MAX_MINE_BYTES as u64)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Vec::new();
    }
    payload_bin::mine_passwords(&bytes, 20)
}

fn session_time_span(result: &tunnel::IcmpAnalysis, session: &str) -> (f64, f64) {
    let Some(times) = result.sessions.get(&session.to_string()) else {
        return (0.0, 0.0);
    };
    let positive: Vec<f64> = times.iter().copied().filter(|value| *value > 0.0).collect();
    if positive.is_empty() {
        return (0.0, 0.0);
    }
    let min = positive.iter().copied().fold(f64::INFINITY, f64::min);
    let max = positive.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    (min, max)
}

fn opt_or_empty(value: &Option<String>) -> String {
    value.clone().unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
fn report_payload_analysis(
    ctx: &mut FeatureContext,
    session: &str,
    bin_name: &str,
    first_frame: &str,
    analysis: &payload_bin::Analysis,
    seen_flags: &mut HashSet<String>,
    preview: &str,
    channel_hit: bool,
) -> bool {
    let prof = &analysis.profile;
    let layers = &analysis.layers;
    let decrypt = &analysis.decrypt;
    let content = &analysis.content;
    let alignment = if prof.aligned_16() {
        "16 字节对齐"
    } else {
        "未按 16 字节对齐"
    };
    let magic_text = if !prof.magic.is_empty() {
        format!("，magic {}", prof.magic)
    } else {
        String::new()
    };
    let picture = format!(
        "熵 {}，可打印率 {}，{}{}",
        py_or_zero_num(prof.entropy()),
        py_or_zero_num(prof.printable_ratio()),
        alignment,
        magic_text
    );
    let layers_text = if !layers.is_empty() {
        layers
            .iter()
            .map(|item| format!("{}({}B)", item.encoding, item.out_bytes))
            .collect::<Vec<_>>()
            .join("→")
    } else {
        "无".to_string()
    };
    let encodings: Vec<String> = layers.iter().map(|item| item.encoding.clone()).collect();
    let mut extra = std::collections::BTreeMap::new();
    extra.insert("bin".to_string(), bin_name.to_string());
    extra.insert("session".to_string(), session.to_string());
    extra.insert("artifact".to_string(), bin_name.to_string());
    extra.insert(
        "payload_preview".to_string(),
        preview.chars().take(1200).collect(),
    );
    extra.insert("entropy".to_string(), py_or_zero_num(prof.entropy()));
    extra.insert("layers".to_string(), py_list_str(&encodings));

    if decrypt.hit {
        let plain = decrypt.plaintext.clone().unwrap_or_default();
        let flags = content.flags.clone();
        let stem = if bin_name.ends_with(".bin") {
            &bin_name[..bin_name.len() - 4]
        } else {
            bin_name
        };
        let ext = if content.suggested_ext.is_empty() {
            ".txt"
        } else {
            &content.suggested_ext
        };
        let out_name = format!("{stem}_decoded{ext}");
        let _ = ctx.write_output(&out_name, &plain);
        let preview_text = clean_cell(&String::from_utf8_lossy(&plain), 400);
        let cipher = opt_or_empty(&decrypt.cipher);
        let digest = opt_or_empty(&decrypt.digest);
        let recipe = opt_or_empty(&decrypt.recipe);
        let flags_text = if flags.is_empty() {
            "无".to_string()
        } else {
            flags.join("、")
        };
        let detail = format!(
            "{bin_name} 载荷分层分析：画像（{picture}）；编码层 {layers_text}；解密成功：cipher={cipher} digest={digest}（口令已脱敏），配方 `{recipe}`；明文预览：{preview_text}；内容：flag={flags_text}；明文已保存: {out_name}"
        );
        ctx.report(
            &format!(
                "ICMP 隧道载荷自动解密成功: {bin_name} ({cipher} / {digest}, 口令已脱敏)"
            ),
            "good",
        );
        if let Some(text) = &content.text {
            if !text.is_empty() {
                ctx.report(&format!("  {}", clean_cell(text, 160)), "good");
            }
        }
        extra.insert("decrypted".to_string(), "True".to_string());
        extra.insert("cipher".to_string(), cipher);
        extra.insert("digest".to_string(), digest);
        extra.insert("output".to_string(), out_name);
        extra.insert("flags".to_string(), py_list_str(&flags));
        ctx.add_finding(
            "protocol",
            &format!("ICMP 隧道载荷分析 {bin_name}"),
            first_frame,
            &detail,
            "good",
            Some(extra),
        );
        for flag in flags {
            if !seen_flags.insert(flag.clone()) {
                continue;
            }
            ctx.report(&format!("  发现 flag: {flag}"), "good");
            ctx.add_finding(
                "flag",
                &flag,
                "",
                &format!("ICMP 隧道载荷解密 {bin_name}"),
                "good",
                None,
            );
        }
        return true;
    }

    let attempts = decrypt.attempts;
    let example = opt_or_empty(&decrypt.example_command);
    let skipped = opt_or_empty(&decrypt.skipped);
    let fail_text = if !skipped.is_empty() {
        format!("未进入解密尝试（{skipped}）")
    } else {
        format!(
            "已尝试 {attempts} 种配方（常见口令 × AES-128/256 cbc/ctr/ecb × md5/sha256，EVP 派生）"
        )
    };
    let preview_clean = clean_cell(preview, 240);
    let preview_text = if preview_clean.is_empty() {
        "无".to_string()
    } else {
        preview_clean
    };
    let mut detail = format!(
        "{bin_name} 载荷分层分析：画像（{picture}）；编码层 {layers_text}；载荷预览（前 240 字）：{preview_text}；自动解密失败：{fail_text}；命令示例：`{example}`（<口令> 请替换为真实口令，-a -A 仅当载荷为 Base64 文本时适用）；也可在结果详情里点「破解」填入口令重试，或用 WebUI/CLI 参数 password/cipher/digest 配合「OpenSSL加密文件分析」（openssl_file）重跑"
    );
    if channel_hit {
        detail.push_str(
            "；注意：同一方向的「ICMP 长度/时序隐蔽信道」已解出 flag，本密文可能只是干扰项，优先看信道结果",
        );
    }
    ctx.report(
        &format!("会话 {session} 载荷自动解密未命中，已生成 openssl 命令示例与参数指引"),
        "warn",
    );
    extra.insert("decrypted".to_string(), "False".to_string());
    extra.insert("attempts".to_string(), attempts.to_string());
    extra.insert("example".to_string(), example);
    ctx.add_finding(
        "protocol",
        &format!("ICMP 隧道载荷分析 {bin_name}"),
        first_frame,
        &detail,
        "warn",
        Some(extra),
    );
    false
}

struct ExfilItem {
    session: String,
    dst: String,
    public: bool,
    bytes: usize,
    entropy: f64,
    decrypted: bool,
    first_frame: String,
}

fn report_exfil_alert(
    ctx: &mut FeatureContext,
    exfil: &[ExfilItem],
    channel_sessions: &BTreeSet<String>,
) {
    if exfil.is_empty() {
        return;
    }
    let mut public_set: BTreeSet<String> = BTreeSet::new();
    for item in exfil {
        if item.public {
            public_set.insert(item.dst.clone());
        }
    }
    let public: Vec<String> = public_set.into_iter().collect();
    if !public.is_empty() {
        ctx.report(
            &format!(
                "隧道目标 {} 为公网地址，已并入加密外传告警",
                public.join(", ")
            ),
            "warn",
        );
    }
    let mut lines: Vec<String> = Vec::new();
    for item in exfil {
        let mut line = format!("{} → {}", item.session, item.dst);
        if item.public {
            line.push_str("（公网地址）");
        }
        line.push_str(&format!("，密文 {} 字节，熵 {}", item.bytes, py_or_zero_num(item.entropy)));
        if item.decrypted {
            line.push_str("，已自动解密成功");
        } else {
            line.push_str("，未自动解密");
        }
        lines.push(line);
    }
    let mut detail = format!(
        "内网主机经 ICMP 隧道外传加密载荷：{}。每个方向的画像/编码剥离/解密尝试与命令指引见对应「ICMP 隧道载荷分析」finding",
        lines.join("；")
    );
    let exfil_sessions: BTreeSet<String> = exfil.iter().map(|item| item.session.clone()).collect();
    let hinted: Vec<String> = channel_sessions
        .intersection(&exfil_sessions)
        .cloned()
        .collect();
    if !hinted.is_empty() {
        detail.push_str(&format!(
            "。注意：方向 {} 的「ICMP 长度/时序隐蔽信道」已解出 flag，该方向的密文大概率是干扰项，结论以信道结果为准",
            hinted.join("、")
        ));
    }
    let mut extra = std::collections::BTreeMap::new();
    let targets: Vec<String> = exfil.iter().map(|item| item.dst.clone()).collect();
    let sessions: Vec<String> = exfil.iter().map(|item| item.session.clone()).collect();
    extra.insert("targets".to_string(), py_list_str(&targets));
    extra.insert("public".to_string(), py_list_str(&public));
    extra.insert("sessions".to_string(), py_list_str(&sessions));
    ctx.add_finding(
        "protocol",
        "ICMP 隧道载荷为加密数据（疑似隐蔽外传）",
        &exfil[0].first_frame,
        &detail,
        "warn",
        Some(extra),
    );
}

fn channel_variant_label(variant: &str) -> String {
    if variant.starts_with("bits/") {
        let parts: Vec<&str> = variant.split('/').collect();
        let polarity = parts.get(1).copied().unwrap_or("");
        let order = if parts.get(2).copied() == Some("msb") {
            "MSB"
        } else {
            "LSB"
        };
        let offset = parts
            .get(3)
            .map(|value| value.trim_start_matches('+'))
            .unwrap_or("0");
        return format!("间隔二值化（{polarity}，{order}，位偏移 {offset}）");
    }
    if let Some((base, unit)) = variant.rsplit_once('/') {
        let base_label = match base {
            "printable" => "可打印取值",
            "raw" => "原始字节",
            "dedup" => "去重后可打印取值",
            "dedup_raw" => "去重后原始字节",
            "b64-index" => "取值作 Base64 索引",
            "b64-index-dedup" => "去重后取值作 Base64 索引",
            "b64-index-1" => "取值-1 作 Base64 索引",
            "b64-index-1-dedup" => "去重后取值-1 作 Base64 索引",
            other => other,
        };
        let unit_label = match unit {
            "ms" => "毫秒",
            "cs" => "厘秒",
            "ds" => "分秒",
            other => other,
        };
        return format!("{base_label}（{unit_label}）");
    }
    match variant {
        "printable" => "可打印取值".into(),
        "raw" => "原始字节".into(),
        "dedup" => "去重后可打印取值".into(),
        "dedup_raw" => "去重后原始字节".into(),
        "b64-index" => "取值作 Base64 索引".into(),
        "b64-index-dedup" => "去重后取值作 Base64 索引".into(),
        "b64-index-1" => "取值-1 作 Base64 索引".into(),
        "b64-index-1-dedup" => "去重后取值-1 作 Base64 索引".into(),
        "" => "可打印取值".into(),
        other => other.to_string(),
    }
}

fn sanitize_keep(name: &str, limit: usize) -> String {
    let mut out = String::new();
    let mut in_bad = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
            in_bad = false;
        } else if !in_bad {
            out.push('_');
            in_bad = true;
        }
    }
    let trimmed = out.trim_matches(|ch| ch == '.' || ch == '_');
    trimmed.chars().take(limit).collect()
}

fn safe_stem(prefix: &str, name: &str) -> String {
    let safe = sanitize_keep(name, 80);
    format!(
        "{prefix}_{}",
        if safe.is_empty() { "session" } else { &safe }
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_channel(
    ctx: &mut FeatureContext,
    protocol: &str,
    session: &str,
    kind: &str,
    kind_label: &str,
    encoding: &str,
    channel: &tunnel::ChannelResult,
    samples: usize,
    sample_label: &str,
    first_frame: &str,
    seen_flags: &mut HashSet<String>,
    out_name: &str,
    extra_note: &str,
) -> bool {
    let decoded = channel.decoded_text.clone();
    let raw_flags: Vec<String> = channel.flags.clone();
    let mut flags: Vec<String> = Vec::new();
    for flag in &raw_flags {
        let canonical = tunnel::canonicalise(flag);
        if !flags.contains(&canonical) {
            flags.push(canonical);
        }
    }
    if decoded.is_empty() && flags.is_empty() {
        return false;
    }
    let raw_text = channel.text.clone();
    let layers = &channel.decodings;
    let layer_text = if layers.is_empty() {
        "无".to_string()
    } else {
        layers
            .iter()
            .map(|item| item.encoding.clone())
            .collect::<Vec<_>>()
            .join("、")
    };
    let variant = channel_variant_label(&channel.variant);
    let order = if channel.order == "reversed" {
        "（逆序）"
    } else {
        ""
    };
    let payload = if !decoded.is_empty() { decoded.as_str() } else { raw_text.as_str() };
    let _ = ctx.write_output(out_name, payload.as_bytes());
    let detail = format!(
        "{protocol} 方向 {session}，{samples} 个{sample_label}按「{variant}」读法映射为字符{order}（可打印占比 {:.2}），得到文本 {}；编码层 {layer_text}；解码文本预览：{}；flag：{}；解码结果已保存: {out_name}{extra_note}",
        channel.printable_ratio,
        clean_cell(&raw_text, 120),
        clean_cell(&decoded, 400),
        if flags.is_empty() { "无".to_string() } else { flags.join("、") },
    );
    let summary = format!("{protocol} {kind_label}隐蔽信道 {session}");
    let flags_part = if flags.is_empty() {
        String::new()
    } else {
        format!("，发现 flag {}", flags[0])
    };
    ctx.report(
        &format!(
            "{summary}: {samples} 个{sample_label}按「{variant}」映射，编码层 {layer_text}{flags_part}"
        ),
        if flags.is_empty() { "warn" } else { "good" },
    );
    let mut extra = std::collections::BTreeMap::new();
    extra.insert("session".to_string(), session.to_string());
    extra.insert("protocol".to_string(), protocol.to_string());
    extra.insert("kind".to_string(), kind.to_string());
    extra.insert("samples".to_string(), samples.to_string());
    extra.insert("encoding".to_string(), encoding.to_string());
    extra.insert(
        "order".to_string(),
        if channel.order.is_empty() {
            "forward".to_string()
        } else {
            channel.order.clone()
        },
    );
    extra.insert("variant".to_string(), channel.variant.clone());
    extra.insert("layers".to_string(), layer_text);
    extra.insert("decoded".to_string(), clean_cell(&decoded, 1200));
    extra.insert("output".to_string(), out_name.to_string());
    extra.insert("flags".to_string(), flags.join("、"));
    ctx.add_finding(
        "protocol",
        &summary,
        first_frame,
        &detail,
        if flags.is_empty() { "warn" } else { "good" },
        Some(extra),
    );
    for flag in &flags {
        if !seen_flags.insert(flag.clone()) {
            continue;
        }
        ctx.report(&format!("  发现 flag: {flag}"), "good");
        let raw_flag = raw_flags
            .iter()
            .find(|item| tunnel::canonicalise(item) == *flag)
            .cloned()
            .unwrap_or_else(|| flag.clone());
        let extra = if raw_flag != *flag {
            let mut map = std::collections::BTreeMap::new();
            map.insert("raw_flag".to_string(), raw_flag);
            Some(map)
        } else {
            None
        };
        ctx.add_finding(
            "flag",
            flag,
            first_frame,
            &summary,
            "good",
            extra,
        );
    }
    !flags.is_empty()
}

fn top_group_indices(weights: &[usize], limit: usize) -> Vec<usize> {
    if weights.len() <= limit {
        return (0..weights.len()).collect();
    }
    let mut indices: Vec<usize> = (0..weights.len()).collect();
    indices.sort_by(|a, b| weights[*b].cmp(&weights[*a]));
    indices.truncate(limit);
    indices
}

fn report_length_channel(
    ctx: &mut FeatureContext,
    rows: &[Vec<String>],
    seen_flags: &mut HashSet<String>,
) -> BTreeSet<String> {
    struct Bucket {
        request: Vec<i64>,
        reply: Vec<i64>,
        frame: String,
    }
    let mut buckets: OrderedMap<String, Bucket> = OrderedMap::new();
    for row in rows {
        let mut padded = row.clone();
        padded.resize(7, String::new());
        let icmp_type = padded[3].as_str();
        if icmp_type != "8" && icmp_type != "0" {
            continue;
        }
        let raw = hex_to_bytes(&padded[5]);
        if raw.is_empty() {
            continue;
        }
        let key = format!("{}>{}", padded[1], padded[2]);
        let bucket = buckets.get_or_insert_with(key, || Bucket {
            request: Vec::new(),
            reply: Vec::new(),
            frame: padded[0].clone(),
        });
        let side = if icmp_type == "8" {
            &mut bucket.request
        } else {
            &mut bucket.reply
        };
        if side.len() < 4000 {
            side.push(raw.len() as i64);
        }
    }
    let mut hit_sessions: BTreeSet<String> = BTreeSet::new();
    let entries: Vec<(String, usize)> = buckets
        .iter()
        .map(|(key, bucket)| (key.clone(), bucket.request.len().max(bucket.reply.len())))
        .collect();
    let weights: Vec<usize> = entries.iter().map(|(_, weight)| *weight).collect();
    for idx in top_group_indices(&weights, 40) {
        let session = &entries[idx].0;
        let bucket = buckets.get(session).unwrap();
        let mut detected: Option<(&str, usize, tunnel::ChannelResult)> = None;
        if bucket.request.len() >= 2 {
            let result = tunnel::length_channel(&bucket.request);
            if result.channel {
                detected = Some(("request", bucket.request.len(), result));
            }
        }
        if detected.is_none() && bucket.reply.len() >= 2 {
            let result = tunnel::length_channel(&bucket.reply);
            if result.channel {
                detected = Some(("reply", bucket.reply.len(), result));
            }
        }
        let Some((side, samples, channel)) = detected else {
            continue;
        };
        let mut stem = icmp_bin_name(session);
        if stem.ends_with(".bin") {
            stem.truncate(stem.len() - 4);
        }
        let side_text = if side == "request" { "请求" } else { "应答" };
        let out_name = format!("{stem}_length.txt");
        let sample_label = format!("{side_text}包的长度");
        if emit_channel(
            ctx,
            "ICMP",
            session,
            "length",
            "载荷长度",
            "length-ascii",
            &channel,
            samples,
            &sample_label,
            &bucket.frame,
            seen_flags,
            &out_name,
            "",
        ) {
            hit_sessions.insert(session.clone());
        }
    }
    hit_sessions
}

fn report_timing_channel(
    ctx: &mut FeatureContext,
    rows: &[Vec<String>],
    seen_flags: &mut HashSet<String>,
) -> BTreeSet<String> {
    struct Bucket {
        request: Vec<f64>,
        reply: Vec<f64>,
        frame: String,
    }
    let mut buckets: OrderedMap<String, Bucket> = OrderedMap::new();
    for row in rows {
        let mut padded = row.clone();
        padded.resize(7, String::new());
        if padded[3] != "8" && padded[3] != "0" {
            continue;
        }
        if !has_epoch(&padded[6]) {
            continue;
        }
        let when = epoch(&padded[6]);
        let key = format!("{}>{}", padded[1], padded[2]);
        let bucket = buckets.get_or_insert_with(key, || Bucket {
            request: Vec::new(),
            reply: Vec::new(),
            frame: padded[0].clone(),
        });
        let side = if padded[3] == "8" {
            &mut bucket.request
        } else {
            &mut bucket.reply
        };
        if side.len() < 4000 {
            side.push(when);
        }
    }
    let mut hit_sessions: BTreeSet<String> = BTreeSet::new();
    let entries: Vec<(String, usize)> = buckets
        .iter()
        .map(|(key, bucket)| (key.clone(), bucket.request.len().max(bucket.reply.len())))
        .collect();
    let weights: Vec<usize> = entries.iter().map(|(_, weight)| *weight).collect();
    for idx in top_group_indices(&weights, 40) {
        let session = &entries[idx].0;
        let bucket = buckets.get(session).unwrap();
        let mut detected: Option<(&str, usize, tunnel::ChannelResult)> = None;
        if bucket.request.len() >= 2 {
            let result = tunnel::timing_channel(&bucket.request);
            if result.channel {
                detected = Some(("request", bucket.request.len(), result));
            }
        }
        if detected.is_none() && bucket.reply.len() >= 2 {
            let result = tunnel::timing_channel(&bucket.reply);
            if result.channel {
                detected = Some(("reply", bucket.reply.len(), result));
            }
        }
        let Some((side, samples, channel)) = detected else {
            continue;
        };
        let mut stem = icmp_bin_name(session);
        if stem.ends_with(".bin") {
            stem.truncate(stem.len() - 4);
        }
        let side_text = if side == "request" { "请求" } else { "应答" };
        let out_name = format!("{stem}_timing.txt");
        let sample_label = format!("{side_text}包间隔");
        if emit_channel(
            ctx,
            "ICMP",
            session,
            "timing",
            "包间隔时序",
            "timing-interval",
            &channel,
            samples,
            &sample_label,
            &bucket.frame,
            seen_flags,
            &out_name,
            "",
        ) {
            hit_sessions.insert(session.clone());
        }
    }
    hit_sessions
}

fn report_dns_channels(
    ctx: &mut FeatureContext,
    rows: &[Vec<String>],
    seen_flags: &mut HashSet<String>,
) -> BTreeSet<String> {
    struct Bucket {
        label: Vec<i64>,
        qname: Vec<i64>,
        times: Vec<f64>,
        frame: String,
    }
    let mut buckets: OrderedMap<String, Bucket> = OrderedMap::new();
    for row in rows {
        let mut padded = row.clone();
        padded.resize(4, String::new());
        let qname = padded[1].trim_matches('.').to_string();
        if qname.is_empty() {
            continue;
        }
        if matches!(padded[3].trim(), "1" | "True" | "true") {
            continue;
        }
        let labels: Vec<&str> = qname.split('.').filter(|part| !part.is_empty()).collect();
        if labels.is_empty() {
            continue;
        }
        let parent = if labels.len() > 2 {
            labels[labels.len() - 2..].join(".")
        } else {
            qname.clone()
        };
        let bucket = buckets.get_or_insert_with(parent, || Bucket {
            label: Vec::new(),
            qname: Vec::new(),
            times: Vec::new(),
            frame: padded[0].clone(),
        });
        if bucket.label.len() < 4000 {
            bucket.label.push(labels[0].chars().count() as i64);
            bucket.qname.push(qname.chars().count() as i64);
        }
        if has_epoch(&padded[2]) && bucket.times.len() < 4000 {
            bucket.times.push(epoch(&padded[2]));
        }
    }
    let mut hit_sessions: BTreeSet<String> = BTreeSet::new();
    let keys: Vec<String> = buckets.keys().cloned().collect();
    for session in keys.into_iter().take(40) {
        let bucket = buckets.get(&session).unwrap();
        for (series, label) in [("label", "查询名首标签长度"), ("qname", "查询名总长度")] {
            let values = if series == "label" {
                &bucket.label
            } else {
                &bucket.qname
            };
            let channel = tunnel::length_channel(values);
            if !channel.channel {
                continue;
            }
            let out_name = format!(
                "{}_length.txt",
                safe_stem("dns_tunnel", &session)
            );
            if emit_channel(
                ctx,
                "DNS",
                &session,
                "length",
                label,
                "length-ascii",
                &channel,
                values.len(),
                label,
                &bucket.frame,
                seen_flags,
                &out_name,
                "",
            ) {
                hit_sessions.insert(session.clone());
            }
            break;
        }
        let channel = tunnel::timing_channel(&bucket.times);
        if channel.channel {
            let out_name = format!("{}_timing.txt", safe_stem("dns_tunnel", &session));
            if emit_channel(
                ctx,
                "DNS",
                &session,
                "timing",
                "查询间隔时序",
                "timing-interval",
                &channel,
                bucket.times.len(),
                "查询间隔",
                &bucket.frame,
                seen_flags,
                &out_name,
                "",
            ) {
                hit_sessions.insert(session.clone());
            }
        }
    }
    hit_sessions
}

fn report_flow_channels(
    ctx: &mut FeatureContext,
    protocol: &str,
    display_filter: &str,
    seen_flags: &mut HashSet<String>,
) -> BTreeSet<String> {
    let srcport = format!("{display_filter}.srcport");
    let dstport = format!("{display_filter}.dstport");
    let data = rows(
        ctx,
        &[
            "frame.number",
            "ip.src",
            "ip.dst",
            &srcport,
            &dstport,
            "data.len",
            "frame.time_epoch",
        ],
        display_filter,
        200_000,
    );
    struct Bucket {
        request: Vec<i64>,
        times: Vec<f64>,
        frame: String,
    }
    let mut buckets: OrderedMap<String, Bucket> = OrderedMap::new();
    let mut key_buf = String::new();
    for row in &data {
        let cell = |index: usize| row.get(index).map(String::as_str).unwrap_or("");
        let size = cell(5);
        if size.is_empty() || !size.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(size_value) = size.parse::<i64>() else {
            continue;
        };
        if size_value <= 0 {
            continue;
        }
        key_buf.clear();
        key_buf.push_str(cell(1));
        key_buf.push(':');
        key_buf.push_str(cell(3));
        key_buf.push('>');
        key_buf.push_str(cell(2));
        key_buf.push(':');
        key_buf.push_str(cell(4));
        let index = match buckets.entry_index(&key_buf) {
            Some(index) => index,
            None => {
                buckets.insert(
                    key_buf.clone(),
                    Bucket {
                        request: Vec::new(),
                        times: Vec::new(),
                        frame: cell(0).to_string(),
                    },
                );
                buckets.len() - 1
            }
        };
        let bucket = &mut buckets.get_index_mut(index).unwrap().1;
        if bucket.request.len() < 4000 {
            bucket.request.push(size_value);
        }
        let epoch_text = cell(6);
        if bucket.times.len() < 4000 && has_epoch(epoch_text) {
            bucket.times.push(epoch(epoch_text));
        }
    }
    let mut hit_sessions: BTreeSet<String> = BTreeSet::new();
    let entries: Vec<(String, usize)> = buckets
        .iter()
        .map(|(key, bucket)| (key.clone(), bucket.request.len().max(bucket.times.len())))
        .collect();
    let weights: Vec<usize> = entries.iter().map(|(_, weight)| *weight).collect();
    for idx in top_group_indices(&weights, 40) {
        let session = &entries[idx].0;
        let bucket = buckets.get(session).unwrap();
        let channel = tunnel::length_channel(&bucket.request);
        if channel.channel {
            let out_name = format!(
                "{}_length.txt",
                safe_stem(&format!("{}_flow", protocol.to_lowercase()), session)
            );
            if emit_channel(
                ctx,
                protocol,
                session,
                "length",
                "载荷长度",
                "length-ascii",
                &channel,
                bucket.request.len(),
                "载荷长度",
                &bucket.frame,
                seen_flags,
                &out_name,
                "",
            ) {
                hit_sessions.insert(session.clone());
            }
        }
        let channel = tunnel::timing_channel(&bucket.times);
        if channel.channel {
            let out_name = format!(
                "{}_timing.txt",
                safe_stem(&format!("{}_flow", protocol.to_lowercase()), session)
            );
            if emit_channel(
                ctx,
                protocol,
                session,
                "timing",
                "包间隔时序",
                "timing-interval",
                &channel,
                bucket.times.len(),
                "包间隔",
                &bucket.frame,
                seen_flags,
                &out_name,
                "",
            ) {
                hit_sessions.insert(session.clone());
            }
        }
    }
    hit_sessions
}

fn is_float_digits(value: &str) -> bool {
    let text = match value.find('.') {
        Some(pos) => format!("{}{}", &value[..pos], &value[pos + 1..]),
        None => value.to_string(),
    };
    !text.is_empty() && text.chars().all(|ch| ch.is_ascii_digit())
}

fn icmp_tunnel(ctx: &mut FeatureContext) {
    let data = rows(
        ctx,
        &[
            "frame.number",
            "ip.src",
            "ip.dst",
            "icmp.type",
            "icmp.seq",
            "data.data",
            "frame.time_epoch",
        ],
        "icmp",
        200_000,
    );
    if data.is_empty() {
        return;
    }
    let result = tunnel::analyse_icmp(&data);
    let decoded = &result.decoded;
    if decoded.is_empty() {
        return;
    }
    ctx.report("===== ICMP 隧道分块重组 =====", "good");
    let mut chunks: Vec<tunnel::TimelineChunk> = Vec::new();
    for row in &data {
        let mut padded = row.clone();
        padded.resize(7, String::new());
        let raw = hex_to_bytes(&padded[5]);
        if raw.is_empty() {
            continue;
        }
        let time = if is_float_digits(&padded[6]) {
            padded[6].parse::<f64>().unwrap_or(0.0)
        } else {
            padded[0].parse::<f64>().unwrap_or(0.0)
        };
        chunks.push(tunnel::TimelineChunk {
            frame: padded[0].clone(),
            time,
            data_len: raw.len(),
        });
    }
    let timeline = tunnel::timeline(&chunks, 20);
    if !timeline.is_empty() {
        let peak = timeline.iter().map(|item| item.bytes).max().unwrap_or(0);
        ctx.report(
            &format!(
                "隧道时间线: {} 个区间，峰值 {} 字节/区间",
                timeline.len(),
                peak
            ),
            "info",
        );
    }
    let mut seen_flags: HashSet<String> = HashSet::new();
    let mut channel_sessions = report_length_channel(ctx, &data, &mut seen_flags);
    channel_sessions.extend(report_timing_channel(ctx, &data, &mut seen_flags));
    let mut mined: Option<Vec<String>> = None;
    let mut exfil: Vec<ExfilItem> = Vec::new();
    for entry in decoded {
        let session = entry.session.clone();
        let encrypted = entry.encrypted;
        let text = clean_cell(&entry.text, 400);
        let bin_name = icmp_bin_name(&session);
        let payload_preview: String = entry.raw_text.chars().take(1200).collect();
        let state = if entry.complete {
            "完整".to_string()
        } else {
            format!("缺块 {}", entry.missing.len())
        };
        ctx.report(
            &format!("会话 {session}: {} 块，{state}", entry.chunks),
            "good",
        );
        if !text.is_empty() {
            ctx.report(&format!("  {text}"), "good");
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("complete".to_string(), bool_str(entry.complete));
            extra.insert("chunks".to_string(), entry.chunks.to_string());
            ctx.add_finding(
                "icmp",
                &format!("ICMP 隧道重组 {session}"),
                "",
                &text,
                "good",
                Some(extra),
            );
        }
        let encodings = if entry.encodings.is_empty() {
            "raw".to_string()
        } else {
            entry.encodings.join("+")
        };
        let frame_range = entry.frame_range.clone();
        let first_frame = frame_range.split('-').next().unwrap_or("").to_string();
        let packets = if entry.packets != 0 {
            entry.packets
        } else {
            entry.chunks
        };
        let (t0, t1) = session_time_span(&result, &session);
        let uniform = if encrypted {
            "高熵密文，标准 base64 解码后非文本"
        } else {
            "载荷未见加密特征"
        };
        let mut detail = format!(
            "方向 {session}，包数 {packets}，载荷总长 {} 字节，编码 {encodings}，加密 {}，帧范围 {}，首帧时间戳 {:.3}，末帧时间戳 {:.3}（epoch 秒），{uniform}",
            entry.payload_bytes,
            if encrypted { "是" } else { "否" },
            if frame_range.is_empty() { "未知" } else { &frame_range },
            t0,
            t1
        );
        if channel_sessions.contains(&session) {
            detail.push_str(
                "；该方向的「ICMP 长度/时序隐蔽信道」已解出 flag，载荷密文很可能只是干扰项",
            );
        }
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("session".to_string(), session.clone());
        extra.insert("packets".to_string(), packets.to_string());
        extra.insert("payload_bytes".to_string(), entry.payload_bytes.to_string());
        extra.insert("encodings".to_string(), encodings.clone());
        extra.insert("encrypted".to_string(), bool_str(encrypted));
        extra.insert("artifact".to_string(), bin_name.clone());
        extra.insert("payload_preview".to_string(), payload_preview.clone());
        extra.insert("frames".to_string(), frame_range.clone());
        extra.insert("first_epoch".to_string(), format!("{:.3}", t0));
        extra.insert("last_epoch".to_string(), format!("{:.3}", t1));
        extra.insert("complete".to_string(), bool_str(entry.complete));
        ctx.add_finding(
            "protocol",
            &format!("ICMP 隧道 {session}"),
            &first_frame,
            &detail,
            if encrypted { "warn" } else { "info" },
            Some(extra),
        );
        if encrypted {
            ctx.report(
                &format!(
                    "会话 {session} 的隧道载荷为加密数据（疑似隐蔽外传），开始载荷分层分析"
                ),
                "warn",
            );
            let candidates = mined.get_or_insert_with(|| mine_pcap_passwords(&ctx.pcap));
            let analysis =
                payload_bin::analyse_payload(&entry.data, &bin_name, candidates);
            let decrypted = report_payload_analysis(
                ctx,
                &session,
                &bin_name,
                &first_frame,
                &analysis,
                &mut seen_flags,
                &payload_preview,
                channel_sessions.contains(&session),
            );
            let dst = if session.contains('>') {
                session
                    .split('>')
                    .last()
                    .unwrap_or("")
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .to_string()
            } else {
                String::new()
            };
            let bytes = entry
                .cipher
                .as_ref()
                .map(|cipher| cipher.profile.length)
                .filter(|value| *value != 0)
                .unwrap_or(entry.data.len());
            let entropy = entry
                .cipher
                .as_ref()
                .map(|cipher| cipher.profile.entropy)
                .filter(|value| *value != 0.0)
                .unwrap_or(0.0);
            exfil.push(ExfilItem {
                session: session.clone(),
                dst: dst.clone(),
                public: is_public_ip(&dst),
                bytes,
                entropy,
                decrypted,
                first_frame: first_frame.clone(),
            });
        }
        for flag in &entry.flags {
            ctx.report(&format!("  发现 flag: {flag}"), "good");
            if seen_flags.insert(flag.clone()) {
                ctx.add_finding(
                    "flag",
                    flag,
                    "",
                    &format!("ICMP 隧道 {session}"),
                    "good",
                    None,
                );
            }
        }
    }
    let entries: Vec<(String, Vec<u8>)> = decoded
        .iter()
        .map(|item| (item.session.clone(), item.data.clone()))
        .collect();
    let outdir = ctx.output_dir.clone();
    for item in tunnel::write_decoded(&entries, &outdir, "icmp_tunnel") {
        ctx.report(
            &format!("隧道数据已保存: {} ({} 字节)", item.path, item.size),
            "info",
        );
    }
    report_exfil_alert(ctx, &exfil, &channel_sessions);
}

pub fn telnet(ctx: &mut FeatureContext) {
    payload_rows(ctx, "Telnet 会话", "telnet", &["tcp.payload"], 800);
}

pub fn ftp(ctx: &mut FeatureContext) {
    let data = dump(
        ctx,
        "FTP 命令",
        &[
            "frame.number",
            "ftp.request.command",
            "ftp.request.arg",
            "ftp.response.code",
            "ftp.response.arg",
            "tcp.stream",
        ],
        "ftp",
        MAX_ROWS,
    );
    let mut pending_user: HashMap<String, String> = HashMap::new();
    for row in &data {
        let stream = row.get(5).cloned().unwrap_or_default();
        let command = row
            .get(1)
            .cloned()
            .unwrap_or_default()
            .to_uppercase();
        let arg = row.get(2).cloned().unwrap_or_default();
        let frame = row.first().cloned().unwrap_or_default();
        if row.len() > 2 && matches!(command.as_str(), "USER" | "PASS" | "ACCT") {
            ctx.report(&format!("FTP 凭据: {} {arg}", row[1]), "good");
            let account = if command == "USER" {
                arg.clone()
            } else {
                pending_user.get(&stream).cloned().unwrap_or_default()
            };
            let secret = if command == "PASS" || command == "ACCT" {
                arg.clone()
            } else {
                String::new()
            };
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".to_string(), "ftp".to_string());
            extra.insert("account".to_string(), account.clone());
            extra.insert("secret".to_string(), secret.clone());
            extra.insert("stream".to_string(), stream.clone());
            ctx.add_finding(
                "credential",
                &format!("FTP {} {arg}", row[1]),
                &frame,
                "",
                "good",
                Some(extra.clone()),
            );
            if command == "USER" {
                pending_user.insert(stream.clone(), arg.clone());
            } else if (command == "PASS" || command == "ACCT") && !account.is_empty() {
                ctx.add_finding(
                    "credential",
                    &format!("FTP 登录 {account}:{arg}"),
                    &frame,
                    &format!("stream {stream}"),
                    "good",
                    Some(extra),
                );
            }
        }
        if row.len() > 1 && matches!(command.as_str(), "RETR" | "STOR" | "APPE") {
            ctx.report(&format!("FTP 文件传输: {} {arg}", row[1]), "warn");
            ctx.add_finding(
                "file",
                &format!("FTP {} {arg}", row[1]),
                &frame,
                "",
                "warn",
                None,
            );
        }
    }
    payload_rows(ctx, "FTP 数据通道", "ftp-data", &["data.data"], 800);
}

pub fn udp(ctx: &mut FeatureContext) {
    if ctx.tshark.is_none() {
        ctx.report("该功能需要 tshark", "error");
        return;
    }
    ctx.report("===== UDP 会话 =====", "good");
    let output = ctx
        .tshark
        .as_ref()
        .unwrap()
        .conversation_output(&ctx.pcap, "udp", Some(&ctx.cancel));
    for line in output.lines() {
        if !line.trim().is_empty() {
            ctx.report(line, "info");
        }
    }
    payload_rows(ctx, "UDP 载荷", "udp", &["udp.payload"], 400);
    let mut seen: HashSet<String> = HashSet::new();
    report_flow_channels(ctx, "UDP", "udp", &mut seen);
}

pub fn tcp(ctx: &mut FeatureContext) {
    if ctx.tshark.is_none() {
        ctx.report("该功能需要 tshark", "error");
        return;
    }
    ctx.report("===== TCP 会话 =====", "good");
    let output = ctx
        .tshark
        .as_ref()
        .unwrap()
        .conversation_output(&ctx.pcap, "tcp", Some(&ctx.cancel));
    for line in output.lines() {
        if !line.trim().is_empty() {
            ctx.report(line, "info");
        }
    }
    payload_rows(ctx, "TCP 载荷", "tcp", &["tcp.payload"], 500);
    let mut seen: HashSet<String> = HashSet::new();
    report_flow_channels(ctx, "TCP", "tcp", &mut seen);
}

pub fn gtp(ctx: &mut FeatureContext) {
    let data = dump(
        ctx,
        "GTP 消息",
        &[
            "frame.number",
            "ip.src",
            "ip.dst",
            "gtp.version",
            "gtp.message",
            "gtp.teid",
            "gtp.ext_teid",
        ],
        "gtp",
        MAX_ROWS,
    );
    let mut teids: OrderedMap<String, i64> = OrderedMap::new();
    for row in &data {
        if let Some(value) = row.get(5).filter(|value| !value.is_empty()) {
            if let Some(count) = teids.get_mut(value) {
                *count += 1;
            } else {
                teids.insert(value.clone(), 1);
            }
        }
    }
    if !teids.is_empty() {
        let parts: Vec<String> = counter_most_common(&teids, Some(20))
            .into_iter()
            .map(|(key, count)| format!("{key}({count})"))
            .collect();
        ctx.report(&format!("TEID 统计: {}", parts.join(", ")), "info");
        if teids.len() > 1 {
            ctx.report("检测到多个 TEID，检查是否有 TEID 混用/错误", "warn");
        }
    }
}

// ---------------------------------------------------------------------------
// Port scan / host behaviour profile
// ---------------------------------------------------------------------------

pub const SCAN_MIN_PORTS: usize = 12;
pub const SCAN_EMPTY_SESSIONS: usize = 10;

fn common_port_name(port: i64) -> Option<&'static str> {
    Some(match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        111 => "rpcbind",
        113 => "ident",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        161 => "snmp",
        199 => "snmp-trap",
        256 => "rap",
        443 => "https",
        445 => "smb",
        554 => "rtsp",
        587 => "submission",
        993 => "imaps",
        995 => "pop3s",
        1025 => "nfs-or-ndm",
        1433 => "mssql",
        1521 => "oracle",
        1720 => "h323",
        1723 => "pptp",
        2049 => "nfs",
        3306 => "mysql",
        3389 => "rdp",
        5000 => "upnp",
        5200 => "targus",
        5432 => "postgres",
        5900 => "vnc",
        6379 => "redis",
        7000 => "afs3",
        8000 => "http-alt",
        8021 => "ftp-proxy",
        8080 => "http-proxy",
        8443 => "https-alt",
        8888 => "sun-answerbook",
        9000 => "cslistener",
        9200 => "elasticsearch",
        9593 => "cba8",
        27017 => "mongodb",
        _ => return None,
    })
}

fn port_label(port: i64) -> String {
    match common_port_name(port) {
        Some(name) => format!("{port}({name})"),
        None => port.to_string(),
    }
}

pub fn port_ranges(ports: &[i64], max_ranges: usize) -> String {
    if ports.is_empty() {
        return String::new();
    }
    let mut ordered: Vec<i64> = ports.to_vec();
    ordered.sort_unstable();
    ordered.dedup();
    let mut ranges: Vec<(i64, i64)> = Vec::new();
    let mut start = ordered[0];
    let mut previous = ordered[0];
    for port in &ordered[1..] {
        if *port == previous + 1 {
            previous = *port;
            continue;
        }
        ranges.push((start, previous));
        start = *port;
        previous = *port;
    }
    ranges.push((start, previous));
    let mut parts: Vec<String> = ranges
        .iter()
        .map(|(a, b)| {
            if a == b {
                a.to_string()
            } else {
                format!("{a}-{b}")
            }
        })
        .collect();
    if parts.len() > max_ranges {
        parts.truncate(max_ranges);
        parts.push(format!("…（共 {} 段）", ranges.len()));
    }
    parts.join(",")
}

fn scan_flag(value: &str) -> bool {
    let value = value.trim();
    value.eq_ignore_ascii_case("true") || value == "1" || value.eq_ignore_ascii_case("yes")
}

trait ScanRows {
    fn len(&self) -> usize;
    fn row_len(&self, row: usize) -> usize;
    fn cell(&self, row: usize, column: usize) -> &str;
}

impl ScanRows for [Vec<String>] {
    fn len(&self) -> usize {
        <[Vec<String>]>::len(self)
    }

    fn row_len(&self, row: usize) -> usize {
        self.get(row).map(Vec::len).unwrap_or(0)
    }

    fn cell(&self, row: usize, column: usize) -> &str {
        self.get(row)
            .and_then(|values| values.get(column))
            .map(String::as_str)
            .unwrap_or("")
    }
}

impl ScanRows for query_cache::RowSet {
    fn len(&self) -> usize {
        query_cache::RowSet::len(self)
    }

    fn row_len(&self, row: usize) -> usize {
        query_cache::RowSet::row_len(self, row)
    }

    fn cell(&self, row: usize, column: usize) -> &str {
        query_cache::RowSet::cell(self, row, column)
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScanProfile {
    pub src: String,
    pub dst: String,
    pub kind: String,
    pub is_scan: bool,
    pub probes: usize,
    pub syn_packets: usize,
    pub open_ports: usize,
    pub open_port_list: Vec<i64>,
    pub closed: usize,
    pub confidence: String,
    pub sessions: usize,
    pub data_packets: i64,
    pub ports: Vec<i64>,
    pub port_ranges: String,
    pub duration: f64,
    pub rate: f64,
    pub first_frame: String,
}

#[derive(Debug, Clone, Default)]
pub struct ScanResult {
    pub flows: Vec<ScanProfile>,
    pub scans: Vec<ScanProfile>,
}

#[derive(Default)]
struct FlowEntry {
    src: String,
    dst: String,
    probes: HashSet<(i64, i64)>,
    syn_packets: usize,
    open_ports: HashSet<i64>,
    refused: HashSet<i64>,
    established: HashSet<i64>,
    data_packets: i64,
    first: f64,
    last: f64,
    first_frame: Option<String>,
}

pub fn scan_profile(rows: &[Vec<String>]) -> ScanResult {
    scan_profile_rows(rows)
}

fn scan_profile_rows<R: ScanRows + ?Sized>(rows: &R) -> ScanResult {
    let mut flows: Vec<((String, String), FlowEntry)> = Vec::new();
    let mut flow_index: HashMap<(&str, &str), usize> = HashMap::new();
    for row in 0..rows.len() {
        let row_len = rows.row_len(row);
        if row_len < 5 {
            continue;
        }
        let src = {
            let primary = rows.cell(row, 1).trim();
            if !primary.is_empty() {
                primary
            } else if row_len > 11 {
                rows.cell(row, 11).trim()
            } else {
                ""
            }
        };
        let dst = {
            let primary = rows.cell(row, 2).trim();
            if !primary.is_empty() {
                primary
            } else if row_len > 12 {
                rows.cell(row, 12).trim()
            } else {
                ""
            }
        };
        let sport_text = rows.cell(row, 3).trim();
        let dport_text = rows.cell(row, 4).trim();
        let sport = if sport_text.is_empty() {
            0
        } else {
            match sport_text.parse::<i64>() {
                Ok(value) => value,
                Err(_) => continue,
            }
        };
        let dport = if dport_text.is_empty() {
            0
        } else {
            match dport_text.parse::<i64>() {
                Ok(value) => value,
                Err(_) => continue,
            }
        };
        let syn = scan_flag(rows.cell(row, 5));
        let ack = scan_flag(rows.cell(row, 6));
        let rst = scan_flag(rows.cell(row, 7));
        let epoch_value = if row_len > 9 && !rows.cell(row, 9).trim().is_empty() {
            rows.cell(row, 9).trim().parse::<f64>().unwrap_or(0.0)
        } else {
            0.0
        };
        let payload = if row_len > 10 {
            let text = rows.cell(row, 10).trim();
            if text.is_empty() {
                0
            } else {
                text.parse::<i64>().unwrap_or(0)
            }
        } else {
            0
        };
        let frame = rows.cell(row, 0);
        let index = match flow_index.get(&(src, dst)) {
            Some(index) => *index,
            None => {
                let index = flows.len();
                flow_index.insert((src, dst), index);
                flows.push((
                    (src.to_string(), dst.to_string()),
                    FlowEntry {
                        src: src.to_string(),
                        dst: dst.to_string(),
                        ..Default::default()
                    },
                ));
                index
            }
        };
        {
            let entry = &mut flows[index].1;
            if entry.first_frame.is_none() {
                entry.first_frame = Some(frame.to_string());
            }
            if epoch_value != 0.0 {
                if entry.first == 0.0 {
                    entry.first = epoch_value;
                }
                if epoch_value > entry.last {
                    entry.last = epoch_value;
                }
            }
            if syn && !ack {
                entry.probes.insert((sport, dport));
                entry.syn_packets += 1;
            }
            if payload > 0 && !(syn && ack) {
                entry.data_packets += 1;
            }
        }
        if (syn && ack) || rst {
            let reverse_index = match flow_index.get(&(dst, src)) {
                Some(index) => *index,
                None => {
                    let index = flows.len();
                    flow_index.insert((dst, src), index);
                    flows.push((
                        (dst.to_string(), src.to_string()),
                        FlowEntry {
                            src: dst.to_string(),
                            dst: src.to_string(),
                            ..Default::default()
                        },
                    ));
                    index
                }
            };
            let reverse = &mut flows[reverse_index].1;
            if syn && ack {
                reverse.open_ports.insert(sport);
                reverse.established.insert(sport);
                if reverse.first_frame.is_none() {
                    reverse.first_frame = Some(frame.to_string());
                }
                if payload > 0 {
                    reverse.data_packets += 1;
                }
            } else if rst {
                reverse.refused.insert(sport);
            }
        }
    }

    let mut result = ScanResult::default();
    for (_, entry) in flows.iter() {
        let probed_ports: HashSet<i64> = entry.probes.iter().map(|(_, dport)| *dport).collect();
        let mut ports: Vec<i64> = probed_ports
            .iter()
            .chain(entry.open_ports.iter())
            .chain(entry.refused.iter())
            .copied()
            .collect();
        ports.sort_unstable();
        ports.dedup();
        let sessions = entry.established.len();
        let empty_sessions = sessions >= SCAN_EMPTY_SESSIONS
            && entry.data_packets <= (sessions / 4) as i64;
        let is_scan = probed_ports.len() >= SCAN_MIN_PORTS
            || (empty_sessions && ports.len() >= SCAN_MIN_PORTS);
        let kind = if is_scan {
            if entry.syn_packets > 0 && entry.open_ports.is_empty() {
                "SYN 半开扫描"
            } else if entry.syn_packets > 0 {
                "SYN 扫描（部分端口开放）"
            } else if empty_sessions {
                "全连接扫描"
            } else {
                "端口探测"
            }
        } else {
            ""
        };
        let refused = entry.refused.len();
        let strong = ports.len() >= 100
            || (refused >= 10 && refused * 2 >= ports.len())
            || (probed_ports.len() >= 20 && entry.data_packets == 0);
        let confidence = if strong { "高" } else { "中" };
        let duration = if entry.first != 0.0 {
            py_round(entry.last - entry.first, 3)
        } else {
            0.0
        };
        let rate = if duration > 0.0 {
            py_round(ports.len() as f64 / duration, 1)
        } else {
            0.0
        };
        let mut open_port_list: Vec<i64> = entry.open_ports.iter().copied().collect();
        open_port_list.sort_unstable();
        let profile = ScanProfile {
            src: entry.src.clone(),
            dst: entry.dst.clone(),
            kind: kind.to_string(),
            is_scan,
            probes: entry.probes.len(),
            syn_packets: entry.syn_packets,
            open_ports: entry.open_ports.len(),
            open_port_list,
            closed: refused,
            confidence: if is_scan {
                confidence.to_string()
            } else {
                String::new()
            },
            sessions,
            data_packets: entry.data_packets,
            port_ranges: port_ranges(&ports, 12),
            ports,
            duration,
            rate,
            first_frame: entry.first_frame.clone().unwrap_or_default(),
        };
        if is_scan {
            result.scans.push(profile.clone());
        }
        result.flows.push(profile);
    }
    result
        .flows
        .sort_by(|a, b| b.probes.cmp(&a.probes).then_with(|| a.src.cmp(&b.src)));
    result
        .scans
        .sort_by(|a, b| b.probes.cmp(&a.probes).then_with(|| a.src.cmp(&b.src)));
    result
}

pub fn scan(ctx: &mut FeatureContext) {
    let fields = fields_vec(&[
        "frame.number",
        "ip.src",
        "ip.dst",
        "tcp.srcport",
        "tcp.dstport",
        "tcp.flags.syn",
        "tcp.flags.ack",
        "tcp.flags.reset",
        "tcp.flags.str",
        "frame.time_epoch",
        "tcp.len",
        "ipv6.src",
        "ipv6.dst",
    ]);
    let data = query_cache::cached_rows(ctx, &fields, "tcp", 400_000, None);
    if data.is_empty() {
        ctx.report("端口扫描: 没有匹配的 TCP 流量", "warn");
        return;
    }
    if ctx.check_cancel().is_err() {
        return;
    }
    let profile = scan_profile_rows(&data);
    let flows = &profile.flows;
    let scans = &profile.scans;
    ctx.report(
        &format!(
            "===== 扫描画像（{} 组源→目标，{} 个 TCP 包）=====",
            flows.len(),
            data.len()
        ),
        "good",
    );
    for item in flows.iter().take(40) {
        if ctx.check_cancel().is_err() {
            return;
        }
        let verdict = if item.kind.is_empty() {
            "未见扫描特征"
        } else {
            &item.kind
        };
        let confidence = if item.confidence.is_empty() {
            String::new()
        } else {
            format!("（置信度{}）", item.confidence)
        };
        let syn = if item.syn_packets > 0 {
            format!("（SYN {} 个）", item.syn_packets)
        } else {
            String::new()
        };
        let rate = if item.is_scan && item.rate != 0.0 {
            format!("，速率 {} 端口/s", py_float_str(item.rate))
        } else {
            String::new()
        };
        ctx.report(
            &format!(
                "{} → {}：{}{}，目的端口 {} 个{}，开放 {}，拒绝 {}，完成握手 {}，耗时 {}s{}",
                item.src,
                item.dst,
                verdict,
                confidence,
                item.ports.len(),
                syn,
                item.open_ports,
                item.closed,
                item.sessions,
                py_float_str(item.duration),
                rate
            ),
            if item.is_scan { "warn" } else { "info" },
        );
        if !item.port_ranges.is_empty() {
            ctx.report(&format!("  目的端口: {}", item.port_ranges), "debug");
        }
    }
    if flows.len() > 40 {
        ctx.report(
            &format!("仅显示前 40 组（共 {} 组）", flows.len()),
            "warn",
        );
    }
    if scans.is_empty() {
        ctx.report("未发现达到判定门槛的端口扫描行为", "info");
        return;
    }
    for item in scans {
        let summary = format!(
            "端口扫描 {} → {}（{}，{} 个端口，置信度{}）",
            item.src,
            item.dst,
            item.kind,
            item.ports.len(),
            item.confidence
        );
        let rate_text = if item.rate != 0.0 {
            format!("，平均 {} 端口/秒", py_float_str(item.rate))
        } else {
            String::new()
        };
        let detail = format!(
            "{} → {}，判定 {}；不同目的端口 {} 个（{}），SYN 包 {} 个（去重后探针 {} 组），开放端口 {} 个，被拒绝 {} 个，完成握手 {} 个，其中带数据包 {} 个；持续时间 {}s{}",
            item.src,
            item.dst,
            item.kind,
            item.ports.len(),
            item.port_ranges,
            item.syn_packets,
            item.probes,
            item.open_ports,
            item.closed,
            item.sessions,
            item.data_packets,
            py_float_str(item.duration),
            rate_text
        );
        ctx.report(&format!("检测到{summary}"), "warn");
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("src".to_string(), item.src.clone());
        extra.insert("dst".to_string(), item.dst.clone());
        extra.insert("verdict".to_string(), item.kind.clone());
        extra.insert("confidence".to_string(), item.confidence.clone());
        extra.insert("probes".to_string(), item.probes.to_string());
        extra.insert("syn_packets".to_string(), item.syn_packets.to_string());
        extra.insert("port_count".to_string(), item.ports.len().to_string());
        extra.insert("open".to_string(), item.open_ports.to_string());
        extra.insert("open_port_list".to_string(), py_list_int(&item.open_port_list));
        extra.insert("closed".to_string(), item.closed.to_string());
        extra.insert("sessions".to_string(), item.sessions.to_string());
        extra.insert(
            "ports".to_string(),
            py_list_int(&item.ports[..item.ports.len().min(500)]),
        );
        extra.insert("port_ranges".to_string(), item.port_ranges.clone());
        extra.insert("duration".to_string(), py_float_str(item.duration));
        extra.insert("rate".to_string(), py_float_str(item.rate));
        ctx.add_finding(
            "protocol",
            &summary,
            &item.first_frame,
            &detail,
            "warn",
            Some(extra),
        );
    }
    let mut open_set: BTreeSet<i64> = BTreeSet::new();
    for item in scans {
        for port in &item.open_port_list {
            open_set.insert(*port);
        }
    }
    if !open_set.is_empty() {
        let labels: Vec<String> = open_set.iter().map(|port| port_label(*port)).collect();
        ctx.report(
            &format!("扫描发现的开放端口: {}", labels.join(", ")),
            "good",
        );
    }
    let lines: Vec<String> = scans
        .iter()
        .map(|item| {
            format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                item.src,
                item.dst,
                item.kind,
                item.ports.len(),
                item.port_ranges,
                item.syn_packets,
                item.open_ports,
                item.closed,
                item.confidence
            )
        })
        .collect();
    let text = format!(
        "源\t目标\t判定\t端口数\t目的端口\tSYN包\t开放\t拒绝\t置信度\n{}\n",
        lines.join("\n")
    );
    let _ = ctx.write_output_text("scan_summary.tsv", &text);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_ranges_merges_and_truncates() {
        assert_eq!(port_ranges(&[21, 22, 23, 80, 443, 1000, 1001], 12), "21-23,80,443,1000-1001");
        let ports: Vec<i64> = (0..30).map(|i| i * 10).collect();
        let text = port_ranges(&ports, 12);
        assert!(text.contains("…（共 30 段）"));
    }

    #[test]
    fn decode_label_finds_base64_flag() {
        let results = decode_label("ZmxhZ3tkbnNfdHVubmVsfQ");
        assert!(results
            .iter()
            .any(|(method, value)| method == "base64" && value == "flag{dns_tunnel}"));
    }

    fn scan_row(frame: i64, src: &str, dst: &str, sport: i64, dport: i64, syn: bool, ack: bool, rst: bool, payload: i64) -> Vec<String> {
        vec![
            frame.to_string(),
            src.to_string(),
            dst.to_string(),
            sport.to_string(),
            dport.to_string(),
            if syn { "True" } else { "False" }.to_string(),
            if ack { "True" } else { "False" }.to_string(),
            if rst { "True" } else { "False" }.to_string(),
            String::new(),
            "100.0".to_string(),
            payload.to_string(),
            String::new(),
            String::new(),
        ]
    }

    #[test]
    fn scan_profile_detects_syn_scan() {
        let mut rows: Vec<Vec<String>> = Vec::new();
        let mut frame = 1;
        for port in 1..=20 {
            rows.push(scan_row(frame, "10.0.0.1", "10.0.0.2", 40000 + port, port, true, false, false, 0));
            frame += 1;
        }
        let result = scan_profile(&rows);
        assert_eq!(result.scans.len(), 1);
        let scan = &result.scans[0];
        assert_eq!(scan.kind, "SYN 半开扫描");
        assert_eq!(scan.ports.len(), 20);
        assert_eq!(scan.probes, 20);
        assert_eq!(scan.confidence, "高");
    }

    #[test]
    fn scan_profile_ipv6_retransmits_and_confidence() {
        let mut rows: Vec<Vec<String>> = Vec::new();
        for frame in 1..=39 {
            let port = frame;
            rows.push(vec![
                frame.to_string(),
                String::new(),
                String::new(),
                "40000".to_string(),
                port.to_string(),
                "True".to_string(),
                "False".to_string(),
                "False".to_string(),
                String::new(),
                frame.to_string(),
                "0".to_string(),
                "2001:db8::5".to_string(),
                "2001:db8::9".to_string(),
            ]);
        }
        let result = scan_profile(&rows);
        assert_eq!(result.scans.len(), 1);
        assert_eq!(result.scans[0].src, "2001:db8::5");
        assert_eq!(result.scans[0].dst, "2001:db8::9");
        assert_eq!(result.scans[0].confidence, "高");

        let mut retrans: Vec<Vec<String>> = Vec::new();
        let mut frame = 1;
        for port in [80, 443, 8080, 3306] {
            for _ in 0..50 {
                retrans.push(scan_row(frame, "10.0.0.5", "10.0.0.9", 40000, port, true, false, false, 0));
                frame += 1;
            }
        }
        let result = scan_profile(&retrans);
        assert!(result.scans.is_empty());
        assert_eq!(result.flows[0].syn_packets, 200);
        assert_eq!(result.flows[0].ports.len(), 4);
    }

    #[test]
    fn scan_profile_connect_scan_without_syn_probes() {
        let mut rows: Vec<Vec<String>> = Vec::new();
        for (frame, port) in (1..=39).enumerate() {
            rows.push(scan_row(frame as i64 + 1, "10.0.0.9", "10.0.0.5", port, 40000, true, true, false, 0));
        }
        let result = scan_profile(&rows);
        assert_eq!(result.scans.len(), 1);
        assert_eq!(result.scans[0].src, "10.0.0.5");
        assert_eq!(result.scans[0].kind, "全连接扫描");
    }

    #[test]
    fn scan_profile_keeps_first_frames_for_both_directions() {
        let mut rows = Vec::new();
        rows.push(scan_row(10, "10.0.0.1", "10.0.0.2", 40001, 80, true, false, false, 0));
        rows.push(scan_row(11, "10.0.0.2", "10.0.0.1", 80, 40001, true, true, false, 10));
        rows.push(scan_row(12, "10.0.0.1", "10.0.0.2", 40001, 80, false, false, false, 20));
        rows.push(scan_row(13, "10.0.0.2", "10.0.0.1", 80, 40001, false, false, true, 0));
        let result = scan_profile(&rows);
        let client = result.flows.iter().find(|item| item.src == "10.0.0.1").unwrap();
        assert_eq!(client.first_frame, "10");
        assert_eq!(client.syn_packets, 1);
        assert_eq!(client.data_packets, 2);
        assert_eq!(client.sessions, 1);
        assert_eq!(client.open_ports, 1);
        assert_eq!(client.closed, 1);
        let server = result.flows.iter().find(|item| item.src == "10.0.0.2").unwrap();
        assert_eq!(server.first_frame, "11");
        assert_eq!(server.data_packets, 0);
        assert_eq!(server.closed, 0);
    }

    #[test]
    fn scan_profile_attributes_syn_ack_and_refused_to_scanner() {
        let mut rows = Vec::new();
        let mut frame = 1;
        for port in 1..=12 {
            rows.push(scan_row(frame, "10.0.0.1", "10.0.0.2", 40000 + port, port, true, false, false, 0));
            frame += 1;
        }
        for port in [1, 2, 3] {
            rows.push(scan_row(frame, "10.0.0.2", "10.0.0.1", port, 40000 + port, true, true, false, 0));
            frame += 1;
        }
        rows.push(scan_row(frame, "10.0.0.2", "10.0.0.1", 4, 40004, false, false, true, 0));
        let result = scan_profile(&rows);
        let scan = result.scans.iter().find(|item| item.src == "10.0.0.1").unwrap();
        assert_eq!(scan.open_ports, 3);
        assert_eq!(scan.open_port_list, vec![1, 2, 3]);
        assert_eq!(scan.closed, 1);
    }
}
