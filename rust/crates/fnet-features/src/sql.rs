//! SQL blind-injection reconstruction.
//!
//! Port of ``fnet/features/sql.py``: ``sql.blind`` (``checkBox_26``),
//! ``sql.binary`` (``checkBox_46``) and ``sql.log_analysis``
//! (``checkBox_34``).

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use fancy_regex::{Regex as FancyRegex, RegexBuilder as FancyRegexBuilder};
use fnet_core::context::FeatureContext;
use fnet_core::flag::find_flags;
use fnet_core::pcap::hex_to_bytes;
use regex::Regex;

use crate::common::clean_cell;
use crate::query_cache;
use crate::pyutil::{
    collapse_whitespace, param_or_str, param_truthy, py_float_str, py_repr, py_splitlines,
    take_chars,
};

pub const DEFAULT_SQL_REGEX: &str = r"fl4g\),(\d+),1\)\)=(\d+)";
pub const DEFAULT_BINARY_REGEX: &str = r"(\d+)[^>]*>\s*(\d+)";
pub const DEFAULT_LOG_REGEX: &str = r"(\d+)\D+(\d+)";

pub const REQ_FIELDS: &[&str] = &[
    "frame.number",
    "tcp.stream",
    "http.request.method",
    "http.request.full_uri",
    "http.request.uri",
    "http.response_in",
    "http.cookie",
];
pub const RESP_FIELDS: &[&str] = &[
    "frame.number",
    "tcp.stream",
    "http.response.code",
    "http.file_data",
    "frame.time_delta_displayed",
];

#[derive(Debug, Clone, Default)]
struct Resp {
    frame: String,
    stream: String,
    code: String,
    file_data: String,
    time_delta: String,
}

#[derive(Debug, Clone, Default)]
struct Pair {
    frame: String,
    stream: String,
    method: String,
    full_uri: String,
    uri: String,
    response_in: String,
    cookie: String,
    response: Option<Resp>,
}

fn field_list(fields: &[&str]) -> Vec<String> {
    fields.iter().map(|name| name.to_string()).collect()
}

fn cell(row: &[String], index: usize) -> String {
    row.get(index).cloned().unwrap_or_default()
}

fn parse_resp(row: &[String]) -> Resp {
    Resp {
        frame: cell(row, 0),
        stream: cell(row, 1),
        code: cell(row, 2),
        file_data: cell(row, 3),
        time_delta: cell(row, 4),
    }
}

fn pair_rows(reqs: Vec<Vec<String>>, resps: Vec<Vec<String>>) -> Vec<Pair> {
    let mut by_frame: HashMap<String, Resp> = HashMap::new();
    let mut by_stream: HashMap<String, Vec<Resp>> = HashMap::new();
    for raw in resps {
        let item = parse_resp(&raw);
        by_frame.insert(item.frame.clone(), item.clone());
        by_stream
            .entry(item.stream.clone())
            .or_default()
            .push(item);
    }
    for items in by_stream.values_mut() {
        items.sort_by_key(|item| item.frame.parse::<i64>().unwrap_or(0));
    }
    let mut out = Vec::new();
    for raw in reqs {
        let mut req = Pair {
            frame: cell(&raw, 0),
            stream: cell(&raw, 1),
            method: cell(&raw, 2),
            full_uri: cell(&raw, 3),
            uri: cell(&raw, 4),
            response_in: cell(&raw, 5),
            cookie: cell(&raw, 6),
            response: None,
        };
        let mut resp = by_frame.get(&req.response_in).cloned();
        if resp.is_none() {
            let stream = req.stream.clone();
            let frame = req.frame.parse::<i64>().unwrap_or(0);
            if let Some(candidates) = by_stream.get(&stream) {
                for candidate in candidates {
                    if candidate.frame.parse::<i64>().unwrap_or(0) > frame {
                        resp = Some(candidate.clone());
                        break;
                    }
                }
            }
        }
        req.response = resp;
        out.push(req);
    }
    out
}

fn pairs(ctx: &FeatureContext) -> Vec<Pair> {
    let resp_fields = field_list(RESP_FIELDS);
    let req_fields = field_list(REQ_FIELDS);
    let (resps, reqs) = std::thread::scope(|scope| {
        let resps = scope.spawn(|| {
            query_cache::rows(ctx, &resp_fields, "http.response", 200_000, None)
        });
        let reqs = query_cache::http_request_rows(ctx, &req_fields, 200_000);
        (resps.join().unwrap_or_default(), reqs)
    });
    if reqs.is_empty() {
        ctx.report("没有发现 HTTP 请求，无法进行盲注还原", "warn");
        return Vec::new();
    }
    pair_rows(reqs, resps)
}

/// `sql_post_only` 开启时仅保留 POST 请求（响应配对已在 [`pair_rows`] 中完成）；
/// 默认关闭时原样返回全部请求。日志分析没有 HTTP 方法，不经过此过滤。
fn filter_post_only(ctx: &FeatureContext, pairs: Vec<Pair>) -> Vec<Pair> {
    if !param_truthy(&ctx.params, "sql_post_only") {
        return pairs;
    }
    let total = pairs.len();
    let kept: Vec<Pair> = pairs
        .into_iter()
        .filter(|pair| pair.method.trim().eq_ignore_ascii_case("POST"))
        .collect();
    ctx.report(
        &format!(
            "仅分析 POST 请求（保留 {} 条，跳过 {} 条非 POST 请求）",
            kept.len(),
            total - kept.len()
        ),
        "info",
    );
    if kept.is_empty() {
        ctx.report("未发现 POST 请求，无法进行盲注还原", "warn");
    }
    kept
}

fn body(resp: Option<&Resp>) -> String {
    let Some(resp) = resp else {
        return String::new();
    };
    if resp.file_data.is_empty() {
        return String::new();
    }
    crate::text_decode::payload_text(&hex_to_bytes(&resp.file_data))
}

fn int_or_char(value: &str) -> Option<i64> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.chars().all(|ch| ch.is_ascii_digit()) {
        return value.parse::<i64>().ok();
    }
    if value.chars().count() == 1 {
        return Some(value.chars().next().unwrap() as i64);
    }
    None
}

fn code_char(value: i64) -> Option<char> {
    if !(0..=0x10FFFF).contains(&value) {
        return None;
    }
    char::from_u32(value as u32)
}

fn most_common_first(items: &[String]) -> String {
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for item in items {
        if let Some(entry) = counts.iter_mut().find(|(key, _)| *key == item.as_str()) {
            entry.1 += 1;
        } else {
            counts.push((item.as_str(), 1));
        }
    }
    let mut best: Option<(&str, usize)> = None;
    for (key, count) in counts {
        if best.map(|(_, current)| count > current).unwrap_or(true) {
            best = Some((key, count));
        }
    }
    best.map(|(key, _)| key.to_string()).unwrap_or_default()
}

fn ranked_counts(items: &[String]) -> Vec<(String, usize)> {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for item in items {
        if let Some(entry) = counts.iter_mut().find(|(key, _)| key == item) {
            entry.1 += 1;
        } else {
            counts.push((item.clone(), 1));
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1));
    counts
}

fn detect_success(
    pairs: &[Pair],
    success_text: &str,
    compare: &str,
    threshold: f64,
) -> (Vec<bool>, String) {
    let bodies: Vec<String> = pairs.iter().map(|pair| body(pair.response.as_ref())).collect();
    let mut ctx_text: Option<String> = None;
    if !success_text.is_empty() {
        let needle = success_text;
        if compare == "not_contains" {
            let flags = bodies.iter().map(|body| !body.contains(needle)).collect();
            return (flags, format!("响应体不包含 {}", py_repr(needle)));
        }
        let flags: Vec<bool> = bodies.iter().map(|body| body.contains(needle)).collect();
        if flags.iter().any(|&flag| flag) {
            return (flags, format!("响应体包含 {}", py_repr(needle)));
        }
        if let Ok(rx) = FancyRegexBuilder::new(needle).case_insensitive(true).build() {
            let flags: Vec<bool> = bodies
                .iter()
                .map(|body| rx.is_match(body).unwrap_or(false))
                .collect();
            if flags.iter().any(|&flag| flag) {
                return (flags, format!("响应体匹配正则 {}", py_repr(needle)));
            }
        }
        ctx_text = Some(format!(
            "成功条件 {} 未命中任何响应，改用启发式",
            py_repr(needle)
        ));
    }
    let ctx_text =
        ctx_text.unwrap_or_else(|| "未提供成功条件，使用响应差异启发式".to_string());

    let deltas: Vec<f64> = pairs
        .iter()
        .map(|pair| match &pair.response {
            Some(resp) => resp.time_delta.parse::<f64>().unwrap_or(0.0),
            None => 0.0,
        })
        .collect();
    if !deltas.is_empty() {
        let max = deltas.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let min = deltas.iter().cloned().fold(f64::INFINITY, f64::min);
        if max > threshold && (max - min) > threshold {
            let flags = deltas.iter().map(|&delta| delta > threshold).collect();
            return (
                flags,
                format!("响应延迟 > {}s（时间盲注）", py_float_str(threshold)),
            );
        }
    }

    let signatures: Vec<String> = bodies
        .iter()
        .map(|body| take_chars(&collapse_whitespace(body), 400))
        .collect();
    let ranked = ranked_counts(&signatures);
    if ranked.len() == 2 {
        let false_sig = ranked[0].0.as_str();
        let true_sig = ranked[1].0.as_str();
        let false_count = ranked[0].1;
        let true_count = ranked[1].1;
        let flags: Vec<bool> = signatures.iter().map(|sig| sig == true_sig).collect();
        let true_total = flags.iter().filter(|&&flag| flag).count();
        if true_total > 0 && true_total < flags.len() {
            return (
                flags,
                format!(
                    "两种响应模板，少数派视为真（真 {true_count} 次 / 假 {false_count} 次）"
                ),
            );
        }
        let _ = false_sig;
    }
    if ranked.len() > 1 {
        let true_sig = ranked.last().map(|(sig, _)| sig.clone()).unwrap_or_default();
        let flags: Vec<bool> = signatures.iter().map(|sig| *sig == true_sig).collect();
        return (
            flags,
            "多种响应模板，频率最低者视为真（请核对）".to_string(),
        );
    }
    let flags: Vec<bool> = pairs
        .iter()
        .map(|pair| match &pair.response {
            Some(resp) => {
                resp.code.is_empty()
                    || resp.code.starts_with('2')
                    || resp.code.starts_with('3')
            }
            None => false,
        })
        .collect();
    (flags, ctx_text)
}

fn group_values(caps: &fancy_regex::Captures<'_>) -> Vec<String> {
    let mut groups = Vec::new();
    for index in 1..caps.len() {
        if let Some(mat) = caps.get(index) {
            groups.push(mat.as_str().to_string());
        }
    }
    groups
}

fn reconstruct(
    ctx: &mut FeatureContext,
    pairs: &[Pair],
    pattern: &str,
    flags: &[bool],
    strategy: &str,
    mode: &str,
    reverse_index: bool,
    is_char: bool,
) {
    let rx = match FancyRegex::new(pattern) {
        Ok(rx) => rx,
        Err(err) => {
            ctx.report(&format!("SQL 正则无效: {err}"), "error");
            return;
        }
    };
    let success_count = flags.iter().filter(|&&flag| flag).count();
    ctx.report(
        &format!("请求 {} 条，成功 {} 条", pairs.len(), success_count),
        "info",
    );
    ctx.report(&format!("成功判定策略: {strategy}"), "info");

    let mut values: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    let mut raw_hits: Vec<String> = Vec::new();
    for (order, (pair, success)) in pairs.iter().zip(flags.iter()).enumerate() {
        let mut text = if !pair.full_uri.is_empty() {
            pair.full_uri.clone()
        } else {
            pair.uri.clone()
        };
        if !pair.cookie.is_empty() {
            text.push(' ');
            text.push_str(&pair.cookie);
        }
        let Ok(Some(caps)) = rx.captures(&text) else {
            continue;
        };
        let groups = group_values(&caps);
        if groups.is_empty() {
            continue;
        }
        raw_hits.push(
            caps.get(0)
                .map(|mat| mat.as_str().to_string())
                .unwrap_or_default(),
        );
        let (index, value) = if groups.len() >= 2 {
            (int_or_char(&groups[0]), int_or_char(&groups[1]))
        } else {
            (Some((order + 1) as i64), int_or_char(&groups[0]))
        };
        let (Some(mut index), Some(value)) = (index, value) else {
            continue;
        };
        if reverse_index {
            index = -index;
        }
        if *success {
            let chosen = if !is_char && (0..=0x10FFFF).contains(&value) {
                match code_char(value) {
                    Some(ch) => ch.to_string(),
                    None => {
                        if groups.len() > 1 {
                            groups[1].clone()
                        } else {
                            groups[0].clone()
                        }
                    }
                }
            } else if groups.len() > 1 {
                groups[1].clone()
            } else {
                groups[0].clone()
            };
            values.entry(index).or_default().push(chosen);
        }
    }

    if !raw_hits.is_empty() {
        ctx.report("命中 payload 示例:", "debug");
        let mut seen: Vec<String> = Vec::new();
        for hit in raw_hits {
            if seen.contains(&hit) {
                continue;
            }
            seen.push(hit);
            if seen.len() > 30 {
                break;
            }
            ctx.report(&format!("  {}", clean_cell(&seen[seen.len() - 1], 250)), "debug");
        }
    }

    if mode == "binary" {
        binary_reconstruct(ctx, pairs, &rx, flags, reverse_index);
        return;
    }

    if values.is_empty() {
        ctx.report("正则未从请求中提取到位置/值，请检查 SQL 正则", "warn");
        return;
    }

    ctx.report("===== 盲注还原结果 =====", "good");
    let mut indices: Vec<i64> = values.keys().copied().collect();
    indices.sort_by_key(|index| (*index < 0, index.unsigned_abs()));
    let mut chars: Vec<String> = Vec::new();
    for index in indices {
        let candidates = values.get(&index).cloned().unwrap_or_default();
        let char = most_common_first(&candidates);
        chars.push(char.clone());
        let ranked = ranked_counts(&candidates);
        let detail = ranked
            .iter()
            .take(6)
            .map(|(value, count)| format!("{}x{}", py_repr(value), count))
            .collect::<Vec<_>>()
            .join(", ");
        ctx.report(
            &format!("位置 {}: {}  ({detail})", index.abs(), py_repr(&char)),
            "info",
        );
    }
    let result = chars.concat();
    ctx.report(&format!("还原字符串: {result}"), "good");
    ctx.add_finding(
        "sql",
        &format!("盲注还原（{mode}）"),
        "",
        &result,
        "good",
        None,
    );
    if !result.is_empty() {
        let _ = ctx.write_output_text(&format!("sql_blind_{mode}.txt"), &result);
    }
    for flag in find_flags(&result) {
        ctx.report(&format!("发现 flag: {flag}"), "good");
        ctx.add_finding(
            "flag",
            &flag,
            "",
            &format!("来自 SQL {mode} 盲注还原"),
            "good",
            None,
        );
    }
}

fn binary_reconstruct(
    ctx: &mut FeatureContext,
    pairs: &[Pair],
    rx: &FancyRegex,
    flags: &[bool],
    reverse_index: bool,
) {
    let mut bounds: HashMap<i64, (i64, i64)> = HashMap::new();
    let mut observed = 0usize;
    for (pair, success) in pairs.iter().zip(flags.iter()) {
        let text = if !pair.full_uri.is_empty() {
            pair.full_uri.as_str()
        } else {
            pair.uri.as_str()
        };
        let Ok(Some(caps)) = rx.captures(text) else {
            continue;
        };
        let groups = group_values(&caps);
        let start = groups.len().saturating_sub(2);
        let numbers: Vec<i64> = groups[start..]
            .iter()
            .filter_map(|value| int_or_char(value))
            .collect();
        if numbers.len() < 2 {
            continue;
        }
        let mut index = numbers[0];
        let value = numbers[1];
        if reverse_index {
            index = -index;
        }
        let payload = caps
            .get(0)
            .map(|mat| mat.as_str().to_string())
            .unwrap_or_default();
        let (mut low, mut high) = bounds.get(&index).copied().unwrap_or((32, 127));
        observed += 1;
        if payload.contains('>') {
            if *success {
                low = low.max(value + 1);
            } else {
                high = high.min(value);
            }
        } else if payload.contains('<') {
            if *success {
                high = high.min(value - 1);
            } else {
                low = low.max(value);
            }
        } else if *success {
            low = value;
            high = value;
        }
        bounds.insert(index, (low, high));
    }

    if observed == 0 {
        ctx.report("没有可解析的二分比较，请确认正则包含位置与比较值", "warn");
        return;
    }
    ctx.report("===== 二分盲注推断 =====", "good");
    let mut indices: Vec<i64> = bounds.keys().copied().collect();
    indices.sort_by_key(|index| (*index < 0, index.unsigned_abs()));
    let mut chars: Vec<String> = Vec::new();
    for index in indices {
        let (low, high) = bounds.get(&index).copied().unwrap_or((32, 127));
        let code = if low == high {
            low
        } else {
            (low + high).div_euclid(2)
        };
        let ch = code_char(code).unwrap_or('\u{fffd}');
        chars.push(ch.to_string());
        ctx.report(
            &format!(
                "位置 {}: 区间 [{low},{high}] -> {}",
                index.abs(),
                py_repr(&ch.to_string())
            ),
            "info",
        );
    }
    let text = chars.concat();
    ctx.report(&format!("推断字符串: {text}"), "good");
    ctx.add_finding("sql", "二分盲注推断", "", &text, "good", None);
    for flag in find_flags(&text) {
        ctx.add_finding("flag", &flag, "", "来自二分盲注推断", "good", None);
    }
    if !text.is_empty() {
        let _ = ctx.write_output_text("sql_binary.txt", &text);
    }
}

fn threshold_of(ctx: &FeatureContext) -> f64 {
    let raw = param_or_str(&ctx.params, "sql_time_threshold", "1.0");
    raw.trim().parse::<f64>().unwrap_or(1.0)
}

pub fn blind(ctx: &mut FeatureContext) {
    let pairs = pairs(ctx);
    if pairs.is_empty() {
        return;
    }
    let pairs = filter_post_only(ctx, pairs);
    if pairs.is_empty() {
        return;
    }
    let success_text = param_or_str(&ctx.params, "sql_success", "");
    let compare = param_or_str(&ctx.params, "sql_compare", "contains");
    let threshold = threshold_of(ctx);
    let (flags, strategy) = detect_success(&pairs, &success_text, &compare, threshold);
    let pattern = param_or_str(&ctx.params, "sql_regex", DEFAULT_SQL_REGEX);
    let reverse = param_truthy(&ctx.params, "sql_reverse");
    let is_char = param_truthy(&ctx.params, "sql_char");
    reconstruct(
        ctx,
        &pairs,
        &pattern,
        &flags,
        &strategy,
        "blind",
        reverse,
        is_char,
    );
}

pub fn binary(ctx: &mut FeatureContext) {
    let pairs = pairs(ctx);
    if pairs.is_empty() {
        return;
    }
    let pairs = filter_post_only(ctx, pairs);
    if pairs.is_empty() {
        return;
    }
    let success_text = param_or_str(&ctx.params, "sql_success", "");
    let compare = param_or_str(&ctx.params, "sql_compare", "contains");
    let threshold = threshold_of(ctx);
    let (flags, strategy) = detect_success(&pairs, &success_text, &compare, threshold);
    let pattern = param_or_str(&ctx.params, "sql_regex", DEFAULT_BINARY_REGEX);
    let reverse = param_truthy(&ctx.params, "sql_reverse");
    let is_char = param_truthy(&ctx.params, "sql_char");
    reconstruct(
        ctx,
        &pairs,
        &pattern,
        &flags,
        &strategy,
        "binary",
        reverse,
        is_char,
    );
}

fn true_words() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(true|yes|成功|正确|success)\b").unwrap())
}

fn false_words() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(false|no|失败|错误|fail)\b").unwrap())
}

pub fn log_analysis(ctx: &mut FeatureContext) {
    let mut text = param_or_str(&ctx.params, "sql_log_text", "");
    let path = param_or_str(&ctx.params, "sql_log", "");
    if !path.is_empty() {
        match std::fs::read(&path) {
            Ok(bytes) => text = String::from_utf8_lossy(&bytes).to_string(),
            Err(err) => {
                ctx.report(&format!("无法读取日志 {path}: {err}"), "error");
                return;
            }
        }
    }
    if text.is_empty() {
        ctx.report("请在设置中提供盲注日志文件路径或日志内容", "warn");
        return;
    }
    let pattern = param_or_str(&ctx.params, "sql_regex", DEFAULT_LOG_REGEX);
    let rx = match FancyRegex::new(&pattern) {
        Ok(rx) => rx,
        Err(err) => {
            ctx.report(&format!("正则无效: {err}"), "error");
            return;
        }
    };

    let mut values: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    for line in py_splitlines(&text) {
        let true_line = true_words().is_match(line) || line.contains("成功");
        let false_line = false_words().is_match(line) || line.contains("失败");
        let Ok(Some(caps)) = rx.captures(line) else {
            continue;
        };
        let groups = group_values(&caps);
        if groups.len() < 2 {
            continue;
        }
        let (Some(index), Some(value)) = (int_or_char(&groups[0]), int_or_char(&groups[1]))
        else {
            continue;
        };
        if true_line && !false_line {
            let chosen = if (0..=0x10FFFF).contains(&value) {
                code_char(value)
                    .map(|ch| ch.to_string())
                    .unwrap_or_else(|| value.to_string())
            } else {
                value.to_string()
            };
            values.entry(index).or_default().push(chosen);
        }
    }

    if values.is_empty() {
        ctx.report("日志中没有 true/false 标记，尝试按出现顺序提取", "warn");
        if rx.captures_len() >= 3 {
            for (order, caps) in rx.captures_iter(&text).enumerate() {
                let Ok(caps) = caps else {
                    continue;
                };
                let Some(group) = caps.get(2) else {
                    continue;
                };
                let Some(value) = int_or_char(group.as_str()) else {
                    continue;
                };
                let chosen = if (0..=0x10FFFF).contains(&value) {
                    code_char(value).map(|ch| ch.to_string()).unwrap_or_default()
                } else {
                    String::new()
                };
                values.entry((order + 1) as i64).or_default().push(chosen);
            }
        }
    }
    if values.is_empty() {
        ctx.report("未能从日志提取数据", "warn");
        return;
    }
    let result: String = values
        .values()
        .map(|items| most_common_first(items))
        .collect();
    ctx.report(&format!("日志还原字符串: {result}"), "good");
    ctx.add_finding("sql", "盲注日志还原", "", &result, "good", None);
    for flag in find_flags(&result) {
        ctx.add_finding("flag", &flag, "", "来自 SQL 盲注日志", "good", None);
    }
    let _ = ctx.write_output_text("sql_log_result.txt", &result);
}

#[cfg(test)]
mod tests {
    use super::*;
    use fnet_core::config::Config;
    use fnet_core::context::CancelToken;
    use fnet_core::logger::{JobLog, LogSink};
    use serde_json::{json, Map};
    use std::sync::Arc;

    fn make_ctx_with_log(
        dir: &std::path::Path,
        params: Map<String, serde_json::Value>,
    ) -> (FeatureContext, Arc<JobLog>) {
        let config = Arc::new(Config::new(Some(dir.join("config.ini"))));
        let log = Arc::new(JobLog::new("test", 100));
        let sink: Arc<dyn LogSink> = log.clone();
        let ctx = FeatureContext::new(
            config,
            sink,
            None,
            String::new(),
            params,
            None,
            CancelToken::new(),
            dir.to_path_buf(),
            "pcap".into(),
        );
        (ctx, log)
    }

    fn make_ctx(dir: &std::path::Path, params: Map<String, serde_json::Value>) -> FeatureContext {
        make_ctx_with_log(dir, params).0
    }

    fn resp(frame: i64, body: &[u8], delta: &str) -> Resp {
        Resp {
            frame: frame.to_string(),
            stream: "0".into(),
            code: "200".into(),
            file_data: body
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            time_delta: delta.to_string(),
        }
    }

    fn pair_with(frame: i64, uri: &str, response: Option<Resp>) -> Pair {
        pair_with_method("POST", frame, uri, response)
    }

    fn pair_with_method(method: &str, frame: i64, uri: &str, response: Option<Resp>) -> Pair {
        Pair {
            frame: frame.to_string(),
            stream: "0".into(),
            method: method.to_string(),
            full_uri: uri.to_string(),
            uri: uri.to_string(),
            response_in: String::new(),
            cookie: String::new(),
            response,
        }
    }

    #[test]
    fn detect_success_strategies() {
        let contains = vec![
            pair_with(1, "/", Some(resp(1, b"result: TRUE", "0.01"))),
            pair_with(2, "/", Some(resp(2, b"result: FALSE", "0.01"))),
        ];
        let (flags, strategy) = detect_success(&contains, "TRUE", "contains", 1.0);
        assert_eq!(flags, vec![true, false]);
        assert!(strategy.contains("响应体包含"));
        let (flags, strategy) = detect_success(&contains, "TRUE", "not_contains", 1.0);
        assert_eq!(flags, vec![false, true]);
        assert!(strategy.contains("不包含"));
    }

    #[test]
    fn detect_success_time_based() {
        let pairs = vec![
            pair_with(1, "/", Some(resp(1, b"ok", "0.2"))),
            pair_with(2, "/", Some(resp(2, b"ok", "5.5"))),
        ];
        let (flags, strategy) = detect_success(&pairs, "", "contains", 1.0);
        assert_eq!(flags, vec![false, true]);
        assert!(strategy.contains("时间盲注"));
    }

    #[test]
    fn detect_success_two_templates() {
        let mut pairs: Vec<Pair> = (1..=3)
            .map(|frame| pair_with(frame, "/", Some(resp(frame, b"no result", "0.01"))))
            .collect();
        pairs.push(pair_with(
            4,
            "/",
            Some(resp(4, b"Welcome admin", "0.01")),
        ));
        let (flags, strategy) = detect_success(&pairs, "", "contains", 1.0);
        assert_eq!(flags, vec![false, false, false, true]);
        assert!(strategy.contains("少数派视为真"));
    }

    #[test]
    fn blind_reconstruction_writes_artifact() {
        let temp = tempfile::tempdir().unwrap();
        let mut params = Map::new();
        params.insert("sql_regex".into(), json!(r"p(\d+)c(\d+)"));
        params.insert("sql_success".into(), json!("TRUE"));
        let mut ctx = make_ctx(temp.path(), params);
        let pairs = vec![
            pair_with(1, "http://h/?p1c102", Some(resp(2, b"TRUE", "0.01"))),
            pair_with(2, "http://h/?p2c108", Some(resp(3, b"TRUE", "0.01"))),
            pair_with(3, "http://h/?p3c97", Some(resp(4, b"TRUE", "0.01"))),
            pair_with(4, "http://h/?p4c103", Some(resp(5, b"TRUE", "0.01"))),
            pair_with(5, "http://h/?p5c120", Some(resp(6, b"FALSE", "0.01"))),
        ];
        let (flags, strategy) = detect_success(&pairs, "TRUE", "contains", 1.0);
        reconstruct(
            &mut ctx,
            &pairs,
            r"p(\d+)c(\d+)",
            &flags,
            &strategy,
            "blind",
            false,
            false,
        );
        let saved = std::fs::read_to_string(temp.path().join("sql_blind_blind.txt")).unwrap();
        assert_eq!(saved, "flag");
        let findings = ctx.take_findings();
        assert!(findings.iter().any(|item| item.kind == "sql"));
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn binary_reconstruction() {
        let temp = tempfile::tempdir().unwrap();
        let mut params = Map::new();
        params.insert("sql_regex".into(), json!(r"i(\d+)>(\d+)"));
        params.insert("sql_success".into(), json!("TRUE"));
        let mut ctx = make_ctx(temp.path(), params);
        let probes = [
            (1, ">96", true),
            (1, ">112", false),
            (1, ">104", false),
            (1, ">100", true),
            (1, ">102", false),
            (1, ">101", true),
        ];
        let pairs: Vec<Pair> = probes
            .iter()
            .enumerate()
            .map(|(index, (pos, op, success))| {
                let frame = index as i64 + 1;
                pair_with(
                    frame,
                    &format!("http://h/?i{pos}{op}"),
                    Some(resp(frame + 1, if *success { b"TRUE" } else { b"FALSE" }, "0.01")),
                )
            })
            .collect();
        let flags: Vec<bool> = probes.iter().map(|(_, _, success)| *success).collect();
        reconstruct(
            &mut ctx,
            &pairs,
            r"i(\d+)>(\d+)",
            &flags,
            "策略",
            "binary",
            false,
            false,
        );
        let saved = std::fs::read_to_string(temp.path().join("sql_binary.txt")).unwrap();
        assert_eq!(saved, "f");
        let findings = ctx.take_findings();
        assert!(findings
            .iter()
            .any(|item| item.summary == "二分盲注推断" && item.detail == "f"));
    }

    fn req_row(
        frame: i64,
        stream: &str,
        method: &str,
        uri: &str,
        response_in: &str,
    ) -> Vec<String> {
        vec![
            frame.to_string(),
            stream.into(),
            method.into(),
            format!("http://h{uri}"),
            uri.into(),
            response_in.into(),
            String::new(),
        ]
    }

    fn resp_row(frame: i64, stream: &str, body_text: &str, delta: &str) -> Vec<String> {
        let hex: String = body_text
            .bytes()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        vec![
            frame.to_string(),
            stream.into(),
            "200".into(),
            hex,
            delta.into(),
        ]
    }

    #[test]
    fn pair_rows_pairs_responses_and_preserves_methods() {
        let reqs = vec![
            req_row(1, "0", "GET", "/?p1c71", "2"),
            req_row(3, "0", "POST", "/?p2c102", "4"),
            req_row(5, "1", "post", "/?p3c97", ""),
        ];
        let resps = vec![
            resp_row(2, "0", "TRUE", "0.01"),
            resp_row(4, "0", "TRUE", "0.01"),
            resp_row(6, "1", "FALSE", "0.01"),
        ];
        let paired = pair_rows(reqs, resps);
        assert_eq!(paired.len(), 3);
        assert_eq!(paired[0].method, "GET");
        assert_eq!(paired[1].method, "POST");
        assert_eq!(paired[2].method, "post");
        assert_eq!(paired[0].response.as_ref().unwrap().frame, "2");
        assert_eq!(paired[1].response.as_ref().unwrap().frame, "4");
        assert_eq!(paired[2].response.as_ref().unwrap().frame, "6");
        assert_eq!(body(paired[0].response.as_ref()), "TRUE");
        assert_eq!(body(paired[1].response.as_ref()), "TRUE");
        assert_eq!(body(paired[2].response.as_ref()), "FALSE");
    }

    #[test]
    fn sql_post_only_skips_non_post_and_logs_hint() {
        let temp = tempfile::tempdir().unwrap();
        let mut params = Map::new();
        params.insert("sql_regex".into(), json!(r"p(\d+)c(\d+)"));
        params.insert("sql_success".into(), json!("TRUE"));
        params.insert("sql_post_only".into(), json!(true));
        let (mut ctx, log) = make_ctx_with_log(temp.path(), params);
        let reqs = vec![
            req_row(1, "0", "GET", "/?p1c71", "2"),
            req_row(3, "0", "POST", "/?p2c102", "4"),
        ];
        let resps = vec![
            resp_row(2, "0", "TRUE", "0.01"),
            resp_row(4, "0", "TRUE", "0.01"),
        ];
        let filtered = filter_post_only(&ctx, pair_rows(reqs, resps));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].method, "POST");
        assert_eq!(filtered[0].uri, "/?p2c102");
        assert_eq!(body(filtered[0].response.as_ref()), "TRUE");
        let logs: Vec<String> = log.records().into_iter().map(|item| item.text).collect();
        assert!(logs.iter().any(|line| line.contains("仅分析 POST 请求")));
        assert!(logs
            .iter()
            .any(|line| line.contains("跳过 1 条非 POST 请求")));
        let (flags, strategy) = detect_success(&filtered, "TRUE", "contains", 1.0);
        reconstruct(
            &mut ctx,
            &filtered,
            r"p(\d+)c(\d+)",
            &flags,
            &strategy,
            "blind",
            false,
            false,
        );
        let saved = std::fs::read_to_string(temp.path().join("sql_blind_blind.txt")).unwrap();
        assert_eq!(saved, "f");
    }

    #[test]
    fn sql_post_only_disabled_analyzes_all_methods() {
        let temp = tempfile::tempdir().unwrap();
        let mut params = Map::new();
        params.insert("sql_regex".into(), json!(r"p(\d+)c(\d+)"));
        params.insert("sql_success".into(), json!("TRUE"));
        let (mut ctx, log) = make_ctx_with_log(temp.path(), params);
        let reqs = vec![
            req_row(1, "0", "GET", "/?p1c71", "2"),
            req_row(3, "0", "POST", "/?p2c102", "4"),
        ];
        let resps = vec![
            resp_row(2, "0", "TRUE", "0.01"),
            resp_row(4, "0", "TRUE", "0.01"),
        ];
        let pairs = filter_post_only(&ctx, pair_rows(reqs, resps));
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[0].method, "GET");
        assert_eq!(pairs[1].method, "POST");
        assert!(!log
            .records()
            .iter()
            .any(|item| item.text.contains("仅分析 POST 请求")));
        let (flags, strategy) = detect_success(&pairs, "TRUE", "contains", 1.0);
        reconstruct(
            &mut ctx,
            &pairs,
            r"p(\d+)c(\d+)",
            &flags,
            &strategy,
            "blind",
            false,
            false,
        );
        let saved = std::fs::read_to_string(temp.path().join("sql_blind_blind.txt")).unwrap();
        assert_eq!(saved, "Gf");
    }

    #[test]
    fn sql_post_only_without_post_requests_warns() {
        let temp = tempfile::tempdir().unwrap();
        let mut params = Map::new();
        params.insert("sql_post_only".into(), json!(true));
        let (ctx, log) = make_ctx_with_log(temp.path(), params);
        let reqs = vec![req_row(1, "0", "GET", "/?p1c71", "2")];
        let resps = vec![resp_row(2, "0", "TRUE", "0.01")];
        let filtered = filter_post_only(&ctx, pair_rows(reqs, resps));
        assert!(filtered.is_empty());
        let logs: Vec<String> = log.records().into_iter().map(|item| item.text).collect();
        assert!(logs.iter().any(|line| line.contains("仅分析 POST 请求")));
        assert!(logs
            .iter()
            .any(|line| line.contains("未发现 POST 请求")));
    }

    #[test]
    fn sql_post_only_matches_method_case_insensitively() {
        let temp = tempfile::tempdir().unwrap();
        let mut params = Map::new();
        params.insert("sql_post_only".into(), json!(true));
        let (ctx, _log) = make_ctx_with_log(temp.path(), params);
        let pairs = vec![
            pair_with_method("GET", 1, "/?p1c71", None),
            pair_with_method("post", 2, "/?p2c102", None),
        ];
        let filtered = filter_post_only(&ctx, pairs);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].method, "post");
    }

    #[test]
    fn log_analysis_from_text_and_invalid_regex() {
        let temp = tempfile::tempdir().unwrap();
        let mut params = Map::new();
        params.insert("sql_post_only".into(), json!(true));
        params.insert(
            "sql_log_text".into(),
            json!("1 102 true\n2 108 true\n3 97 true\n4 103 true\n5 120 false\n"),
        );
        let mut ctx = make_ctx(temp.path(), params);
        log_analysis(&mut ctx);
        let saved = std::fs::read_to_string(temp.path().join("sql_log_result.txt")).unwrap();
        assert_eq!(saved, "flag");

        let mut params = Map::new();
        params.insert("sql_log_text".into(), json!("1 102 true"));
        params.insert("sql_regex".into(), json!("("));
        let mut ctx = make_ctx(temp.path(), params);
        log_analysis(&mut ctx);
        assert!(ctx.take_findings().is_empty());
    }
}
