//! Structured findings collected by feature handlers.
//!
//! Mirrors ``fnet/findings.py``: same record shape, limits, kinds, levels,
//! filtering and CSV projection.

use std::collections::BTreeMap;

use chrono::Local;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{json, Map, Value};

pub const MAX_FINDINGS: usize = 5_000;
pub const MAX_SUMMARY: usize = 400;
pub const MAX_DETAIL: usize = 4_000;

pub const COLUMNS: [&str; 7] = ["类别", "级别", "帧", "时间", "功能", "摘要", "详情"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindInfo {
    pub key: &'static str,
    pub name: &'static str,
    pub level: &'static str,
}

pub const KINDS: &[KindInfo] = &[
    KindInfo { key: "flag", name: "Flag", level: "good" },
    KindInfo { key: "credential", name: "凭据", level: "good" },
    KindInfo { key: "hash", name: "哈希", level: "good" },
    KindInfo { key: "http", name: "HTTP", level: "info" },
    KindInfo { key: "webshell", name: "Webshell", level: "warn" },
    KindInfo { key: "sql", name: "SQL 注入", level: "good" },
    KindInfo { key: "dns", name: "DNS", level: "warn" },
    KindInfo { key: "file", name: "文件", level: "info" },
    KindInfo { key: "protocol", name: "协议", level: "info" },
    KindInfo { key: "tls_fingerprint", name: "TLS 指纹", level: "info" },
    KindInfo { key: "rule", name: "自定义规则", level: "warn" },
    KindInfo { key: "log", name: "日志", level: "info" },
    KindInfo { key: "other", name: "其他", level: "info" },
];

pub const LEVELS: &[&str] = &["debug", "info", "good", "warn", "error"];

pub fn kind_keys() -> Vec<&'static str> {
    KINDS.iter().map(|item| item.key).collect()
}

pub fn kind_name_ref(key: &str) -> &str {
    KINDS
        .iter()
        .find(|item| item.key == key)
        .map(|item| item.name)
        .unwrap_or(key)
}

pub fn kind_name(key: &str) -> String {
    kind_name_ref(key).to_string()
}

pub fn is_valid_kind(kind: &str) -> bool {
    KINDS.iter().any(|item| item.key == kind)
}

pub fn is_valid_level(level: &str) -> bool {
    LEVELS.contains(&level)
}

/// Serializable kind list for ``GET /api/meta`` and the filter dropdown.
pub fn kind_catalogue() -> Vec<Value> {
    KINDS
        .iter()
        .map(|item| json!({"key": item.key, "name": item.name, "level": item.level}))
        .collect()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub frame: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub time: String,
    #[serde(default)]
    pub capture: String,
    #[serde(default)]
    pub feature: String,
    #[serde(default)]
    pub checkbox: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotation: Option<Value>,
}

/// Clip, normalise newlines and strip NULs like Python's ``_clean``.
pub fn clean(value: &str, limit: usize) -> String {
    let text = value
        .replace('\0', "")
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let text = text.trim();
    if text.chars().count() > limit {
        let mut out: String = text.chars().take(limit).collect();
        out.push('…');
        out
    } else {
        text.to_string()
    }
}

fn value_to_string(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Bool(flag) => if *flag { "True" } else { "False" }.to_string(),
        other => other.to_string(),
    }
}

fn truthy_string(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(false)) => String::new(),
        Some(other) => other.to_string(),
    }
}

fn normalise_kind(kind: &str) -> String {
    let lowered = kind.trim().to_lowercase();
    if is_valid_kind(&lowered) {
        lowered
    } else {
        "other".to_string()
    }
}

fn normalise_level(level: &str) -> String {
    let lowered = level.trim().to_lowercase();
    if is_valid_level(&lowered) {
        lowered
    } else {
        "info".to_string()
    }
}

fn clean_extra(extra: BTreeMap<String, String>) -> BTreeMap<String, String> {
    extra
        .into_iter()
        .map(|(key, value)| (key, clean(&value, MAX_DETAIL)))
        .collect()
}

/// Build one finding record with clipped, JSON-safe fields.
#[allow(clippy::too_many_arguments)]
pub fn make(
    kind: &str,
    summary: &str,
    frame: &str,
    detail: &str,
    level: &str,
    feature: &str,
    checkbox: &str,
    capture: &str,
    extra: Option<BTreeMap<String, String>>,
) -> Finding {
    Finding {
        kind: normalise_kind(if kind.is_empty() { "other" } else { kind }),
        level: normalise_level(if level.is_empty() { "info" } else { level }),
        frame: clean(frame, 40),
        summary: clean(summary, MAX_SUMMARY),
        detail: clean(detail, MAX_DETAIL),
        time: Local::now().format("%H:%M:%S").to_string(),
        capture: clean(capture, 40),
        feature: clean(feature, 120),
        checkbox: clean(checkbox, 40),
        extra: extra.map(clean_extra),
        seq: None,
        id: None,
        annotation: None,
    }
}

fn parse_seq(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|f| f as i64)),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        Value::Bool(flag) => Some(if *flag { 1 } else { 0 }),
        _ => None,
    }
}

/// Coerce a persisted/derived record into the canonical shape.
pub fn normalise(record: &Value, feature: &str, checkbox: &str) -> Option<Finding> {
    let object = record.as_object()?;
    let summary_raw = {
        let primary = truthy_string(object.get("summary"));
        if primary.is_empty() {
            truthy_string(object.get("text"))
        } else {
            primary
        }
    };
    let summary = clean(&summary_raw, MAX_SUMMARY);
    if summary.is_empty() {
        return None;
    }
    let kind_raw = truthy_string(object.get("kind"));
    let kind = normalise_kind(if kind_raw.is_empty() { "other" } else { &kind_raw });
    let level_raw = truthy_string(object.get("level"));
    let level = normalise_level(if level_raw.is_empty() { "info" } else { &level_raw });
    let feature_raw = truthy_string(object.get("feature"));
    let feature_value = if feature_raw.is_empty() {
        feature.to_string()
    } else {
        feature_raw
    };
    let checkbox_raw = truthy_string(object.get("checkbox"));
    let checkbox_value = if checkbox_raw.is_empty() {
        checkbox.to_string()
    } else {
        checkbox_raw
    };
    let extra = object.get("extra").and_then(|value| value.as_object()).map(|map| {
        map.iter()
            .map(|(key, value)| (key.clone(), clean(&value_to_string(value), MAX_DETAIL)))
            .collect::<BTreeMap<_, _>>()
    });
    let seq = object.get("seq").and_then(parse_seq);
    Some(Finding {
        kind,
        level,
        frame: clean(&truthy_string(object.get("frame")), 40),
        summary,
        detail: clean(&truthy_string(object.get("detail")), MAX_DETAIL),
        time: clean(&truthy_string(object.get("time")), 40),
        capture: clean(&truthy_string(object.get("capture")), 40),
        feature: clean(&feature_value, 120),
        checkbox: clean(&checkbox_value, 40),
        extra,
        seq,
        id: None,
        annotation: None,
    })
}

pub fn normalise_all(records: &[Value]) -> Vec<Finding> {
    records
        .iter()
        .filter_map(|record| normalise(record, "", ""))
        .collect()
}

fn push_lowercase(out: &mut String, text: &str) {
    for ch in text.chars() {
        for lower in ch.to_lowercase() {
            out.push(lower);
        }
    }
}

/// Same filter as [`matches`] but with a pre-lowered query and reusable
/// haystack buffer so scanning thousands of findings allocates nothing per
/// row.
pub fn matches_prepared(
    item: &Finding,
    query_lower: &str,
    kind: &str,
    level: &str,
    haystack: &mut String,
) -> bool {
    if !kind.is_empty() && kind != "all" && item.kind != kind {
        return false;
    }
    if !level.is_empty() && level != "all" && item.level != level {
        return false;
    }
    if query_lower.is_empty() {
        return true;
    }
    haystack.clear();
    for (index, part) in [
        item.summary.as_str(),
        item.detail.as_str(),
        item.frame.as_str(),
        item.feature.as_str(),
        item.kind.as_str(),
    ]
    .iter()
    .enumerate()
    {
        if index > 0 {
            haystack.push(' ');
        }
        push_lowercase(haystack, part);
    }
    haystack.contains(query_lower)
}

/// Case-insensitive substring filter used by the CLI and the tests.
pub fn matches(item: &Finding, query: &str, kind: &str, level: &str) -> bool {
    let query_lower = query.trim().to_lowercase();
    let mut haystack = String::new();
    matches_prepared(item, &query_lower, kind, level, &mut haystack)
}

pub fn filter_items(items: &[Finding], query: &str, kind: &str, level: &str) -> Vec<Finding> {
    let query_lower = query.trim().to_lowercase();
    let mut haystack = String::new();
    items
        .iter()
        .filter(|item| matches_prepared(item, &query_lower, kind, level, &mut haystack))
        .cloned()
        .collect()
}

pub fn kind_counts(items: &[Finding]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for item in items {
        let key = if item.kind.is_empty() {
            "other"
        } else {
            item.kind.as_str()
        };
        if let Some(count) = counts.get_mut(key) {
            *count += 1;
        } else {
            counts.insert(key.to_string(), 1usize);
        }
    }
    counts
}

/// Count findings per kind, preserving first-appearance order like Python dicts.
pub fn kind_counts_json_refs<'a>(
    items: impl IntoIterator<Item = &'a Finding>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut counts: serde_json::Map<String, serde_json::Value> = serde_json::Map::new();
    for item in items {
        if let Some(entry) = counts.get_mut(item.kind.as_str()) {
            if let Some(value) = entry.as_u64() {
                *entry = serde_json::Value::from(value + 1);
            }
        } else {
            counts.insert(item.kind.clone(), serde_json::Value::from(1u64));
        }
    }
    counts
}

pub fn kind_counts_json(items: &[Finding]) -> serde_json::Map<String, serde_json::Value> {
    kind_counts_json_refs(items.iter())
}

fn push_csv_cell(out: &mut String, value: &str) {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        out.push('"');
        for ch in value.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
    } else {
        out.push_str(value);
    }
}

/// Render findings as UTF-8 CSV with a header row (CRLF, Excel friendly).
pub fn to_csv(items: &[Finding]) -> String {
    let mut out = String::new();
    out.push_str(&COLUMNS.join(","));
    out.push_str("\r\n");
    for item in items {
        let display_time = if !item.capture.is_empty() {
            &item.capture
        } else {
            &item.time
        };
        push_csv_cell(&mut out, kind_name_ref(&item.kind));
        out.push(',');
        push_csv_cell(&mut out, &item.level);
        out.push(',');
        push_csv_cell(&mut out, &item.frame);
        out.push(',');
        push_csv_cell(&mut out, display_time);
        out.push(',');
        push_csv_cell(&mut out, &item.feature);
        out.push(',');
        push_csv_cell(&mut out, &item.summary);
        out.push(',');
        push_csv_cell(&mut out, &item.detail);
        out.push_str("\r\n");
    }
    out
}

fn base_json_map(item: &Finding) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("kind".into(), Value::String(item.kind.clone()));
    map.insert("level".into(), Value::String(item.level.clone()));
    map.insert("frame".into(), Value::String(item.frame.clone()));
    map.insert("summary".into(), Value::String(item.summary.clone()));
    map.insert("detail".into(), Value::String(item.detail.clone()));
    map.insert("time".into(), Value::String(item.time.clone()));
    map.insert("capture".into(), Value::String(item.capture.clone()));
    map.insert("feature".into(), Value::String(item.feature.clone()));
    map.insert("checkbox".into(), Value::String(item.checkbox.clone()));
    if let Some(extra) = &item.extra {
        let mut extra_map = Map::new();
        for (key, value) in extra {
            extra_map.insert(key.clone(), Value::String(value.clone()));
        }
        map.insert("extra".into(), Value::Object(extra_map));
    }
    map
}

/// Project a finding to a plain JSON object (canonical key order).
pub fn to_json(item: &Finding) -> Value {
    let mut map = base_json_map(item);
    if let Some(seq) = item.seq {
        map.insert("seq".into(), json!(seq));
    }
    if let Some(id) = &item.id {
        map.insert("id".into(), Value::String(id.clone()));
    }
    if let Some(annotation) = &item.annotation {
        map.insert("annotation".into(), annotation.clone());
    }
    Value::Object(map)
}

/// Project a finding using the 1-based position as ``seq``/``id`` (the shape
/// returned by ``findings_for`` and ``/api/findings``).
pub fn to_json_at(item: &Finding, seq: i64) -> Value {
    let mut map = base_json_map(item);
    map.insert("seq".into(), json!(seq));
    map.insert("id".into(), Value::String(format!("f{seq:05}")));
    if let Some(annotation) = &item.annotation {
        map.insert("annotation".into(), annotation.clone());
    }
    Value::Object(map)
}

/// Borrowed serializer for one finding with its computed ``seq``/``id`` and
/// optional persisted annotation; produces exactly the same JSON object as
/// [`to_json_at`] without cloning every string into a `Value` tree first.
pub struct FindingView<'a> {
    pub item: &'a Finding,
    pub seq: i64,
    pub annotation: Option<&'a Value>,
}

impl<'a> FindingView<'a> {
    pub fn new(item: &'a Finding, seq: i64, annotation: Option<&'a Value>) -> Self {
        FindingView {
            item,
            seq,
            annotation,
        }
    }
}

impl Serialize for FindingView<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("Finding", 13)?;
        state.serialize_field("kind", &self.item.kind)?;
        state.serialize_field("level", &self.item.level)?;
        state.serialize_field("frame", &self.item.frame)?;
        state.serialize_field("summary", &self.item.summary)?;
        state.serialize_field("detail", &self.item.detail)?;
        state.serialize_field("time", &self.item.time)?;
        state.serialize_field("capture", &self.item.capture)?;
        state.serialize_field("feature", &self.item.feature)?;
        state.serialize_field("checkbox", &self.item.checkbox)?;
        if let Some(extra) = &self.item.extra {
            state.serialize_field("extra", extra)?;
        }
        state.serialize_field("seq", &self.seq)?;
        let id = format!("f{:05}", self.seq);
        state.serialize_field("id", &id)?;
        if let Some(annotation) = self.annotation.or(self.item.annotation.as_ref()) {
            state.serialize_field("annotation", annotation)?;
        }
        state.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_matches_python() {
        assert_eq!(KINDS.len(), 13);
        assert_eq!(LEVELS.len(), 5);
        assert_eq!(MAX_FINDINGS, 5000);
        assert_eq!(MAX_SUMMARY, 400);
        assert_eq!(MAX_DETAIL, 4000);
        assert_eq!(COLUMNS[0], "类别");
        assert_eq!(kind_name("credential"), "凭据");
        assert_eq!(kind_name("unknown"), "unknown");
        assert_eq!(kind_catalogue().len(), 13);
    }

    #[test]
    fn make_normalises_and_clips() {
        let mut extra = BTreeMap::new();
        extra.insert("account".to_string(), "admin".to_string());
        let item = make(" FLAG ", "  flag{x}\0  ", "7", "line1\r\nline2", "GOOD", "关键字检测", "checkBox_10", "", Some(extra));
        assert_eq!(item.kind, "flag");
        assert_eq!(item.level, "good");
        assert_eq!(item.summary, "flag{x}");
        assert_eq!(item.detail, "line1\nline2");
        assert_eq!(item.frame, "7");
        assert_eq!(item.extra.unwrap().get("account").unwrap(), "admin");
        assert_eq!(item.time.len(), 8);
        let long = "a".repeat(500);
        let item = make("bogus", &long, "", "", "bogus", "", "", "", None);
        assert_eq!(item.kind, "other");
        assert_eq!(item.level, "info");
        assert_eq!(item.summary.chars().count(), MAX_SUMMARY + 1);
        assert!(item.summary.ends_with('…'));
    }

    #[test]
    fn normalise_accepts_python_records() {
        let record = json!({
            "kind": "http", "level": "warn", "frame": 24,
            "summary": "POST /x", "detail": "d", "time": "12:00:00",
            "capture": "", "feature": "HTTP数据提取", "checkbox": "checkBox_30",
            "extra": {"protocol": "http", "n": 1}, "seq": 3, "id": "f00003"
        });
        let item = normalise(&record, "", "").unwrap();
        assert_eq!(item.frame, "24");
        assert_eq!(item.seq, Some(3));
        assert_eq!(item.extra.as_ref().unwrap().get("n").unwrap(), "1");
        assert!(normalise(&json!({"kind": "flag"}), "", "").is_none());
        let from_text = normalise(&json!({"text": "hello"}), "feat", "cb").unwrap();
        assert_eq!(from_text.summary, "hello");
        assert_eq!(from_text.feature, "feat");
        assert_eq!(from_text.checkbox, "cb");
    }

    #[test]
    fn filtering_and_counts() {
        let a = make("flag", "flag{one}", "1", "d1", "good", "f", "c", "", None);
        let b = make("http", "GET /admin", "2", "d2", "info", "f", "c", "", None);
        let items = vec![a, b];
        assert_eq!(kind_counts(&items).get("flag"), Some(&1));
        assert_eq!(filter_items(&items, "ADMIN", "", "").len(), 1);
        assert_eq!(filter_items(&items, "", "flag", "").len(), 1);
        assert_eq!(filter_items(&items, "", "all", "good").len(), 1);
        assert_eq!(filter_items(&items, "nomatch", "", "").len(), 0);
    }

    #[test]
    fn csv_matches_python_quoting() {
        let a = make("flag", "flag{a,b}", "1", "say \"hi\"", "good", "f", "c", "2026-01-01 00:00:00", None);
        let mut b = make("other", "plain", "2", "line1\nline2", "info", "f", "c", "", None);
        b.time = "12:34:56".to_string();
        let csv = to_csv(&[a, b]);
        let mut lines = csv.split("\r\n");
        assert_eq!(lines.next().unwrap(), "类别,级别,帧,时间,功能,摘要,详情");
        assert_eq!(
            lines.next().unwrap(),
            "Flag,good,1,2026-01-01 00:00:00,f,\"flag{a,b}\",\"say \"\"hi\"\"\""
        );
        assert_eq!(
            lines.next().unwrap(),
            "其他,info,2,12:34:56,f,plain,\"line1\nline2\""
        );
        assert!(csv.ends_with("\r\n"));
    }
    #[test]
    fn csv_and_json_views_match_canonical_projection() {
        let mut extra = BTreeMap::new();
        extra.insert("account".to_string(), "admin".to_string());
        let mut item = make(
            "credential",
            "line, with \"quotes\"\nand newline",
            "7",
            "detail, x",
            "good",
            "Bench",
            "checkBox_10",
            "",
            Some(extra),
        );
        item.seq = Some(3);
        item.id = Some("f00003".to_string());
        let annotation = json!({"status": "confirmed", "note": "ok"});
        let projected = to_json(&item);
        assert_eq!(
            serde_json::to_value(FindingView::new(&item, 3, None)).unwrap(),
            projected
        );
        item.annotation = Some(annotation.clone());
        assert_eq!(
            serde_json::to_value(FindingView::new(&item, 3, Some(&annotation))).unwrap(),
            to_json(&item)
        );
        let at = to_json_at(&item, 3);
        assert_eq!(at["seq"], 3);
        assert_eq!(at["id"], "f00003");
        assert_eq!(at["annotation"], annotation);

        let csv = to_csv(&[item.clone()]);
        assert!(csv.starts_with("类别,级别,帧,时间,功能,摘要,详情\r\n"));
        assert!(csv.contains("凭据,good,7,"));
        assert!(csv.contains("\"line, with \"\"quotes\"\"\nand newline\""));

        let prepared = "quotes";
        let mut haystack = String::new();
        assert!(matches_prepared(&item, prepared, "", "", &mut haystack));
        assert!(matches_prepared(&item, prepared, "credential", "good", &mut haystack));
        assert!(!matches_prepared(&item, prepared, "hash", "", &mut haystack));
        assert_eq!(
            filter_items(std::slice::from_ref(&item), "QUOTES", "", "").len(),
            1
        );
    }

}
