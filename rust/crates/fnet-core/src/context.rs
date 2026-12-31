//! Per-feature execution context handed to every handler.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::{Map, Value};

use crate::config::Config;
use crate::findings::{self, Finding, MAX_FINDINGS};
use crate::flag::canonical_flag;
use crate::logger::LogSink;
use crate::tshark::TShark;

/// Shared cancellation flag (the Rust counterpart of ``threading.Event``).
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    pub fn clear(&self) {
        self.flag.store(false, Ordering::SeqCst);
    }

    pub fn is_set(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelledError(pub String);

impl std::fmt::Display for CancelledError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CancelledError {}

impl CancelledError {
    pub fn new() -> Self {
        CancelledError("分析已被用户取消".to_string())
    }
}

impl Default for CancelledError {
    fn default() -> Self {
        Self::new()
    }
}

/// Everything a handler needs, injected by the job runner.
pub struct FeatureContext {
    pub config: Arc<Config>,
    pub logger: Arc<dyn LogSink>,
    pub tshark: Option<TShark>,
    pub pcap: String,
    pub params: Map<String, Value>,
    pub progress: Option<Arc<dyn Fn(i32) + Send + Sync>>,
    pub cancel: CancelToken,
    pub output_dir: PathBuf,
    pub findings: Vec<Finding>,
    /// Findings recorded by earlier features of the same job (Python's
    /// ``ctx.findings`` is the shared job list; Rust handlers get their own
    /// accumulator, so prior records are exposed separately).
    pub existing_findings: Arc<Vec<Finding>>,
    /// Number of prior findings not materialised in ``findings`` for handlers
    /// that only need the shared findings budget (parallel independent tasks).
    findings_base: usize,
    /// ``"pcap"`` or ``"log"`` (same value as ``Job.kind``).
    pub input_kind: String,
    /// Shard frame offset: original frame = local frame + offset.  Display
    /// filter shards keep global frame numbers, so this stays 0 there.
    pub frame_offset: u64,
    /// Set when the handler runs on a frame-range shard (e.g. ``1of4``);
    /// shard queries are scoped by the ``shard_start``/``shard_end`` params.
    pub shard: String,
    /// Raw match events observed by scan handlers (keyword scan).  Used by
    /// the job runner to preserve the feature-wide ``max_hits`` stop point
    /// when findings are merged from parallel shards.
    pub scan_hit_total: usize,
    /// For each finding added by a scan handler, the cumulative raw match
    /// count at the moment that finding was emitted.
    pub scan_hit_marks: Vec<usize>,
    findings_capped: bool,
}

impl FeatureContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Arc<Config>,
        logger: Arc<dyn LogSink>,
        tshark: Option<TShark>,
        pcap: String,
        params: Map<String, Value>,
        progress: Option<Arc<dyn Fn(i32) + Send + Sync>>,
        cancel: CancelToken,
        output_dir: PathBuf,
        input_kind: String,
    ) -> Self {
        FeatureContext {
            config,
            logger,
            tshark,
            pcap,
            params,
            progress,
            cancel,
            output_dir,
            findings: Vec::new(),
            existing_findings: Arc::new(Vec::new()),
            findings_base: 0,
            input_kind,
            frame_offset: 0,
            shard: String::new(),
            scan_hit_total: 0,
            scan_hit_marks: Vec::new(),
            findings_capped: false,
        }
    }

    pub fn report(&self, text: &str, level: &str) {
        self.logger.log(text, level);
    }

    pub fn debug(&self, text: &str) {
        self.logger.log(text, "debug");
    }

    pub fn info(&self, text: &str) {
        self.logger.log(text, "info");
    }

    pub fn good(&self, text: &str) {
        self.logger.log(text, "good");
    }

    pub fn warn(&self, text: &str) {
        self.logger.log(text, "warn");
    }

    pub fn error(&self, text: &str) {
        self.logger.log(text, "error");
    }

    /// Inclusive frame range of the current shard, when running sharded.
    pub fn shard_range(&self) -> Option<(u64, u64)> {
        if self.shard.is_empty() {
            return None;
        }
        let start = self.param_i64("shard_start", 0);
        let end = self.param_i64("shard_end", 0);
        if start > 0 && end >= start {
            Some((start as u64, end as u64))
        } else {
            None
        }
    }

    /// Display filter fragment restricting queries to this shard's frames.
    pub fn shard_display_filter(&self) -> Option<String> {
        self.shard_range()
            .map(|(start, end)| format!("frame.number >= {start} && frame.number <= {end}"))
    }

    /// Combine a handler display filter with the shard frame-range filter.
    pub fn scoped_display_filter(&self, display_filter: &str) -> String {
        let base = display_filter.trim();
        match self.shard_display_filter() {
            Some(bound) if base.is_empty() => bound,
            Some(bound) => format!("({base}) && {bound}"),
            None => base.to_string(),
        }
    }

    /// Translate a shard-local frame number back to the whole capture.
    pub fn original_frame(&self, frame: &str) -> String {
        if self.frame_offset == 0 {
            return frame.to_string();
        }
        let text = frame.trim();
        if !text.is_empty() && text.chars().all(|ch| ch.is_ascii_digit()) {
            if let Ok(number) = text.parse::<u64>() {
                return (number + self.frame_offset).to_string();
            }
        }
        frame.to_string()
    }

    /// Record one structured result for the WebUI table and reports.
    ///
    /// ``kind="flag"`` summaries are canonicalised: only the ``flag`` prefix
    /// is lowercased, the original is kept in ``extra["raw_flag"]``.
    pub fn add_finding(
        &mut self,
        kind: &str,
        summary: &str,
        frame: &str,
        detail: &str,
        level: &str,
        extra: Option<BTreeMap<String, String>>,
    ) -> Option<Finding> {
        if self.findings.len() + self.findings_base >= MAX_FINDINGS {
            if !self.findings_capped {
                self.findings_capped = true;
                self.report(
                    &format!("结构化结果达到上限 {MAX_FINDINGS} 条，后续发现不再记录"),
                    "warn",
                );
            }
            return None;
        }
        let mut summary = summary.to_string();
        let mut detail = detail.to_string();
        let mut extra = extra;
        if kind == "flag" {
            let raw = summary.trim().to_string();
            let canonical = canonical_flag(&raw);
            if canonical != raw {
                let map = extra.get_or_insert_with(BTreeMap::new);
                map.entry("raw_flag".to_string()).or_insert_with(|| raw.clone());
                let note = format!("（原文匹配 {raw}，如平台区分大小写请按原文提交）");
                detail = if detail.is_empty() {
                    note
                } else {
                    format!("{detail}{note}")
                };
            }
            summary = canonical;
        }
        let original = self.original_frame(frame);
        let item = findings::make(
            kind, &summary, &original, &detail, level, "", "", "", extra,
        );
        self.findings.push(item.clone());
        Some(item)
    }

    pub fn set_progress(&self, value: i32) {
        if let Some(progress) = &self.progress {
            progress(value.clamp(0, 100));
        }
    }

    pub fn check_cancel(&self) -> Result<(), CancelledError> {
        if self.cancel.is_set() {
            Err(CancelledError::new())
        } else {
            Ok(())
        }
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.is_set()
    }

    /// Save an artifact into the job output directory.
    pub fn write_output(&mut self, name: &str, data: &[u8]) -> std::io::Result<PathBuf> {
        fs::create_dir_all(&self.output_dir)?;
        let mut final_name = name.to_string();
        if !self.shard.is_empty() {
            let safe: String = name
                .chars()
                .map(|ch| {
                    if ch.is_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                        ch
                    } else {
                        '_'
                    }
                })
                .take(120)
                .collect();
            final_name = format!("shard_{}_{}", self.shard, safe);
        }
        let path = self.output_dir.join(final_name);
        fs::write(&path, data)?;
        self.report(&format!("结果已保存: {}", path.display()), "info");
        Ok(path)
    }

    pub fn write_output_text(&mut self, name: &str, text: &str) -> std::io::Result<PathBuf> {
        self.write_output(name, text.as_bytes())
    }

    pub fn take_findings(&mut self) -> Vec<Finding> {
        std::mem::take(&mut self.findings)
    }

    /// Seed the shared findings budget without copying prior finding records.
    pub fn set_findings_base(&mut self, base: usize) {
        self.findings_base = base;
    }

    pub fn findings_capped(&self) -> bool {
        self.findings_capped
    }

    // -- parameter helpers ------------------------------------------------
    pub fn param(&self, key: &str) -> Option<&Value> {
        self.params.get(key)
    }

    pub fn param_str(&self, key: &str) -> Option<String> {
        match self.params.get(key)? {
            Value::String(text) => Some(text.clone()),
            Value::Bool(flag) => Some(if *flag { "true" } else { "false" }.to_string()),
            Value::Number(number) => Some(number.to_string()),
            _ => None,
        }
    }

    pub fn param_bool(&self, key: &str, fallback: bool) -> bool {
        match self.params.get(key) {
            Some(Value::Bool(flag)) => *flag,
            Some(Value::String(text)) => {
                matches!(text.trim().to_lowercase().as_str(), "1" | "true" | "yes" | "on")
            }
            Some(Value::Number(number)) => number.as_i64().map(|n| n != 0).unwrap_or(fallback),
            _ => fallback,
        }
    }

    pub fn param_i64(&self, key: &str, fallback: i64) -> i64 {
        match self.params.get(key) {
            Some(Value::Number(number)) => number
                .as_i64()
                .or_else(|| number.as_f64().map(|f| f as i64))
                .unwrap_or(fallback),
            Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(fallback),
            _ => fallback,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logger::JobLog;
    use serde_json::json;

    fn context(dir: &std::path::Path) -> FeatureContext {
        let config = Arc::new(Config::new(Some(dir.join("config.ini"))));
        let log = Arc::new(JobLog::new("test", 100));
        FeatureContext::new(
            config,
            log,
            None,
            String::new(),
            Map::new(),
            None,
            CancelToken::new(),
            dir.to_path_buf(),
            "pcap".into(),
        )
    }

    #[test]
    fn add_finding_canonicalises_flags() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = context(dir.path());
        let item = ctx
            .add_finding("flag", "FLAG{abc}", "3", "detail", "good", None)
            .unwrap();
        assert_eq!(item.summary, "flag{abc}");
        assert_eq!(item.frame, "3");
        assert_eq!(item.extra.as_ref().unwrap().get("raw_flag").unwrap(), "FLAG{abc}");
        assert!(item.detail.contains("原文匹配 FLAG{abc}"));
        let plain = ctx
            .add_finding("other", "hit", "1", "d", "good", None)
            .unwrap();
        assert_eq!(plain.summary, "hit");
    }

    #[test]
    fn frame_offset_and_shard_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = context(dir.path());
        ctx.frame_offset = 100;
        ctx.shard = "1of2".into();
        assert_eq!(ctx.original_frame("5"), "105");
        assert_eq!(ctx.original_frame("x"), "x");
        let item = ctx.add_finding("other", "s", "5", "", "info", None).unwrap();
        assert_eq!(item.frame, "105");
        let path = ctx.write_output("a b/c?.txt", b"data").unwrap();
        assert_eq!(path.file_name().unwrap().to_string_lossy(), "shard_1of2_a_b_c_.txt");
        assert_eq!(fs::read(&path).unwrap(), b"data");
    }

    #[test]
    fn shard_range_scopes_display_filter() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = context(dir.path());
        assert_eq!(ctx.shard_range(), None);
        assert_eq!(ctx.scoped_display_filter("http"), "http");
        ctx.shard = "2of4".into();
        ctx.params.insert("shard_start".into(), json!(10));
        ctx.params.insert("shard_end".into(), json!(18));
        assert_eq!(ctx.shard_range(), Some((10, 18)));
        assert_eq!(
            ctx.shard_display_filter().as_deref(),
            Some("frame.number >= 10 && frame.number <= 18")
        );
        assert_eq!(
            ctx.scoped_display_filter(""),
            "frame.number >= 10 && frame.number <= 18"
        );
        assert_eq!(
            ctx.scoped_display_filter("http"),
            "(http) && frame.number >= 10 && frame.number <= 18"
        );
    }

    #[test]
    fn cancel_token_and_params() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = context(dir.path());
        ctx.params.insert("n".into(), json!(42));
        ctx.params.insert("flag".into(), json!("yes"));
        ctx.params.insert("text".into(), json!("hello"));
        assert_eq!(ctx.param_i64("n", 0), 42);
        assert!(ctx.param_bool("flag", false));
        assert_eq!(ctx.param_str("text").unwrap(), "hello");
        assert!(!ctx.cancelled());
        assert!(ctx.check_cancel().is_ok());
        ctx.cancel.set();
        assert!(ctx.cancelled());
        assert!(ctx.check_cancel().is_err());
    }
}
