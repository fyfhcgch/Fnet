//! Thread-safe application logger with in-memory history for the WebUI.
//!
//! Mirrors the parts of ``fnet/logger.py`` the core job pipeline needs:
//! level tags, ``LogRecord.line()`` formatting and a bounded per-job buffer.

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Local;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const LEVEL_TAGS: &[(&str, &str)] = &[
    ("debug", "[DEBUG]"),
    ("info", "[*]"),
    ("good", "[+]"),
    ("warn", "[!]"),
    ("error", "[-]"),
];

pub fn level_tag(level: &str) -> &'static str {
    LEVEL_TAGS
        .iter()
        .find(|(name, _)| *name == level)
        .map(|(_, tag)| *tag)
        .unwrap_or("[*]")
}

pub fn valid_level(level: &str) -> bool {
    LEVEL_TAGS.iter().any(|(name, _)| *name == level)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogRecord {
    pub seq: u64,
    pub time: String,
    pub level: String,
    pub text: String,
    pub tag: String,
}

impl LogRecord {
    pub fn new(seq: u64, time: String, level: String, text: String) -> Self {
        let tag = level_tag(&level).to_string();
        LogRecord {
            seq,
            time,
            level,
            text,
            tag,
        }
    }

    pub fn line(&self) -> String {
        format!("{} {} {}", self.time, self.tag, self.text)
    }

    pub fn as_dict(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("seq".into(), json!(self.seq));
        map.insert("time".into(), Value::String(self.time.clone()));
        map.insert("level".into(), Value::String(self.level.clone()));
        map.insert("tag".into(), Value::String(self.tag.clone()));
        map.insert("text".into(), Value::String(self.text.clone()));
        Value::Object(map)
    }
}

/// Any sink a handler or the tshark runner can write log lines to.
pub trait LogSink: Send + Sync {
    fn log(&self, text: &str, level: &str);
    fn debug(&self, text: &str) {
        self.log(text, "debug");
    }
    fn info(&self, text: &str) {
        self.log(text, "info");
    }
    fn good(&self, text: &str) {
        self.log(text, "good");
    }
    fn warn(&self, text: &str) {
        self.log(text, "warn");
    }
    fn error(&self, text: &str) {
        self.log(text, "error");
    }
}

struct JobLogInner {
    seq: u64,
    records: VecDeque<LogRecord>,
    keep: usize,
}

/// Bounded in-memory log buffer for one job (with optional file mirror and
/// live listener for the CLI/WebUI).
pub struct JobLog {
    prefix: String,
    inner: Mutex<JobLogInner>,
    file: Mutex<Option<PathBuf>>,
    echo: Mutex<bool>,
    listener: Mutex<Option<Arc<dyn Fn(&LogRecord) + Send + Sync>>>,
}

impl JobLog {
    pub fn new(prefix: impl Into<String>, keep: usize) -> Self {
        JobLog {
            prefix: prefix.into(),
            inner: Mutex::new(JobLogInner {
                seq: 0,
                records: VecDeque::new(),
                keep: keep.max(1),
            }),
            file: Mutex::new(None),
            echo: Mutex::new(false),
            listener: Mutex::new(None),
        }
    }

    pub fn with_file(self, path: PathBuf) -> Self {
        *self.file.lock() = Some(path);
        self
    }

    pub fn with_echo(self, echo: bool) -> Self {
        *self.echo.lock() = echo;
        self
    }

    pub fn set_listener(&self, listener: Arc<dyn Fn(&LogRecord) + Send + Sync>) {
        *self.listener.lock() = Some(listener);
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn last_seq(&self) -> u64 {
        self.inner.lock().seq
    }

    pub fn records_since(&self, cursor: u64, limit: Option<usize>) -> Vec<LogRecord> {
        let inner = self.inner.lock();
        let target = cursor.saturating_add(1);
        let start = match inner.records.binary_search_by(|record| record.seq.cmp(&target)) {
            Ok(index) => index,
            Err(index) => index,
        };
        let take = limit.unwrap_or(usize::MAX);
        inner
            .records
            .iter()
            .skip(start)
            .take(take)
            .cloned()
            .collect()
    }

    /// Visit records after ``cursor`` as borrowed references while holding
    /// the buffer lock, avoiding clones of every log line for JSON polling.
    pub fn with_records_since<R>(
        &self,
        cursor: u64,
        limit: Option<usize>,
        f: impl FnOnce(&[&LogRecord]) -> R,
    ) -> R {
        let inner = self.inner.lock();
        let target = cursor.saturating_add(1);
        let start = match inner.records.binary_search_by(|record| record.seq.cmp(&target)) {
            Ok(index) => index,
            Err(index) => index,
        };
        let take = limit.unwrap_or(usize::MAX);
        let refs: Vec<&LogRecord> = inner.records.iter().skip(start).take(take).collect();
        f(&refs)
    }

    pub fn records(&self) -> Vec<LogRecord> {
        self.inner.lock().records.iter().cloned().collect()
    }

    pub fn tail(&self, limit: usize) -> Vec<LogRecord> {
        let inner = self.inner.lock();
        let skip = inner.records.len().saturating_sub(limit);
        inner.records.iter().skip(skip).cloned().collect()
    }

    pub fn clear(&self) {
        self.inner.lock().records.clear();
    }

    fn push(&self, text: &str, level: &str) -> LogRecord {
        self.push_with_echo(text, level, |line| crate::output::stdout_line(line))
    }

    fn push_with_echo(
        &self,
        text: &str,
        level: &str,
        mut echo: impl FnMut(&str) -> crate::output::WriteOutcome,
    ) -> LogRecord {
        let level = if valid_level(level) { level } else { "info" };
        let stamp = Local::now().format("%H:%M:%S").to_string();
        let record = {
            let mut inner = self.inner.lock();
            inner.seq += 1;
            let record = LogRecord::new(inner.seq, stamp, level.to_string(), text.to_string());
            inner.records.push_back(record.clone());
            while inner.records.len() > inner.keep {
                inner.records.pop_front();
            }
            record
        };
        if let Some(path) = self.file.lock().clone() {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(mut handle) = OpenOptions::new().create(true).append(true).open(&path) {
                let _ = writeln!(handle, "{}", record.line());
            }
        }
        if *self.echo.lock() {
            let _ = echo(&record.line());
        }
        let listener = self.listener.lock().clone();
        if let Some(listener) = listener {
            listener(&record);
        }
        record
    }
}

impl LogSink for JobLog {
    fn log(&self, text: &str, level: &str) {
        let _ = self.push(text, level);
    }
}

/// A sink that discards everything (useful in tests).
pub struct NullLog;

impl LogSink for NullLog {
    fn log(&self, _text: &str, _level: &str) {}
}

/// Simple global logger mirroring ``fnet/logger.py:Logger``.
pub struct FileLogger {
    path: PathBuf,
    echo: bool,
    lock: Mutex<()>,
}

impl FileLogger {
    pub fn new(path: PathBuf, echo: bool) -> Self {
        FileLogger {
            path,
            echo,
            lock: Mutex::new(()),
        }
    }

    pub fn default_logger() -> Self {
        Self::new(crate::paths::log_dir().join("fnet.log"), false)
    }

    fn log_with_echo(
        &self,
        text: &str,
        level: &str,
        mut echo: impl FnMut(&str) -> crate::output::WriteOutcome,
    ) {
        let level = if valid_level(level) { level } else { "info" };
        let stamp = Local::now().format("%H:%M:%S").to_string();
        let line = format!("{} {} {}", stamp, level_tag(level), text);
        let _guard = self.lock.lock();
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut handle) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(handle, "{}", line);
        }
        if self.echo {
            let _ = echo(&line);
        }
    }
}

impl LogSink for FileLogger {
    fn log(&self, text: &str, level: &str) {
        self.log_with_echo(text, level, |line| crate::output::stdout_line(line));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_match_python() {
        assert_eq!(level_tag("debug"), "[DEBUG]");
        assert_eq!(level_tag("info"), "[*]");
        assert_eq!(level_tag("good"), "[+]");
        assert_eq!(level_tag("warn"), "[!]");
        assert_eq!(level_tag("error"), "[-]");
        assert_eq!(level_tag("bogus"), "[*]");
    }

    #[test]
    fn job_log_tracks_sequence_and_cursor() {
        let log = JobLog::new("abc123", 3);
        log.info("one");
        log.warn("two");
        log.error("three");
        log.good("four");
        assert_eq!(log.last_seq(), 4);
        let all = log.records();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].text, "two");
        let since = log.records_since(2, None);
        assert_eq!(since.len(), 2);
        assert_eq!(since[0].seq, 3);
        assert_eq!(since[0].line(), format!("{} [-] three", since[0].time));
        assert_eq!(log.tail(1)[0].text, "four");
    }

    #[test]
    fn record_as_dict_matches_python_keys() {
        let record = LogRecord::new(1, "12:00:00".into(), "good".into(), "ok".into());
        let dict = record.as_dict();
        assert_eq!(dict["seq"], 1);
        assert_eq!(dict["tag"], "[+]");
        assert_eq!(dict["level"], "good");
        assert_eq!(dict["text"], "ok");
        assert_eq!(dict["time"], "12:00:00");
    }
    #[test]
    fn records_since_uses_cursor_and_limit() {
        let log = JobLog::new("abc123", 10);
        for index in 0..6 {
            log.info(&format!("line {index}"));
        }
        let all = log.records_since(0, None);
        assert_eq!(all.len(), 6);
        assert_eq!(all[0].seq, 1);
        let after = log.records_since(3, None);
        assert_eq!(after.len(), 3);
        assert_eq!(after[0].seq, 4);
        assert_eq!(after[0].text, "line 3");
        let limited = log.records_since(2, Some(2));
        assert_eq!(limited.len(), 2);
        assert_eq!(limited[0].seq, 3);
        assert!(log.records_since(6, None).is_empty());
        assert!(log.records_since(u64::MAX, None).is_empty());
    }

    struct BrokenPipeWriter;

    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn job_log_echo_writes_record_line() {
        let log = JobLog::new("abc123", 10).with_echo(true);
        let mut echoed = Vec::new();
        let record = log.push_with_echo("hello", "info", |line| {
            crate::output::write_line(&mut echoed, line)
        });
        let expected = format!("{}\n", record.line());
        assert_eq!(String::from_utf8(echoed).unwrap(), expected);
        assert!(expected.ends_with(" [*] hello\n"), "{expected}");
        assert_eq!(log.records()[0].line(), record.line());
    }

    #[test]
    fn job_log_echo_ignores_broken_pipe_and_keeps_logging() {
        let log = JobLog::new("abc123", 10).with_echo(true);
        let first = log.push_with_echo("first", "warn", |line| {
            crate::output::write_line(BrokenPipeWriter, line)
        });
        assert_eq!(first.seq, 1);
        assert_eq!(first.text, "first");
        let second = log.push_with_echo("second", "error", |line| {
            crate::output::write_line(BrokenPipeWriter, line)
        });
        assert_eq!(second.seq, 2);
        assert_eq!(log.records().len(), 2);
        assert_eq!(log.last_seq(), 2);
    }

    #[test]
    fn job_log_without_echo_skips_writer() {
        let log = JobLog::new("abc123", 10);
        let mut echoed = Vec::new();
        let record = log.push_with_echo("quiet", "info", |line| {
            crate::output::write_line(&mut echoed, line)
        });
        assert!(echoed.is_empty());
        assert_eq!(record.text, "quiet");
        assert_eq!(log.records().len(), 1);
    }

    #[test]
    fn file_logger_echo_matches_file_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnet.log");
        let logger = FileLogger::new(path.clone(), true);
        let mut echoed = Vec::new();
        logger.log_with_echo("file line", "good", |line| {
            crate::output::write_line(&mut echoed, line)
        });
        let echoed_text = String::from_utf8(echoed).unwrap();
        let file_text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(echoed_text, file_text);
        let line = echoed_text.trim_end_matches('\n');
        assert!(line.ends_with(" [+] file line"), "{line}");
        let stamp = line.split(' ').next().unwrap();
        assert_eq!(stamp.len(), 8, "{line}");
        assert!(
            stamp
                .chars()
                .enumerate()
                .all(|(i, c)| if i == 2 || i == 5 { c == ':' } else { c.is_ascii_digit() }),
            "{line}"
        );
    }

    #[test]
    fn file_logger_echo_ignores_broken_pipe_and_still_writes_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnet.log");
        let logger = FileLogger::new(path.clone(), true);
        logger.log_with_echo("first", "info", |line| {
            crate::output::write_line(BrokenPipeWriter, line)
        });
        logger.log_with_echo("second", "error", |line| {
            crate::output::write_line(BrokenPipeWriter, line)
        });
        let file_text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(file_text.lines().count(), 2, "{file_text}");
        assert!(file_text.contains(" [*] first\n"), "{file_text}");
        assert!(file_text.contains(" [-] second\n"), "{file_text}");
    }

    #[cfg(unix)]
    #[test]
    fn job_log_echo_survives_real_closed_stream() {
        use std::os::unix::net::UnixStream;

        let (reader, writer) = UnixStream::pair().expect("unix socket pair");
        drop(reader);
        assert_eq!(
            crate::output::write_line(&writer, "probe"),
            crate::output::WriteOutcome::BrokenPipe
        );
        let log = JobLog::new("abc123", 10).with_echo(true);
        let record = log.push_with_echo("closed", "info", |line| {
            crate::output::write_line(&writer, line)
        });
        assert_eq!(record.seq, 1);
        assert_eq!(record.text, "closed");
        assert_eq!(log.records().len(), 1);
    }
}
