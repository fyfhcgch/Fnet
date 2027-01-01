//! Pipe-safe stdout/stderr helpers for fnet-core and its binaries.
//!
//! `println!`/`eprintln!` panic when the target stream is closed
//! (`BrokenPipe`), which can abort logger echo output or tool invocation logs
//! when the reader goes away. These helpers report the outcome instead of
//! panicking so callers can keep doing their real work.

use std::fmt;
use std::io::{self, Write};

/// Outcome of a best-effort newline-terminated write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    /// The line was written and flushed.
    Ok,
    /// The reader closed the pipe; callers should stop writing quietly.
    BrokenPipe,
    /// Any other I/O error; callers may log or ignore without panicking.
    Failed,
}

impl WriteOutcome {
    pub fn is_ok(self) -> bool {
        matches!(self, WriteOutcome::Ok)
    }
}

/// Write `text` followed by a newline and flush, never panicking.
pub fn write_line(mut writer: impl Write, text: &str) -> WriteOutcome {
    let result = writer
        .write_all(text.as_bytes())
        .and_then(|()| writer.write_all(b"\n"))
        .and_then(|()| writer.flush());
    match result {
        Ok(()) => WriteOutcome::Ok,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => WriteOutcome::BrokenPipe,
        Err(_) => WriteOutcome::Failed,
    }
}

/// Best-effort line to stdout. Never panics.
pub fn stdout_line(text: &str) -> WriteOutcome {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    write_line(&mut handle, text)
}

/// Best-effort line to stderr (diagnostics). Never panics.
pub fn stderr_line(text: &str) -> WriteOutcome {
    let stderr = io::stderr();
    let mut handle = stderr.lock();
    write_line(&mut handle, text)
}

/// Format and write a line to stdout, ignoring any failure.
pub fn log_stdout(args: fmt::Arguments<'_>) {
    let _ = stdout_line(&args.to_string());
}

/// Format and write a diagnostic line to stderr, ignoring any failure.
pub fn log_stderr(args: fmt::Arguments<'_>) {
    let _ = stderr_line(&args.to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TrackingWriter {
        data: Vec<u8>,
        flushes: usize,
    }

    impl Write for TrackingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.data.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    struct BrokenPipeWriter;

    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct BrokenPipeOnFlushWriter {
        data: Vec<u8>,
    }

    impl Write for BrokenPipeOnFlushWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.data.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
        }
    }

    struct OtherErrorWriter;

    impl Write for OtherErrorWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_line_writes_text_newline_and_flushes() {
        let mut writer = TrackingWriter {
            data: Vec::new(),
            flushes: 0,
        };
        assert_eq!(
            write_line(&mut writer, "Fnet 输出测试"),
            WriteOutcome::Ok
        );
        assert_eq!(String::from_utf8(writer.data).unwrap(), "Fnet 输出测试\n");
        assert_eq!(writer.flushes, 1);
    }

    #[test]
    fn write_line_preserves_multiline_text() {
        let mut writer = Vec::new();
        assert_eq!(write_line(&mut writer, "line one\nline two"), WriteOutcome::Ok);
        assert_eq!(writer, b"line one\nline two\n");
    }

    #[test]
    fn write_line_classifies_broken_pipe_without_panicking() {
        assert_eq!(write_line(BrokenPipeWriter, "hello"), WriteOutcome::BrokenPipe);
        let mut flush_writer = BrokenPipeOnFlushWriter { data: Vec::new() };
        assert_eq!(
            write_line(&mut flush_writer, "hello"),
            WriteOutcome::BrokenPipe
        );
        assert_eq!(flush_writer.data, b"hello\n");
        assert!(!write_line(BrokenPipeWriter, "hello").is_ok());
    }

    #[test]
    fn write_line_reports_other_io_errors_without_panicking() {
        assert_eq!(write_line(OtherErrorWriter, "hello"), WriteOutcome::Failed);
        assert!(!write_line(OtherErrorWriter, "hello").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn write_line_detects_real_closed_stream() {
        use std::os::unix::net::UnixStream;

        let (reader, writer) = UnixStream::pair().expect("unix socket pair");
        drop(reader);
        assert_eq!(write_line(writer, "hello"), WriteOutcome::BrokenPipe);
    }
}
