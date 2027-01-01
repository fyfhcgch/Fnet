//! Regression tests for fnet-core echo output paths.
//!
//! The parent test spawns the same test binary in a child mode so the real
//! stdout/stderr echo paths are exercised without closing the harness streams
//! of the main test process. Writer-level failures (BrokenPipe and other I/O
//! errors) are covered by the unit tests in `src/output.rs` and `src/logger.rs`.

use std::process::{Command, Stdio};

const CHILD_ENV: &str = "FNET_CORE_PIPE_SAFETY_CHILD";

fn child(test_name: &str, mode: &str) -> Command {
    let exe = std::env::current_exe().expect("current test binary");
    let mut command = Command::new(exe);
    command.args(["--exact", test_name, "--nocapture"]);
    command.env(CHILD_ENV, mode);
    command
}

fn child_mode() -> Option<String> {
    std::env::var(CHILD_ENV).ok()
}

fn assert_log_echo_line(stdout: &str, message: &str, expected_tag: &str) {
    let lines: Vec<&str> = stdout
        .lines()
        .filter(|line| line.ends_with(message))
        .collect();
    assert_eq!(lines.len(), 1, "expected one echo line in stdout:\n{stdout}");
    let line = lines[0];
    assert!(line.len() >= 8, "line too short: {line:?}");
    let (stamp, rest) = line.split_at(8);
    assert!(
        stamp
            .chars()
            .enumerate()
            .all(|(i, c)| if i == 2 || i == 5 { c == ':' } else { c.is_ascii_digit() }),
        "unexpected timestamp in {line:?}"
    );
    assert_eq!(rest, format!(" {expected_tag} {message}"));
}

#[test]
fn job_log_echo_text_unchanged() {
    if child_mode().as_deref() == Some("job_log_echo") {
        use fnet_core::logger::{JobLog, LogSink};
        let log = JobLog::new("abc123", 10).with_echo(true);
        log.info("echo-text-check");
        return;
    }
    let output = child("job_log_echo_text_unchanged", "job_log_echo")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("child test runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "child failed: {stderr}");
    assert!(!stderr.contains("panicked"), "unexpected panic: {stderr}");
    assert_log_echo_line(&stdout, "echo-text-check", "[*]");
}

#[test]
fn file_logger_echo_text_unchanged() {
    if child_mode().as_deref() == Some("file_logger_echo") {
        use fnet_core::logger::{FileLogger, LogSink};
        let path = std::path::PathBuf::from(
            std::env::var("FNET_CORE_PIPE_SAFETY_LOG").expect("log path env"),
        );
        let logger = FileLogger::new(path, true);
        logger.good("file-echo-check");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("fnet.log");
    let output = child("file_logger_echo_text_unchanged", "file_logger_echo")
        .env("FNET_CORE_PIPE_SAFETY_LOG", &log_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("child test runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "child failed: {stderr}");
    assert!(!stderr.contains("panicked"), "unexpected panic: {stderr}");
    assert_log_echo_line(&stdout, "file-echo-check", "[+]");
    let echoed = stdout
        .lines()
        .find(|line| line.ends_with("file-echo-check"))
        .unwrap();
    let file_text = std::fs::read_to_string(&log_path).unwrap();
    assert_eq!(file_text, format!("{echoed}\n"));
}

#[cfg(unix)]
#[test]
fn tshark_echo_text_unchanged() {
    if child_mode().as_deref() == Some("tshark_echo") {
        let cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf tool-out".to_string(),
        ];
        let (code, out) = fnet_core::tshark::run(&cmd, 10, None, None, true, None);
        println!("CHILD_RESULT code={code} out={out}");
        return;
    }
    let output = child("tshark_echo_text_unchanged", "tshark_echo")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("child test runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "child failed: {stderr}");
    assert!(
        stdout.contains("CHILD_RESULT code=0 out=tool-out"),
        "stdout={stdout}"
    );
    assert!(
        stderr
            .lines()
            .any(|line| line == "执行: /bin/sh -c printf tool-out"),
        "stderr={stderr}"
    );
}

#[cfg(unix)]
#[test]
fn tshark_echo_survives_closed_stderr() {
    if child_mode().as_deref() == Some("tshark_echo_closed_stderr") {
        let cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf still-runs".to_string(),
        ];
        let (code, out) = fnet_core::tshark::run(&cmd, 10, None, None, true, None);
        println!("CHILD_RESULT code={code} out={out}");
        return;
    }
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let (reader, writer) = UnixStream::pair().expect("unix socket pair");
    drop(reader);
    let stderr: OwnedFd = writer.into();
    let output = child("tshark_echo_survives_closed_stderr", "tshark_echo_closed_stderr")
        .stdout(Stdio::piped())
        .stderr(Stdio::from(stderr))
        .output()
        .expect("child test runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "child exited with {:?}: stdout={stdout}",
        output.status
    );
    assert!(
        stdout.contains("CHILD_RESULT code=0 out=still-runs"),
        "stdout={stdout}"
    );
}
