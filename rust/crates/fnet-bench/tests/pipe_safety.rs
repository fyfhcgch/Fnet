//! Regression tests for fnet-bench stdout/stderr output and its JSON contract.

use std::path::PathBuf;
use std::process::{Command, Stdio};

fn bench_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fnet-bench")
}

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../tests/data/http_ntlm.pcap")
}

#[test]
fn json_output_contract_is_unchanged() {
    let capture = fixture();
    let capture_arg = capture.to_string_lossy().to_string();
    let output = Command::new(bench_bin())
        .args([&capture_arg, "--iterations", "1", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("fnet-bench runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr={stderr}");
    assert!(stdout.ends_with('\n'), "stdout={stdout}");
    let payload: serde_json::Value =
        serde_json::from_str(&stdout).expect("bench --json emits pure JSON");
    assert_eq!(payload["mode"], "read");
    assert_eq!(payload["capture"], capture_arg);
    assert_eq!(payload["iterations"], 1);
    assert!(payload["packets"].as_u64().unwrap_or(0) > 0);
    for key in [
        "bytes",
        "read_ms",
        "decode_ms",
        "decoded_packets",
        "dns_packets",
        "http_messages",
    ] {
        assert!(payload.get(key).is_some(), "missing key {key}: {payload}");
    }
}

#[test]
fn help_and_error_paths_stay_on_expected_streams() {
    let help = Command::new(bench_bin())
        .arg("--help")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("fnet-bench runs");
    assert!(help.status.success());
    assert!(
        String::from_utf8_lossy(&help.stdout).contains("用法: fnet-bench"),
        "stdout={}",
        String::from_utf8_lossy(&help.stdout)
    );

    let missing = Command::new(bench_bin())
        .arg("/tmp/fnet-bench-does-not-exist.pcap")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("fnet-bench runs");
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("输入文件不存在"),
        "stderr={}",
        String::from_utf8_lossy(&missing.stderr)
    );

    let capture = fixture();
    let capture_arg = capture.to_string_lossy().to_string();
    let unknown = Command::new(bench_bin())
        .args([&capture_arg, "--mode", "bogus"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("fnet-bench runs");
    assert_eq!(unknown.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&unknown.stderr).contains("未知模式"),
        "stderr={}",
        String::from_utf8_lossy(&unknown.stderr)
    );
}

#[cfg(unix)]
#[test]
fn output_survives_closed_stdout_pipe() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let capture = fixture();
    let capture_arg = capture.to_string_lossy().to_string();
    for args in [
        vec![capture_arg.clone(), "--iterations".into(), "1".into(), "--json".into()],
        vec![capture_arg.clone(), "--iterations".into(), "1".into()],
        vec!["--help".into()],
    ] {
        let (reader, writer) = UnixStream::pair().expect("unix socket pair");
        drop(reader);
        let stdout: OwnedFd = writer.into();
        let output = Command::new(bench_bin())
            .args(&args)
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::piped())
            .output()
            .expect("fnet-bench runs");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("panicked"), "{args:?} panicked: {stderr}");
        assert_eq!(
            output.status.code(),
            Some(0),
            "{args:?} should exit cleanly on closed stdout: {:?} (stderr: {stderr})",
            output.status
        );
    }
}
