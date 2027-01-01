//! Smoke tests for the CLI entry points used by CI and release packaging.

use std::process::Command;

#[test]
fn version_matches_workspace_package_version() {
    let output = Command::new(env!("CARGO_BIN_EXE_fnet"))
        .arg("--version")
        .output()
        .expect("fnet --version runs");
    assert!(output.status.success(), "fnet --version failed");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!("Fnet {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn list_features_works_without_tshark() {
    let output = Command::new(env!("CARGO_BIN_EXE_fnet"))
        .arg("--list-features")
        .output()
        .expect("fnet --list-features runs");
    assert!(output.status.success(), "fnet --list-features failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("checkBox_10"));
    assert!(stdout.contains("checkBox_67"));
    assert!(stdout.contains("* = 默认勾选"));
}
