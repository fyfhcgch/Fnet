//! CLI contract tests for introspection flags, headless analysis, rule
//! imports, parameter parsing, error paths, resume/compare and MCP stdio.
//!
//! Every invocation isolates its state with a temporary `FNET_HOME` so the
//! user's real config/cache/logs are never touched.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
}

fn fnet(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fnet"))
        .current_dir(repo_root())
        .env("FNET_HOME", home)
        .env_remove("FNET_ASSETS")
        .args(args)
        .output()
        .expect("fnet binary runs")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

fn parse_json_stdout(output: &Output) -> Value {
    let text = stdout_text(output);
    serde_json::from_str(&text).unwrap_or_else(|err| {
        panic!(
            "stdout is not pure JSON ({err}): {text}\nstderr: {}",
            stderr_text(output)
        )
    })
}

fn analyze_log_job(home: &Path, log: &Path, features: &str) -> String {
    let log_arg = log.to_string_lossy().to_string();
    let output = fnet(
        home,
        &["-C", &log_arg, "--features", features, "--json"],
    );
    assert!(output.status.success(), "{}", stderr_text(&output));
    parse_json_stdout(&output)["job"]["id"]
        .as_str()
        .expect("job id")
        .to_string()
}

fn normalize_compare_html_timestamp(html: &str) -> String {
    let Some(start) = html.find("生成时间：") else {
        return html.to_string();
    };
    let after = start + "生成时间：".len();
    let Some(end) = html[after..].find("</div>") else {
        return html.to_string();
    };
    format!("{}<TIME>{}", &html[..after], &html[after + end..])
}

fn normalize_compare_markdown_timestamp(markdown: &str) -> String {
    let mut out = String::new();
    for line in markdown.split_inclusive('\n') {
        if line.starts_with("- 生成时间：") {
            out.push_str("- 生成时间：<TIME>\n");
        } else {
            out.push_str(line);
        }
    }
    out
}

fn tshark_available() -> bool {
    Command::new("tshark")
        .arg("-v")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

fn tshark_major() -> u32 {
    Command::new("tshark")
        .arg("-v")
        .output()
        .ok()
        .and_then(|output| {
            let text = String::from_utf8_lossy(&output.stdout);
            let first = text.lines().next().unwrap_or("").to_string();
            let pos = first.find("(Wireshark)")?;
            first[pos + "(Wireshark)".len()..]
                .trim()
                .split(|ch: char| !ch.is_ascii_digit())
                .next()
                .and_then(|digits| digits.parse::<u32>().ok())
        })
        .unwrap_or(0)
}

fn wait_job_file(home: &Path, job_id: &str) -> Value {
    let path = home.join("cache").join("jobs").join(job_id).join("job.json");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(data) = serde_json::from_str::<Value>(&text) {
                let status = data["status"].as_str().unwrap_or("");
                if matches!(status, "done" | "error" | "cancelled" | "paused") {
                    return data;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "job.json for {job_id} did not reach a terminal state"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

// ---------------------------------------------------------------------------
// Introspection flags
// ---------------------------------------------------------------------------

#[test]
fn version_list_features_list_tools_doctor_and_clean_cache() {
    let home = tempfile::tempdir().unwrap();
    let home_path = home.path();

    let output = fnet(home_path, &["--version"]);
    assert!(output.status.success(), "{}", stderr_text(&output));
    assert_eq!(
        stdout_text(&output).trim(),
        format!("Fnet {}", fnet_core::VERSION)
    );
    assert!(stderr_text(&output).is_empty());

    let output = fnet(home_path, &["--list-features"]);
    assert!(output.status.success(), "{}", stderr_text(&output));
    let text = stdout_text(&output);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with('[') && line.ends_with(']'))
            .count(),
        14,
        "expected 14 category headings:\n{text}"
    );
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.trim_start_matches([' ', '*']).starts_with("checkBox_"))
            .count(),
        57,
        "expected 57 feature rows:\n{text}"
    );
    assert!(text.contains("复选框") && text.contains("标题"));
    assert!(text.contains("[文本与关键字]"));
    assert!(text.contains("[日志分析]"));
    assert!(text.contains("*checkBox_10"));
    assert!(text.contains("checkBox_60"));
    assert!(text.contains("checkBox_61"));
    assert!(text.contains("checkBox_67"));
    assert!(text.contains("* = 默认勾选（抓包）；日志输入默认勾选 checkBox_61–checkBox_65"));

    let output = fnet(home_path, &["--list-tools"]);
    assert!(output.status.success(), "{}", stderr_text(&output));
    let tools = stdout_text(&output);
    assert!(tools.contains("配置文件:"));
    assert!(tools.contains("tshark"));
    assert!(tools.contains("hashcat"));
    if tshark_available() {
        assert!(tools.contains("✓"), "{tools}");
    } else {
        assert!(tools.contains("✗ 未找到"), "{tools}");
    }

    let output = fnet(home_path, &["--doctor"]);
    assert!(output.status.success(), "{}", stderr_text(&output));
    let doctor = stdout_text(&output);
    assert!(doctor.contains("配置文件:"));
    assert!(doctor.contains("Rust: "));
    assert!(doctor.contains(std::env::consts::OS));
    assert!(doctor.contains("tshark 版本:"));
    assert!(doctor.contains("java 版本:"));
    assert!(doctor.contains("hashcat 版本:"));
    assert!(doctor.contains("缺失工具:"));
    if tshark_available() {
        let line = doctor
            .lines()
            .find(|line| line.starts_with("tshark 版本:"))
            .unwrap_or("");
        assert!(!line.contains("未找到"), "{doctor}");
    }

    let cache_dir = home_path.join("cache").join("tshark");
    let output = fnet(home_path, &["--clean-cache"]);
    assert!(output.status.success(), "{}", stderr_text(&output));
    assert!(stdout_text(&output).contains("缓存目录为空"));

    std::fs::create_dir_all(&cache_dir).unwrap();
    std::fs::write(cache_dir.join("fresh.tsv"), b"a\tb\n").unwrap();
    let output = fnet(home_path, &["--clean-cache"]);
    assert!(output.status.success(), "{}", stderr_text(&output));
    let cleaned = stdout_text(&output);
    assert!(cleaned.contains("缓存目录:"), "{cleaned}");
    assert!(cleaned.contains("删除 0 个文件"), "{cleaned}");
    assert!(cleaned.contains("上限 512 MB / 14 天"), "{cleaned}");
}

#[test]
fn introspection_json_list_features_contract() {
    let home = tempfile::tempdir().unwrap();
    let output = fnet(home.path(), &["--list-features", "--json"]);
    assert!(output.status.success(), "{}", stderr_text(&output));
    assert!(
        stderr_text(&output).trim().is_empty(),
        "stderr should stay empty: {}",
        stderr_text(&output)
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["version"], fnet_core::VERSION);
    assert_eq!(payload["count"], 57);
    assert_eq!(payload["category_count"], 14);
    let features = payload["features"].as_array().expect("features array");
    let categories = payload["categories"].as_array().expect("categories array");
    let protocols = payload["protocols"].as_array().expect("protocols array");
    let extra_handlers = payload["extra_handlers"]
        .as_array()
        .expect("extra_handlers array");
    assert_eq!(features.len(), 57);
    assert_eq!(categories.len(), 14);
    assert_eq!(protocols.len(), 9);
    assert_eq!(extra_handlers.len(), 7);
    assert_eq!(payload["counts"]["features"], 57);
    assert_eq!(payload["counts"]["categories"], 14);
    assert_eq!(payload["counts"]["protocols"], 9);
    assert_eq!(payload["counts"]["extra_handlers"], 7);
    assert_eq!(payload["counts"]["handlers"], 73);

    let human = fnet(home.path(), &["--list-features"]);
    assert!(human.status.success(), "{}", stderr_text(&human));
    assert!(stderr_text(&human).trim().is_empty());
    let human_text = stdout_text(&human);
    assert_eq!(human_text.lines().count(), 91, "{human_text}");
    assert!(human_text.starts_with("复选框"));
    assert!(human_text.contains("* = 默认勾选（抓包）；日志输入默认勾选 checkBox_61–checkBox_65"));
    assert!(human_text.contains("[文本与关键字]"));
    assert!(human_text.contains("[日志分析]"));
    let human_categories: Vec<String> = human_text
        .lines()
        .filter(|line| line.starts_with('[') && line.ends_with(']'))
        .map(|line| line.trim_matches(|ch| ch == '[' || ch == ']').to_string())
        .collect();
    let json_categories: Vec<&str> = categories
        .iter()
        .map(|category| category["name"].as_str().expect("category name"))
        .collect();
    assert_eq!(human_categories, json_categories);
    let human_ids: Vec<String> = human_text
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim_start_matches([' ', '*']);
            if trimmed.starts_with("checkBox_") {
                trimmed.split_whitespace().next().map(str::to_string)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(human_ids.len(), 57);
    let json_ids: Vec<&str> = features
        .iter()
        .map(|feature| feature["id"].as_str().expect("feature id"))
        .collect();
    assert_eq!(json_ids, human_ids);
    assert_eq!(json_ids.first().copied(), Some("checkBox_10"));
    assert_eq!(json_ids.last().copied(), Some("checkBox_65"));

    let mut default_ids = Vec::new();
    for feature in features {
        let checkbox = feature["checkbox"].as_str().expect("checkbox");
        assert_eq!(feature["id"].as_str(), Some(checkbox));
        assert_eq!(feature["kind"], "checkbox");
        let registry_feature = fnet_core::registry::by_checkbox(checkbox)
            .unwrap_or_else(|| panic!("unknown checkbox {checkbox}"));
        let registry_category =
            fnet_core::registry::category(registry_feature.category).expect("category");
        for key in [
            "handler",
            "title",
            "title_en",
            "category",
            "category_name",
            "category_name_en",
            "description",
            "description_en",
            "default",
            "needs",
            "shardable",
        ] {
            assert!(feature.get(key).is_some(), "missing {key} in {feature}");
        }
        assert_eq!(
            feature["handler"].as_str(),
            Some(registry_feature.handler)
        );
        assert_eq!(feature["title"].as_str(), Some(registry_feature.title));
        let expected_title_en = if registry_feature.title_en.is_empty() {
            registry_feature.title
        } else {
            registry_feature.title_en
        };
        assert_eq!(feature["title_en"].as_str(), Some(expected_title_en));
        assert_eq!(
            feature["category"].as_str(),
            Some(registry_feature.category)
        );
        assert_eq!(
            feature["category_name"].as_str(),
            Some(registry_category.name)
        );
        assert_eq!(
            feature["category_name_en"].as_str(),
            Some(registry_category.name_en)
        );
        assert_eq!(
            feature["description"].as_str(),
            Some(registry_feature.description)
        );
        let expected_description_en = if registry_feature.description_en.is_empty() {
            registry_feature.description
        } else {
            registry_feature.description_en
        };
        assert_eq!(
            feature["description_en"].as_str(),
            Some(expected_description_en)
        );
        assert_eq!(feature["default"], registry_feature.default);
        assert_eq!(feature["needs"], serde_json::json!(registry_feature.needs));
        assert_eq!(feature["shardable"], registry_feature.shardable);
        if registry_feature.default {
            default_ids.push(checkbox);
        }
    }
    assert_eq!(default_ids, vec!["checkBox_10", "checkBox_30"]);
    assert_eq!(
        payload["defaults"]["pcap"],
        serde_json::json!(["checkBox_10", "checkBox_30"])
    );
    assert_eq!(
        payload["defaults"]["log"],
        serde_json::json!([
            "checkBox_61",
            "checkBox_62",
            "checkBox_63",
            "checkBox_64",
            "checkBox_65"
        ])
    );
    let category_total: u64 = categories
        .iter()
        .map(|category| category["count"].as_u64().expect("category count"))
        .sum();
    assert_eq!(category_total, 57);

    for item in protocols {
        let handler = item["handler"].as_str().expect("protocol handler");
        assert!(handler.starts_with("protocols."), "{handler}");
        assert_eq!(item["id"].as_str(), Some(handler));
        assert_eq!(item["kind"], "protocol");
        assert_eq!(item["category"], "protocols");
        assert_eq!(item["has_checkbox"], false);
        assert_eq!(item["default"], false);
        assert_eq!(item["registered"], true);
        assert_eq!(item["selectable"], true);
    }
    let extra_names: Vec<&str> = extra_handlers
        .iter()
        .map(|item| item["handler"].as_str().expect("extra handler"))
        .collect();
    assert_eq!(extra_names, fnet_features::KNOWN_EXTRA_HANDLERS);
    for item in extra_handlers {
        let handler = item["handler"].as_str().expect("extra handler");
        assert!(!handler.starts_with("protocols."), "{handler}");
        assert_eq!(item["id"].as_str(), Some(handler));
        assert_eq!(item["kind"], "extra");
        assert_eq!(item["category"], "extra");
        assert_eq!(item["has_checkbox"], false);
        assert_eq!(item["registered"], true);
        assert_eq!(item["selectable"], true);
    }
    let mut classified: Vec<String> = features
        .iter()
        .map(|item| item["handler"].as_str().unwrap().to_string())
        .chain(
            protocols
                .iter()
                .map(|item| item["handler"].as_str().unwrap().to_string()),
        )
        .chain(
            extra_handlers
                .iter()
                .map(|item| item["handler"].as_str().unwrap().to_string()),
        )
        .collect();
    classified.sort();
    let mut expected: Vec<String> = fnet_features::handler_registry()
        .names()
        .into_iter()
        .map(str::to_string)
        .collect();
    expected.sort();
    assert_eq!(classified, expected);
    assert_eq!(classified.len(), 73);

    // --list-features 在加载配置之前返回；--json 不改变该行为。
    let missing_config = home.path().join("missing-dir").join("config.ini");
    let output = fnet(
        home.path(),
        &[
            "--config",
            &missing_config.to_string_lossy(),
            "--list-features",
            "--json",
        ],
    );
    assert!(output.status.success(), "{}", stderr_text(&output));
    assert_eq!(parse_json_stdout(&output)["count"], 57);
}

#[test]
fn introspection_json_list_tools_contract() {
    let home = tempfile::tempdir().unwrap();
    let output = fnet(home.path(), &["--list-tools", "--json"]);
    assert!(output.status.success(), "{}", stderr_text(&output));
    assert!(
        stderr_text(&output).trim().is_empty(),
        "stderr should stay empty: {}",
        stderr_text(&output)
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["version"], fnet_core::VERSION);
    let expected_names: Vec<&str> = fnet_core::tshark::TOOL_NAMES
        .iter()
        .map(|(key, _)| *key)
        .collect();
    let expected_commands: Vec<&str> = fnet_core::tshark::TOOL_NAMES
        .iter()
        .map(|(_, command)| *command)
        .collect();
    assert_eq!(payload["count"], expected_names.len());
    let tools = payload["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), expected_names.len());
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().expect("name"))
        .collect();
    let commands: Vec<&str> = tools
        .iter()
        .map(|tool| tool["command"].as_str().expect("command"))
        .collect();
    assert_eq!(names, expected_names);
    assert_eq!(commands, expected_commands);
    let config_path = home.path().join("config.ini").to_string_lossy().to_string();
    assert_eq!(payload["config"], serde_json::json!(config_path));
    let mut missing = Vec::new();
    let mut available = 0u64;
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        let path = tool["path"].as_str();
        let is_available = tool["available"].as_bool().expect("available bool");
        assert_eq!(is_available, path.is_some(), "{tool}");
        let expected_status = if is_available {
            "ok"
        } else if name == "tshark" {
            "fail"
        } else {
            "warn"
        };
        assert_eq!(tool["status"], expected_status, "{tool}");
        if is_available {
            available += 1;
            assert!(!path.unwrap().is_empty());
        } else {
            assert!(tool["path"].is_null());
            missing.push(name);
        }
    }
    assert_eq!(payload["available"], available);
    assert_eq!(payload["missing"], serde_json::json!(missing));

    let human = fnet(home.path(), &["--list-tools"]);
    assert!(human.status.success(), "{}", stderr_text(&human));
    assert!(stderr_text(&human).trim().is_empty());
    let human_text = stdout_text(&human);
    assert!(human_text.contains("配置文件:"));
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        let line = human_text
            .lines()
            .find(|line| line.trim_start().starts_with(name))
            .unwrap_or_else(|| panic!("missing tool line for {name}: {human_text}"));
        if let Some(path) = tool["path"].as_str() {
            assert!(line.contains('✓'), "{line}");
            assert!(line.contains(path), "{line}");
        } else {
            assert!(line.contains("✗ 未找到"), "{line}");
        }
    }

    let missing_config = home.path().join("no-such-dir").join("config.ini");
    let output = fnet(
        home.path(),
        &[
            "--config",
            &missing_config.to_string_lossy(),
            "--list-tools",
            "--json",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(stdout_text(&output).is_empty());
    assert!(stderr_text(&output).contains("无法读取配置文件"));
}

#[test]
fn introspection_json_doctor_contract() {
    let home = tempfile::tempdir().unwrap();
    let output = fnet(home.path(), &["--doctor", "--json"]);
    assert!(output.status.success(), "{}", stderr_text(&output));
    assert_eq!(output.status.code(), Some(0));
    assert!(
        stderr_text(&output).trim().is_empty(),
        "stderr should stay empty: {}",
        stderr_text(&output)
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["version"], fnet_core::VERSION);
    let status = payload["status"].as_str().expect("overall status");
    assert!(matches!(status, "ok" | "warn" | "fail"), "{status}");
    let config_path = home.path().join("config.ini").to_string_lossy().to_string();
    assert_eq!(payload["config"].as_str(), Some(config_path.as_str()));
    assert!(payload["config_exists"].is_boolean());
    assert_eq!(payload["rust"]["os"], std::env::consts::OS);
    assert!(payload["rust"]["version"]
        .as_str()
        .is_some_and(|value| !value.is_empty()));
    let tools = payload["tools"].as_array().expect("tools array");
    let checks = payload["checks"].as_array().expect("checks array");
    assert_eq!(tools.len(), fnet_core::tshark::TOOL_NAMES.len());
    let mut expected_check_names: Vec<&str> = vec!["config", "rust"];
    expected_check_names.extend(fnet_core::tshark::TOOL_NAMES.iter().map(|(key, _)| *key));
    expected_check_names.push("missing_tools");
    let check_names: Vec<&str> = checks
        .iter()
        .map(|check| check["name"].as_str().expect("check name"))
        .collect();
    assert_eq!(check_names, expected_check_names);
    for check in checks {
        let check_status = check["status"].as_str().expect("check status");
        assert!(matches!(check_status, "ok" | "warn" | "fail"), "{check}");
        assert!(check["detail"].as_str().is_some(), "{check}");
    }
    let mut missing = Vec::new();
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        let check = checks
            .iter()
            .find(|check| check["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("missing check for {name}"));
        assert_eq!(tool["available"], check["available"]);
        assert_eq!(tool["path"], check["path"]);
        assert_eq!(tool["status"], check["status"]);
        assert_eq!(check["kind"], "tool");
        assert_eq!(check["required"], name == "tshark");
        if tool["available"] == serde_json::json!(false) {
            missing.push(name);
        }
        if ["tshark", "java", "hashcat"].contains(&name) {
            assert!(tool.get("version").is_some(), "{tool}");
            assert!(check.get("version").is_some(), "{check}");
        }
    }
    assert_eq!(payload["missing_tools"], serde_json::json!(missing));
    let missing_check = checks
        .iter()
        .find(|check| check["name"] == "missing_tools")
        .unwrap();
    assert_eq!(missing_check["missing"], serde_json::json!(missing));
    let derived_status = if checks.iter().any(|check| check["status"] == "fail") {
        "fail"
    } else if checks.iter().any(|check| check["status"] == "warn") {
        "warn"
    } else {
        "ok"
    };
    assert_eq!(status, derived_status);
    if tshark_available() {
        let tshark = tools.iter().find(|tool| tool["name"] == "tshark").unwrap();
        assert_eq!(tshark["available"], true);
        assert!(
            matches!(tshark["status"].as_str(), Some("ok" | "warn")),
            "{tshark}"
        );
        assert!(tshark["path"]
            .as_str()
            .is_some_and(|path| !path.is_empty()));
    } else {
        let tshark = tools.iter().find(|tool| tool["name"] == "tshark").unwrap();
        assert_eq!(tshark["available"], false);
        assert_eq!(tshark["status"], "fail");
        assert!(tshark["path"].is_null());
        assert!(tshark["version"].is_null());
    }

    let human = fnet(home.path(), &["--doctor"]);
    assert!(human.status.success(), "{}", stderr_text(&human));
    assert!(stderr_text(&human).trim().is_empty());
    let doctor = stdout_text(&human);
    assert!(doctor.contains("配置文件:"));
    assert!(doctor.contains("Rust: "));
    assert!(doctor.contains("tshark 版本:"));
    assert!(doctor.contains("java 版本:"));
    assert!(doctor.contains("hashcat 版本:"));
    assert!(doctor.contains("缺失工具:"));
    for tool in tools {
        assert!(
            doctor.contains(tool["name"].as_str().unwrap()),
            "{doctor}"
        );
    }

    let missing_config = home.path().join("no-such-dir").join("config.ini");
    let output = fnet(
        home.path(),
        &[
            "--config",
            &missing_config.to_string_lossy(),
            "--doctor",
            "--json",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(stdout_text(&output).is_empty());
    assert!(stderr_text(&output).contains("无法读取配置文件"));
}

#[cfg(unix)]
#[test]
fn introspection_json_broken_stdout_pipe_exits_quietly() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let home = tempfile::tempdir().unwrap();
    for args in [
        vec!["--list-features", "--json"],
        vec!["--list-tools", "--json"],
        vec!["--doctor", "--json"],
    ] {
        let (reader, writer) = UnixStream::pair().expect("unix socket pair");
        drop(reader);
        let stdout: OwnedFd = writer.into();
        let output = Command::new(env!("CARGO_BIN_EXE_fnet"))
            .current_dir(repo_root())
            .env("FNET_HOME", home.path())
            .env_remove("FNET_ASSETS")
            .args(&args)
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::piped())
            .output()
            .expect("fnet binary runs");
        let stderr = stderr_text(&output);
        assert!(
            !stderr.contains("panicked"),
            "{args:?} panicked on closed stdout: {stderr}"
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{args:?} should exit quietly on broken stdout pipe: {:?} (stderr: {stderr})",
            output.status
        );
    }
}

#[cfg(unix)]
#[test]
fn broken_stdout_pipe_exits_quietly() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let home = tempfile::tempdir().unwrap();
    for args in [
        vec!["--version"],
        vec!["--list-features"],
        vec!["--list-tools"],
    ] {
        let (reader, writer) = UnixStream::pair().expect("unix socket pair");
        drop(reader);
        let stdout: OwnedFd = writer.into();
        let output = Command::new(env!("CARGO_BIN_EXE_fnet"))
            .current_dir(repo_root())
            .env("FNET_HOME", home.path())
            .env_remove("FNET_ASSETS")
            .args(&args)
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::piped())
            .output()
            .expect("fnet binary runs");
        let stderr = stderr_text(&output);
        assert!(
            !stderr.contains("panicked"),
            "{args:?} panicked on closed stdout: {stderr}"
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{args:?} should exit quietly on broken stdout pipe: {:?} (stderr: {stderr})",
            output.status
        );
    }
}

#[cfg(unix)]
#[test]
fn headless_json_with_closed_stdout_exits_quietly() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let home = tempfile::tempdir().unwrap();
    let log = home.path().join("pipe.log");
    std::fs::write(&log, "2026-01-02T03:04:05Z info flag{pipe_test}\n").unwrap();
    let log_arg = log.to_string_lossy().to_string();
    let (reader, writer) = UnixStream::pair().expect("unix socket pair");
    drop(reader);
    let stdout: OwnedFd = writer.into();
    let output = Command::new(env!("CARGO_BIN_EXE_fnet"))
        .current_dir(repo_root())
        .env("FNET_HOME", home.path())
        .env_remove("FNET_ASSETS")
        .args(["-C", &log_arg, "--features", "checkBox_61", "--json"])
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::piped())
        .output()
        .expect("fnet binary runs");
    let stderr = stderr_text(&output);
    assert!(!stderr.contains("panicked"), "unexpected panic: {stderr}");
    assert_eq!(
        output.status.code(),
        Some(0),
        "broken stdout pipe should exit quietly: {:?} (stderr: {stderr})",
        output.status
    );
}

#[cfg(unix)]
#[test]
fn list_features_survives_reader_closing_pipe_early() {
    use std::io::{BufRead, BufReader};

    let home = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_fnet"))
        .current_dir(repo_root())
        .env("FNET_HOME", home.path())
        .env_remove("FNET_ASSETS")
        .args(["--list-features"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("fnet binary spawns");
    {
        let stdout = child.stdout.take().expect("piped stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        for _ in 0..3 {
            line.clear();
            let _ = reader.read_line(&mut line);
        }
    }
    let output = child.wait_with_output().expect("fnet exits");
    let stderr = stderr_text(&output);
    assert!(!stderr.contains("panicked"), "unexpected panic: {stderr}");
    assert_eq!(
        output.status.code(),
        Some(0),
        "fnet should finish cleanly after the reader closes the pipe: {:?} (stderr: {stderr})",
        output.status
    );
}

#[cfg(target_os = "linux")]
#[test]
fn stdout_write_error_reports_on_stderr_and_exits_nonzero() {
    let home = tempfile::tempdir().unwrap();
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full is available on Linux");
    let output = Command::new(env!("CARGO_BIN_EXE_fnet"))
        .current_dir(repo_root())
        .env("FNET_HOME", home.path())
        .env_remove("FNET_ASSETS")
        .args(["--version"])
        .stdout(Stdio::from(full))
        .stderr(Stdio::piped())
        .output()
        .expect("fnet binary runs");
    let stderr = stderr_text(&output);
    assert!(!stderr.contains("panicked"), "unexpected panic: {stderr}");
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout write failure should exit non-zero without panicking: {:?} (stderr: {stderr})",
        output.status
    );
    assert!(
        stderr.contains("写入 stdout 失败"),
        "stderr should explain the write failure: {stderr}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn stderr_write_error_exits_nonzero_without_panicking() {
    let home = tempfile::tempdir().unwrap();
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full is available on Linux");
    let output = Command::new(env!("CARGO_BIN_EXE_fnet"))
        .current_dir(repo_root())
        .env("FNET_HOME", home.path())
        .env_remove("FNET_ASSETS")
        .args(["-C", "/tmp/fnet-does-not-exist-l1.pcap"])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(full))
        .output()
        .expect("fnet binary runs");
    assert!(
        stdout_text(&output).is_empty(),
        "stdout should stay empty: {}",
        stdout_text(&output)
    );
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr write failure should exit non-zero without panicking: {:?}",
        output.status
    );
}

#[test]
fn config_errors_are_reported_on_stderr() {
    let home = tempfile::tempdir().unwrap();
    let missing_dir = home.path().join("no-such-dir").join("config.ini");
    let missing = missing_dir.to_string_lossy().to_string();
    let output = fnet(home.path(), &["--config", &missing, "--list-tools"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stdout_text(&output).is_empty());
    let stderr = stderr_text(&output);
    assert!(stderr.contains("无法读取配置文件"), "{stderr}");
    assert!(stderr.contains("config.ini"), "{stderr}");
}

// ---------------------------------------------------------------------------
// Headless analysis
// ---------------------------------------------------------------------------

#[test]
fn headless_pcap_json_output_contract() {
    if !tshark_available() {
        eprintln!("skipping pcap headless CLI test: tshark not available");
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let capture = repo_root().join("tests/data/http_ntlm.pcap");
    let capture_arg = capture.to_string_lossy().to_string();
    let output = fnet(
        home.path(),
        &[
            "-C",
            &capture_arg,
            "--features",
            "checkBox_10,checkBox_30",
            "--json",
        ],
    );
    assert!(
        output.status.success(),
        "fnet failed: {}",
        stderr_text(&output)
    );
    assert!(
        stderr_text(&output).trim().is_empty(),
        "unexpected stderr: {}",
        stderr_text(&output)
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["ok"], true);
    let job = &payload["job"];
    assert_eq!(job["status"], "done");
    assert_eq!(job["kind"], "pcap");
    assert_eq!(job["input_type"], "pcap");
    assert_eq!(job["pcap_name"], "http_ntlm.pcap");
    assert_eq!(job["shards"], 1);
    assert_eq!(job["succeeded"], 2);
    assert_eq!(job["failed"], 0);
    assert_eq!(job["features"], serde_json::json!(["checkBox_10", "checkBox_30"]));
    assert_eq!(job["error"], "");
    let job_id = job["id"].as_str().expect("job id");
    assert_eq!(job_id.len(), 16);
    assert!(job_id.chars().all(|ch| ch.is_ascii_hexdigit()));

    let findings = payload["findings"].as_array().expect("findings array");
    let count = payload["count"].as_u64().expect("count number");
    assert!(count >= 1);
    assert_eq!(count as usize, findings.len());
    for item in findings {
        for key in ["seq", "kind", "level", "summary", "detail", "frame"] {
            assert!(item.get(key).is_some(), "finding missing {key}: {item}");
        }
    }
    let kinds = payload["kinds"].as_object().expect("kinds object");
    assert_eq!(
        kinds.values().map(|value| value.as_u64().unwrap_or(0)).sum::<u64>(),
        count
    );
    let artifacts = payload["artifacts"].as_array().expect("artifacts array");
    for artifact in artifacts {
        assert!(artifact["name"].is_string(), "{artifact}");
        assert!(artifact["size"].is_u64(), "{artifact}");
    }
    for key in ["report", "report_markdown", "report_html", "findings", "findings_csv"] {
        let path = job[key].as_str().unwrap_or("");
        assert!(
            !path.is_empty() && Path::new(path).is_file(),
            "{key} missing on disk: {path}"
        );
    }
    let output_dir = Path::new(job["output_dir"].as_str().unwrap());
    assert!(output_dir.is_dir());
    assert!(output_dir.join("job.json").is_file());

    if tshark_major() >= 5 {
        assert_eq!(count, 26);
        assert_eq!(
            payload["kinds"],
            serde_json::json!({"other": 22, "flag": 2, "credential": 1, "http": 1})
        );
    }

    // The persisted history entry mirrors the JSON payload and parses back.
    let saved = wait_job_file(home.path(), job_id);
    assert_eq!(saved["id"], job_id);
    assert_eq!(saved["status"], "done");
    assert_eq!(saved["features"], serde_json::json!(["checkBox_10", "checkBox_30"]));
}

#[test]
fn headless_log_features_and_defaults_do_not_need_tshark() {
    let home = tempfile::tempdir().unwrap();
    let log = home.path().join("auth.log");
    std::fs::write(
        &log,
        concat!(
            "Jan  2 03:04:05 host sshd[123]: Failed password for root from 10.0.0.7 port 22 ssh2\n",
            "Jan  2 03:04:06 host sshd[123]: Accepted password for admin from 10.0.0.8 port 22 ssh2\n",
            "Jan  2 03:04:07 host app[9]: INFO user=alice flag{cli_log_test} url=http://evil.example/a\n",
        ),
    )
    .unwrap();
    let log_arg = log.to_string_lossy().to_string();

    let output = fnet(
        home.path(),
        &[
            "-C",
            &log_arg,
            "--features",
            "checkBox_61,checkBox_62,checkBox_63,checkBox_64",
            "--json",
        ],
    );
    assert!(
        output.status.success(),
        "fnet failed: {}",
        stderr_text(&output)
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["ok"], true);
    let job = &payload["job"];
    assert_eq!(job["status"], "done");
    assert_eq!(job["kind"], "log");
    assert_eq!(job["input_type"], "log");
    assert_eq!(job["succeeded"], 4);
    assert_eq!(job["failed"], 0);
    let findings = payload["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert!(
        findings.iter().any(|item| item["kind"] == "flag"
            && item["summary"].as_str().unwrap_or("").contains("flag{cli_log_test}")),
        "expected a flag finding: {findings:?}"
    );
    assert!(payload["kinds"]["flag"].as_u64().unwrap_or(0) >= 1);

    // Without --features, log inputs default to the five log handlers.
    let output = fnet(home.path(), &["-C", &log_arg, "--json"]);
    assert!(
        output.status.success(),
        "fnet failed: {}",
        stderr_text(&output)
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["ok"], true);
    assert_eq!(
        payload["job"]["features"],
        serde_json::json!([
            "checkBox_61",
            "checkBox_62",
            "checkBox_63",
            "checkBox_64",
            "checkBox_65"
        ])
    );
    assert_eq!(payload["job"]["status"], "done");
    assert_eq!(payload["job"]["succeeded"], 5);
    assert_eq!(payload["job"]["failed"], 0);

    // A log without recognizable timestamps still completes with a warning.
    let plain = home.path().join("plain.txt");
    std::fs::write(&plain, "hello world\nsecond line\n").unwrap();
    let plain_arg = plain.to_string_lossy().to_string();
    let output = fnet(
        home.path(),
        &["-C", &plain_arg, "--features", "checkBox_61", "--json"],
    );
    assert!(
        output.status.success(),
        "fnet failed: {}",
        stderr_text(&output)
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["job"]["status"], "done");
    let report = std::fs::read_to_string(payload["job"]["report"].as_str().unwrap()).unwrap();
    assert!(
        report.contains("日志中没有可识别的时间戳") || report.contains("时间线"),
        "{report}"
    );
}

#[test]
fn headless_rules_with_lookaround_and_backreference_patterns() {
    let home = tempfile::tempdir().unwrap();
    let log = home.path().join("rules.log");
    std::fs::write(&log, "password=secret token=token\nnothing here\n").unwrap();
    let rules = home.path().join("fancy.txt");
    std::fs::write(
        &rules,
        "look = password=(?=secret)secret\nback = (\\w+)=\\1\n",
    )
    .unwrap();
    let log_arg = log.to_string_lossy().to_string();
    let rules_arg = rules.to_string_lossy().to_string();

    let output = fnet(
        home.path(),
        &[
            "-C",
            &log_arg,
            "--features",
            "checkBox_61",
            "--rules",
            &rules_arg,
            "--json",
        ],
    );
    assert!(
        output.status.success(),
        "fnet failed: {}",
        stderr_text(&output)
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["job"]["status"], "done");
    assert_eq!(payload["job"]["failed"], 0);
    assert_eq!(
        payload["job"]["feature_status"]["__rules__"],
        "done",
        "rules should run after features: {}",
        payload["job"]["feature_status"]
    );
    let rule_findings: Vec<&Value> = payload["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["kind"] == "rule")
        .collect();
    assert!(rule_findings.len() >= 2, "{rule_findings:?}");
    let summaries: Vec<String> = rule_findings
        .iter()
        .map(|item| item["summary"].as_str().unwrap_or("").to_string())
        .collect();
    assert!(
        summaries.iter().any(|text| text.contains("look")),
        "{summaries:?}"
    );
    assert!(
        summaries.iter().any(|text| text.contains("back")),
        "{summaries:?}"
    );
    let detail = rule_findings[0]["detail"].as_str().unwrap_or("");
    assert!(detail.contains("命中"), "{detail}");
    let extra = &rule_findings[0]["extra"];
    assert!(extra.get("rule").is_some(), "{extra}");

    // Missing rule file is a warning, not a failed job.
    let missing_arg = home.path().join("missing-rules.txt").to_string_lossy().to_string();
    let output = fnet(
        home.path(),
        &[
            "-C",
            &log_arg,
            "--features",
            "checkBox_61",
            "--rules",
            &missing_arg,
            "--json",
        ],
    );
    assert!(
        output.status.success(),
        "fnet failed: {}",
        stderr_text(&output)
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["job"]["status"], "done");
    let report = std::fs::read_to_string(payload["job"]["report"].as_str().unwrap()).unwrap();
    assert!(report.contains("自定义规则文件不存在"), "{report}");
    assert!(payload["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["kind"] != "rule"));

    // A rule file without any usable rule is reported as a rule load error.
    let bad_rules = home.path().join("bad-rules.txt");
    std::fs::write(&bad_rules, "broken = (\n").unwrap();
    let bad_arg = bad_rules.to_string_lossy().to_string();
    let output = fnet(
        home.path(),
        &[
            "-C",
            &log_arg,
            "--features",
            "checkBox_61",
            "--rules",
            &bad_arg,
            "--json",
        ],
    );
    assert!(
        output.status.success(),
        "fnet failed: {}",
        stderr_text(&output)
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["job"]["feature_status"]["__rules__"], "error");
    let report = std::fs::read_to_string(payload["job"]["report"].as_str().unwrap()).unwrap();
    assert!(report.contains("自定义规则加载失败"), "{report}");
}

#[test]
fn headless_param_parsing_and_error_exit_codes() {
    let home = tempfile::tempdir().unwrap();
    let log = home.path().join("params.log");
    std::fs::write(&log, "2026-01-02T03:04:05Z info hello\n").unwrap();
    let log_arg = log.to_string_lossy().to_string();

    let output = fnet(
        home.path(),
        &[
            "-C",
            &log_arg,
            "--features",
            "checkBox_61",
            "--param",
            "flag",
            "--param",
            "yes=true",
            "--param",
            "no=OFF",
            "--param",
            "key=value",
            "--param",
            "spaced= x ",
            "--param",
            "=ignored",
            "--param",
            "url=http://a/b?x=1",
            "--shards",
            "0",
            "--json",
        ],
    );
    assert!(
        output.status.success(),
        "fnet failed: {}",
        stderr_text(&output)
    );
    let payload = parse_json_stdout(&output);
    let job_id = payload["job"]["id"].as_str().unwrap();
    assert_eq!(payload["job"]["shards"], 1, "--shards 0 clamps to 1");
    let saved = wait_job_file(home.path(), job_id);
    let params = saved["params"].as_object().expect("params object");
    assert_eq!(params["flag"], serde_json::json!("1"));
    assert_eq!(params["yes"], serde_json::json!(true));
    assert_eq!(params["no"], serde_json::json!(false));
    assert_eq!(params["key"], serde_json::json!("value"));
    assert_eq!(params["spaced"], serde_json::json!(" x "));
    assert_eq!(params["url"], serde_json::json!("http://a/b?x=1"));
    assert!(!params.contains_key(""));

    let missing_log = home.path().join("missing.pcap").to_string_lossy().to_string();

    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["-C", "--json"], "需要指定输入文件（流量包或日志）"),
        (
            vec!["-C", "/definitely/no/such/file.pcap", "--json"],
            "输入文件不存在: /definitely/no/such/file.pcap",
        ),
        (
            vec!["-C", &log_arg, "--features", "nope", "--json"],
            "未知功能: nope（用 --list-features 查看）",
        ),
        (
            vec!["-C", &log_arg, "--features", "nope.handler", "--json"],
            "未知功能: nope.handler（用 --list-features 查看）",
        ),
        (
            vec!["-C", &log_arg, "--features", ",", "--json"],
            "没有选择任何功能",
        ),
        (
            vec!["-C", &missing_log, "--json"],
            "输入文件不存在:",
        ),
    ];
    for (args, expected) in cases {
        let output = fnet(home.path(), &args);
        assert_eq!(output.status.code(), Some(2), "args={args:?}");
        assert!(
            stdout_text(&output).trim().is_empty(),
            "no stdout expected for args={args:?}: {}",
            stdout_text(&output)
        );
        let stderr = stderr_text(&output);
        assert!(
            stderr.contains(expected),
            "args={args:?} stderr missing {expected:?}: {stderr}"
        );
    }

    let unsupported = home.path().join("sample.exe");
    std::fs::write(&unsupported, [0u8, 1, 2, 3, 0xff, 0xfe]).unwrap();
    let unsupported_arg = unsupported.to_string_lossy().to_string();
    let output = fnet(home.path(), &["-C", &unsupported_arg, "--json"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = stderr_text(&output);
    assert!(
        stderr.contains("不支持的输入文件类型: .exe"),
        "{stderr}"
    );

    let output = fnet(home.path(), &["--port", "70000", "--no-browser"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr_text(&output));
    assert!(
        stderr_text(&output).contains("端口超出范围"),
        "{}",
        stderr_text(&output)
    );

    let output = fnet(
        home.path(),
        &["--mcp", "--features", "nope"],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr_text(&output).contains("未知功能: nope"));
}

#[test]
fn headless_compare_cli_json_and_text() {
    let home = tempfile::tempdir().unwrap();
    let log_a = home.path().join("log_a.txt");
    std::fs::write(&log_a, "2026-01-02T03:04:05Z info hello\n").unwrap();
    let log_b = home.path().join("log_b.txt");
    std::fs::write(
        &log_b,
        "2026-01-02T03:04:05Z info flag{compare_newvalue}\n",
    )
    .unwrap();
    let a_arg = log_a.to_string_lossy().to_string();
    let b_arg = log_b.to_string_lossy().to_string();

    let output = fnet(
        home.path(),
        &["-C", &a_arg, "--features", "checkBox_61,checkBox_64", "--json"],
    );
    assert!(output.status.success(), "{}", stderr_text(&output));
    let base_id = parse_json_stdout(&output)["job"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let output = fnet(
        home.path(),
        &["-C", &b_arg, "--features", "checkBox_61,checkBox_64", "--json"],
    );
    assert!(output.status.success(), "{}", stderr_text(&output));
    let target_id = parse_json_stdout(&output)["job"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(base_id, target_id);

    let output = fnet(
        home.path(),
        &["--compare", &base_id, &target_id, "--json"],
    );
    assert!(output.status.success(), "{}", stderr_text(&output));
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["base"], base_id);
    assert_eq!(payload["target"], target_id);
    assert_eq!(payload["base_name"], "log_a.txt");
    assert_eq!(payload["target_name"], "log_b.txt");
    let added = payload["added"].as_array().unwrap();
    assert!(
        added.iter().any(|item| item["kind"] == "flag"),
        "expected added flag finding: {added:?}"
    );
    assert_eq!(
        payload["counts"]["added"].as_u64().unwrap() as usize,
        added.len()
    );
    assert!(payload["counts"]["base"].as_u64().unwrap() >= 1);
    assert!(payload["counts"]["target"].as_u64().unwrap() >= 1);
    assert!(payload["kinds"]["added"].is_object());
    assert!(payload["truncated"].is_boolean());

    let output = fnet(home.path(), &["--compare", &base_id, &target_id]);
    assert!(output.status.success(), "{}", stderr_text(&output));
    let text = stdout_text(&output);
    assert!(text.contains("基准"), "{text}");
    assert!(text.contains("对比"), "{text}");
    assert!(text.contains("新增"), "{text}");
    assert!(text.contains("消失"), "{text}");
    assert!(text.contains("共有"), "{text}");
    assert!(text.contains("== 新增 =="), "{text}");

    let output = fnet(
        home.path(),
        &["--compare", "0123456789abcdef", "fedcba9876543210", "--json"],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr_text(&output).contains("任务不存在"));
}

#[test]
fn headless_compare_cli_formats_output_files_and_parity() {
    let home = tempfile::tempdir().unwrap();
    let log_a = home.path().join("compare_a.txt");
    std::fs::write(
        &log_a,
        concat!(
            "2026-01-02T03:04:05Z info flag{common|pipe} msg=\"<script>alert('base')</script>\"\n",
            "2026-01-02T03:04:06Z warn flag{removed|pipe} msg=gone\n",
        ),
    )
    .unwrap();
    let log_b = home.path().join("compare_b.txt");
    std::fs::write(
        &log_b,
        concat!(
            "2026-01-02T03:04:05Z info flag{common|pipe} msg=\"<script>alert('base')</script>\"\n",
            "2026-01-02T03:04:07Z error flag{added|pipe} msg=\"<img src=x onerror=alert(1)>\"\n",
        ),
    )
    .unwrap();
    let base_id = analyze_log_job(home.path(), &log_a, "checkBox_61,checkBox_64");
    let target_id = analyze_log_job(home.path(), &log_b, "checkBox_61,checkBox_64");
    assert_ne!(base_id, target_id);

    let json_output = fnet(home.path(), &["--compare", &base_id, &target_id, "--json"]);
    assert!(json_output.status.success(), "{}", stderr_text(&json_output));
    let payload = parse_json_stdout(&json_output);
    assert_eq!(payload["ok"], true);
    for key in ["added", "removed", "common"] {
        assert!(
            payload["counts"][key].as_u64().unwrap() >= 1,
            "expected non-empty {key} section: {payload}"
        );
    }

    // Default text output stays compatible and matches explicit text format.
    let text_output = fnet(home.path(), &["--compare", &base_id, &target_id]);
    assert!(text_output.status.success(), "{}", stderr_text(&text_output));
    let text = stdout_text(&text_output);
    assert!(text.contains("基准"), "{text}");
    assert!(text.contains("对比"), "{text}");
    assert!(text.contains("新增"), "{text}");
    assert!(text.contains("消失"), "{text}");
    assert!(text.contains("共有"), "{text}");
    assert!(text.contains("== 新增 =="), "{text}");
    assert!(text.contains("== 消失 =="), "{text}");
    let explicit_text = fnet(
        home.path(),
        &["--compare", &base_id, &target_id, "--compare-format", "text"],
    );
    assert!(
        explicit_text.status.success(),
        "{}",
        stderr_text(&explicit_text)
    );
    assert_eq!(stdout_text(&explicit_text), text);

    // Explicit json format matches --json, and --json + json is accepted.
    let explicit_json = fnet(
        home.path(),
        &["--compare", &base_id, &target_id, "--compare-format", "json"],
    );
    assert!(
        explicit_json.status.success(),
        "{}",
        stderr_text(&explicit_json)
    );
    assert_eq!(stdout_text(&explicit_json), stdout_text(&json_output));
    let combined_json = fnet(
        home.path(),
        &[
            "--compare",
            &base_id,
            &target_id,
            "--json",
            "--compare-format",
            "json",
        ],
    );
    assert!(
        combined_json.status.success(),
        "{}",
        stderr_text(&combined_json)
    );
    assert_eq!(stdout_text(&combined_json), stdout_text(&json_output));

    // CSV output uses the shared renderer (same bytes as HTTP /api/compare).
    let csv_output = fnet(
        home.path(),
        &["--compare", &base_id, &target_id, "--compare-format", "csv"],
    );
    assert!(csv_output.status.success(), "{}", stderr_text(&csv_output));
    let csv = stdout_text(&csv_output);
    assert_eq!(csv, fnet_web::compare_csv(&payload));
    assert!(
        csv.starts_with(
            "change,kind,level,frame,summary,detail,time,capture,feature,checkbox,seq,id,annotation,extra\r\n"
        ),
        "{csv}"
    );
    assert!(csv.contains("added,"), "{csv}");
    assert!(csv.contains("removed,"), "{csv}");
    assert!(csv.contains("common,"), "{csv}");
    assert!(csv.contains("flag{added|pipe}"), "{csv}");
    assert!(csv.contains("flag{removed|pipe}"), "{csv}");
    assert!(csv.contains("flag{common|pipe}"), "{csv}");
    assert!(csv.ends_with("\r\n"), "{csv}");

    // HTML output matches the shared renderer (ignoring generated timestamp).
    let html_output = fnet(
        home.path(),
        &["--compare", &base_id, &target_id, "--compare-format", "html"],
    );
    assert!(html_output.status.success(), "{}", stderr_text(&html_output));
    let html = stdout_text(&html_output);
    assert_eq!(
        normalize_compare_html_timestamp(&html),
        normalize_compare_html_timestamp(&fnet_web::compare_html(&payload))
    );
    assert!(html.starts_with("<!doctype html>"), "{html}");
    assert!(html.contains("Fnet 任务对比报告"), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(&#x27;base&#x27;)&lt;/script&gt;"),
        "{html}"
    );
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"), "{html}");
    assert!(!html.contains("<script"), "{html}");
    assert!(!html.contains("<img"), "{html}");

    // Markdown output: jobs, count table, sections and escaping.
    let md_output = fnet(
        home.path(),
        &[
            "--compare",
            &base_id,
            &target_id,
            "--compare-format",
            "markdown",
        ],
    );
    assert!(md_output.status.success(), "{}", stderr_text(&md_output));
    let markdown = stdout_text(&md_output);
    assert_eq!(
        normalize_compare_markdown_timestamp(&markdown),
        normalize_compare_markdown_timestamp(&fnet_web::compare_markdown(&payload))
    );
    assert!(
        markdown.starts_with("# Fnet 任务对比报告\n\n"),
        "{markdown}"
    );
    assert!(
        markdown.contains("- 基准任务：compare_a.txt `"),
        "{markdown}"
    );
    assert!(
        markdown.contains("- 对比任务：compare_b.txt `"),
        "{markdown}"
    );
    assert!(markdown.contains("| 基准结果数 |"), "{markdown}");
    assert!(markdown.contains("| 对比结果数 |"), "{markdown}");
    assert!(markdown.contains("## 新增（Added） · "), "{markdown}");
    assert!(markdown.contains("## 消失（Removed） · "), "{markdown}");
    assert!(markdown.contains("## 共有（Common） · "), "{markdown}");
    assert!(
        markdown.contains("| 变化 | 类别 | 级别 | 帧 | 功能 | 摘要 | 详情 |"),
        "{markdown}"
    );
    assert!(markdown.contains("flag{added\\|pipe}"), "{markdown}");
    assert!(markdown.contains("flag{removed\\|pipe}"), "{markdown}");
    assert!(markdown.contains("flag{common\\|pipe}"), "{markdown}");
    assert!(!markdown.contains("flag{added|pipe}"), "{markdown}");
    assert!(
        markdown.contains("&lt;img src=x onerror=alert(1)&gt;"),
        "{markdown}"
    );
    assert!(!markdown.contains("<img"), "{markdown}");
    assert!(!markdown.contains("<script"), "{markdown}");

    // Self-comparison renders empty added/removed sections as （无）.
    let self_json = fnet(home.path(), &["--compare", &base_id, &base_id, "--json"]);
    assert!(self_json.status.success(), "{}", stderr_text(&self_json));
    let self_payload = parse_json_stdout(&self_json);
    let self_md = fnet(
        home.path(),
        &[
            "--compare",
            &base_id,
            &base_id,
            "--compare-format",
            "markdown",
        ],
    );
    assert!(self_md.status.success(), "{}", stderr_text(&self_md));
    let self_markdown = stdout_text(&self_md);
    assert!(
        self_markdown.contains("## 新增（Added） · 0 条"),
        "{self_markdown}"
    );
    assert!(
        self_markdown.contains("## 消失（Removed） · 0 条"),
        "{self_markdown}"
    );
    assert!(self_markdown.contains("| 新增 | 0 |"), "{self_markdown}");
    assert!(self_markdown.contains("| 消失 | 0 |"), "{self_markdown}");
    assert!(
        self_markdown.matches("（无）").count() >= 2,
        "{self_markdown}"
    );
    let self_html = fnet(
        home.path(),
        &["--compare", &base_id, &base_id, "--compare-format", "html"],
    );
    assert!(self_html.status.success(), "{}", stderr_text(&self_html));
    let self_html_text = stdout_text(&self_html);
    assert!(
        self_html_text.contains("data-truncated=\"false\""),
        "{self_html_text}"
    );
    assert!(self_html_text.contains("（无）"), "{self_html_text}");
    let self_csv = fnet(
        home.path(),
        &["--compare", &base_id, &base_id, "--compare-format", "csv"],
    );
    assert!(self_csv.status.success(), "{}", stderr_text(&self_csv));
    let self_csv_text = stdout_text(&self_csv);
    assert_eq!(self_csv_text, fnet_web::compare_csv(&self_payload));
    assert!(!self_csv_text.contains("added,"), "{self_csv_text}");
    assert!(!self_csv_text.contains("removed,"), "{self_csv_text}");
    assert!(self_csv_text.contains("common,"), "{self_csv_text}");

    // --compare-output writes the rendered content to a file instead of stdout.
    let csv_path = home.path().join("export.csv");
    let csv_path_arg = csv_path.to_string_lossy().to_string();
    let file_output = fnet(
        home.path(),
        &[
            "--compare",
            &base_id,
            &target_id,
            "--compare-format",
            "csv",
            "--compare-output",
            &csv_path_arg,
        ],
    );
    assert!(
        file_output.status.success(),
        "{}",
        stderr_text(&file_output)
    );
    assert!(
        stdout_text(&file_output).is_empty(),
        "{}",
        stdout_text(&file_output)
    );
    assert_eq!(std::fs::read(&csv_path).unwrap(), csv.as_bytes());

    let text_path = home.path().join("export.txt");
    let text_path_arg = text_path.to_string_lossy().to_string();
    let file_output = fnet(
        home.path(),
        &[
            "--compare",
            &base_id,
            &target_id,
            "--compare-output",
            &text_path_arg,
        ],
    );
    assert!(
        file_output.status.success(),
        "{}",
        stderr_text(&file_output)
    );
    assert!(stdout_text(&file_output).is_empty());
    assert_eq!(std::fs::read_to_string(&text_path).unwrap(), text);

    let json_path = home.path().join("export.json");
    let json_path_arg = json_path.to_string_lossy().to_string();
    let file_output = fnet(
        home.path(),
        &[
            "--compare",
            &base_id,
            &target_id,
            "--json",
            "--compare-output",
            &json_path_arg,
        ],
    );
    assert!(
        file_output.status.success(),
        "{}",
        stderr_text(&file_output)
    );
    assert!(stdout_text(&file_output).is_empty());
    let file_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
    assert_eq!(file_json, payload);

    let md_path = home.path().join("export.md");
    let md_path_arg = md_path.to_string_lossy().to_string();
    let file_output = fnet(
        home.path(),
        &[
            "--compare",
            &base_id,
            &target_id,
            "--compare-format",
            "markdown",
            "--compare-output",
            &md_path_arg,
        ],
    );
    assert!(
        file_output.status.success(),
        "{}",
        stderr_text(&file_output)
    );
    assert!(stdout_text(&file_output).is_empty());
    let md_file = std::fs::read_to_string(&md_path).unwrap();
    assert_eq!(
        normalize_compare_markdown_timestamp(&md_file),
        normalize_compare_markdown_timestamp(&markdown)
    );
}

#[test]
fn headless_compare_cli_rejects_invalid_options_and_write_failures() {
    let home = tempfile::tempdir().unwrap();
    let log = home.path().join("compare_invalid.log");
    std::fs::write(&log, "2026-01-02T03:04:05Z info flag{invalid_options}\n").unwrap();
    let base_id = analyze_log_job(home.path(), &log, "checkBox_61,checkBox_64");
    let target_id = analyze_log_job(home.path(), &log, "checkBox_61,checkBox_64");

    let output = fnet(
        home.path(),
        &["--compare", &base_id, &target_id, "--compare-format", "xml"],
    );
    assert_eq!(output.status.code(), Some(2), "{}", stderr_text(&output));
    assert!(stdout_text(&output).is_empty());
    let stderr = stderr_text(&output);
    assert!(stderr.contains("未知的对比输出格式: xml"), "{stderr}");
    assert!(stderr.contains("text、json、csv、html、markdown"), "{stderr}");

    let output = fnet(home.path(), &["--compare-format", "csv"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stdout_text(&output).is_empty());
    assert!(
        stderr_text(&output).contains("--compare-format 仅可与 --compare 搭配使用"),
        "{}",
        stderr_text(&output)
    );

    let output = fnet(home.path(), &["--compare-output", "out.csv"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stdout_text(&output).is_empty());
    assert!(
        stderr_text(&output).contains("--compare-output 仅可与 --compare 搭配使用"),
        "{}",
        stderr_text(&output)
    );

    let output = fnet(
        home.path(),
        &[
            "--compare",
            &base_id,
            &target_id,
            "--json",
            "--compare-format",
            "csv",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(stdout_text(&output).is_empty());
    let stderr = stderr_text(&output);
    assert!(stderr.contains("--json") && stderr.contains("冲突"), "{stderr}");

    let output = fnet(
        home.path(),
        &["--compare", &base_id, &target_id, "--compare-output", ""],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(stdout_text(&output).is_empty());
    assert!(
        stderr_text(&output).contains("--compare-output 需要指定输出文件路径"),
        "{}",
        stderr_text(&output)
    );

    let missing = home.path().join("missing-dir").join("compare.csv");
    let missing_arg = missing.to_string_lossy().to_string();
    let output = fnet(
        home.path(),
        &[
            "--compare",
            &base_id,
            &target_id,
            "--compare-format",
            "csv",
            "--compare-output",
            &missing_arg,
        ],
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr_text(&output));
    assert!(stdout_text(&output).is_empty());
    let stderr = stderr_text(&output);
    assert!(
        stderr.contains("写入") && stderr.contains("失败"),
        "{stderr}"
    );
    assert!(!stderr.contains("panicked"), "{stderr}");

    let dir_arg = home.path().to_string_lossy().to_string();
    let output = fnet(
        home.path(),
        &[
            "--compare",
            &base_id,
            &target_id,
            "--compare-format",
            "markdown",
            "--compare-output",
            &dir_arg,
        ],
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr_text(&output));
    assert!(stdout_text(&output).is_empty());
    let stderr = stderr_text(&output);
    assert!(
        stderr.contains("写入") && stderr.contains("失败"),
        "{stderr}"
    );
    assert!(!stderr.contains("panicked"), "{stderr}");
}

#[test]
fn headless_resume_recovers_paused_job_from_disk() {
    let home = tempfile::tempdir().unwrap();
    let log = home.path().join("resume.log");
    std::fs::write(
        &log,
        "2026-01-02T03:04:05Z info hello\n2026-01-02T03:04:06Z warn flag{resume_ok}\n",
    )
    .unwrap();
    let job_id = "0123456789abcdef";
    let job_dir = home.path().join("cache").join("jobs").join(job_id);
    std::fs::create_dir_all(&job_dir).unwrap();
    let job_json = serde_json::json!({
        "id": job_id,
        "pcap": log.to_string_lossy(),
        "pcap_name": "resume.log",
        "kind": "log",
        "features": ["checkBox_61"],
        "feature_titles": ["日志概览与时间线"],
        "params": {},
        "status": "paused",
        "progress": 0,
        "created": "2026-01-02T03:04:05",
        "started": "2026-01-02T03:04:05",
        "finished": null,
        "succeeded": 0,
        "failed": 0,
        "completed": [],
        "feature_status": {},
        "shards": 1,
        "report": "",
        "report_markdown": "",
        "report_html": "",
        "findings": "",
        "findings_csv": "",
        "findings_count": 0
    });
    std::fs::write(
        job_dir.join("job.json"),
        serde_json::to_string_pretty(&job_json).unwrap(),
    )
    .unwrap();

    let output = fnet(home.path(), &["--resume", job_id, "--json"]);
    assert!(
        output.status.success(),
        "resume failed: {}",
        stderr_text(&output)
    );
    let payload = parse_json_stdout(&output);
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["job"]["id"], job_id);
    assert_eq!(payload["job"]["status"], "done");
    assert_eq!(payload["job"]["succeeded"], 1);
    assert_eq!(payload["job"]["failed"], 0);
    assert!(payload.get("artifacts").is_none());
    assert!(payload["findings"].as_array().is_some());
    let report = std::fs::read_to_string(payload["job"]["report"].as_str().unwrap()).unwrap();
    assert!(report.contains("继续任务"), "{report}");
    assert!(report.contains("日志格式"), "{report}");

    // The same id is now finished and can no longer be resumed.
    let output = fnet(home.path(), &["--resume", job_id, "--json"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr_text(&output).contains("任务不可恢复或不存在"),
        "{}",
        stderr_text(&output)
    );

    let output = fnet(
        home.path(),
        &["--resume", "fedcba9876543210", "--json"],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr_text(&output).contains("任务不可恢复或不存在"));
}

// ---------------------------------------------------------------------------
// MCP stdio
// ---------------------------------------------------------------------------

#[test]
fn mcp_stdio_cli_handles_initialize_tools_and_analyze() {
    let home = tempfile::tempdir().unwrap();
    let log = home.path().join("mcp.log");
    std::fs::write(
        &log,
        "2026-01-02T03:04:05Z info flag{mcp_stdio_ok}\n\
         2026-01-02T03:04:06Z info client_ip=10.0.0.7 server=web01 GET / HTTP/1.1\n",
    )
    .unwrap();
    let log_arg = log.to_string_lossy().to_string();
    let requests = [
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "list_features", "arguments": {}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "analyze", "arguments": {
                "pcap_path": log_arg, "features": ["checkBox_61", "checkBox_64"]
            }}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "get_findings", "arguments": {}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {"name": "list_jobs", "arguments": {"limit": 5}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "get_report", "arguments": {}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 8, "method": "tools/call",
            "params": {"name": "decode", "arguments": {
                "text": "ZmxhZ3ttY3Bfc3RkaW9fZGVjb2RlfQ=="
            }}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "set_annotation", "arguments": {
                "seq": 1, "status": "confirmed", "note": "mcp stdio note"
            }}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 10, "method": "tools/call",
            "params": {"name": "get_annotations", "arguments": {}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": {"name": "get_topology", "arguments": {}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 12, "method": "tools/call",
            "params": {"name": "set_annotation", "arguments": {"seq": 0}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 13, "method": "tools/call",
            "params": {"name": "get_annotations", "arguments": {
                "job_id": "0123456789abcdef"
            }}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 14, "method": "tools/call",
            "params": {"name": "get_stats", "arguments": {"sub": "hierarchy"}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 15, "method": "tools/call",
            "params": {"name": "get_log", "arguments": {"limit": 100}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 16, "method": "tools/call",
            "params": {"name": "list_artifacts", "arguments": {}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 17, "method": "tools/call",
            "params": {"name": "get_artifact", "arguments": {"path": "report.txt"}}
        }),
    ];
    let mut child = Command::new(env!("CARGO_BIN_EXE_fnet"))
        .current_dir(repo_root())
        .env("FNET_HOME", home.path())
        .env_remove("FNET_ASSETS")
        .args(["--mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn fnet --mcp");
    {
        let stdin = child.stdin.as_mut().unwrap();
        for request in &requests {
            writeln!(stdin, "{}", serde_json::to_string(request).unwrap()).unwrap();
        }
    }
    let output = child.wait_with_output().expect("wait for mcp");
    assert!(
        output.status.success(),
        "mcp failed: {}",
        stderr_text(&output)
    );
    let lines: Vec<Value> = stdout_text(&output)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("valid JSON-RPC line"))
        .collect();
    assert_eq!(lines.len(), requests.len(), "{lines:?}");
    let by_id = |id: u64| -> Value {
        lines
            .iter()
            .find(|item| item["id"] == id)
            .unwrap_or_else(|| panic!("missing response id {id}: {lines:?}"))
            .clone()
    };
    assert_eq!(
        by_id(1)["result"]["protocolVersion"],
        fnet_web::mcp::PROTOCOL_VERSION
    );
    assert_eq!(by_id(1)["result"]["serverInfo"]["name"], "fnet");

    let tools = by_id(2)["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    assert_eq!(
        tools,
        vec![
            "list_features",
            "analyze",
            "get_findings",
            "get_packet",
            "follow_stream",
            "compare_jobs",
            "get_report",
            "resume_job",
            "list_jobs",
            "decode",
            "get_topology",
            "get_annotations",
            "set_annotation",
            "get_stats",
            "get_log",
            "list_artifacts",
            "get_artifact"
        ]
    );

    let features: Value = serde_json::from_str(
        by_id(3)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(features["count"], 57);

    let analyze: Value = serde_json::from_str(
        by_id(4)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(analyze["ok"], true, "{analyze}");
    assert_eq!(analyze["status"], "done");
    assert_eq!(analyze["pcap_name"], "mcp.log");
    assert!(analyze["findings_count"].as_u64().unwrap() >= 1);
    let job_id = analyze["job_id"].as_str().unwrap().to_string();

    let findings: Value = serde_json::from_str(
        by_id(5)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(findings["ok"], true, "{findings}");
    assert_eq!(findings["job_id"], job_id);
    assert!(findings["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["kind"] == "flag"));

    let jobs: Value = serde_json::from_str(
        by_id(6)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(jobs["ok"], true);
    assert!(jobs["count"].as_u64().unwrap() >= 1);
    assert_eq!(jobs["limit"], 5);

    let report: Value = serde_json::from_str(
        by_id(7)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["format"], "markdown");
    assert!(report["content"].as_str().unwrap().contains("Fnet 分析报告"));

    let decoded: Value = serde_json::from_str(
        by_id(8)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(decoded["ok"], true, "{decoded}");
    assert_eq!(by_id(8)["result"]["isError"], false);
    assert!(decoded["flags"]
        .as_array()
        .unwrap()
        .iter()
        .any(|flag| flag == "flag{mcp_stdio_decode}"));

    let saved: Value = serde_json::from_str(
        by_id(9)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(by_id(9)["result"]["isError"], false);
    assert_eq!(saved["ok"], true, "{saved}");
    assert_eq!(saved["text"], "已保存结果 #1 的标注");
    assert_eq!(saved["annotations"]["1"]["status"], "confirmed");
    assert_eq!(saved["annotations"]["1"]["note"], "mcp stdio note");

    let annotations: Value = serde_json::from_str(
        by_id(10)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(by_id(10)["result"]["isError"], false);
    assert_eq!(annotations["ok"], true, "{annotations}");
    assert_eq!(annotations["job"], job_id);
    assert_eq!(annotations["annotations"]["1"]["status"], "confirmed");

    let topology: Value = serde_json::from_str(
        by_id(11)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(by_id(11)["result"]["isError"], false);
    assert_eq!(topology["ok"], true, "{topology}");
    assert_eq!(topology["job"], job_id);
    let nodes = topology["nodes"].as_array().unwrap();
    assert!(nodes.iter().any(|node| node["id"] == "10.0.0.7"), "{topology}");
    assert!(nodes.iter().any(|node| node["id"] == "web01"), "{topology}");
    assert!(!topology["links"].as_array().unwrap().is_empty(), "{topology}");
    assert!(topology["text"].as_str().unwrap().contains("个节点"));

    let invalid_seq: Value = serde_json::from_str(
        by_id(12)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(by_id(12)["result"]["isError"], true);
    assert_eq!(invalid_seq["ok"], false);
    assert_eq!(invalid_seq["error"], "seq 必须是正整数");

    let missing_job: Value = serde_json::from_str(
        by_id(13)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(by_id(13)["result"]["isError"], true);
    assert_eq!(missing_job["ok"], false);
    assert_eq!(missing_job["error"], "任务不存在");

    let stats: Value = serde_json::from_str(
        by_id(14)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(by_id(14)["result"]["isError"], false);
    assert_eq!(stats, by_id(14)["result"]["structuredContent"]);
    assert_eq!(stats["ok"], true, "{stats}");
    assert_eq!(stats["kind"], "log");
    assert!(stats["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["label"] == "info" && item["frames"] == 2));

    let log: Value = serde_json::from_str(
        by_id(15)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(by_id(15)["result"]["isError"], false);
    assert_eq!(log, by_id(15)["result"]["structuredContent"]);
    assert_eq!(log["ok"], true, "{log}");
    assert_eq!(log["job_id"], job_id);
    assert!(!log["lines"].as_array().unwrap().is_empty(), "{log}");
    assert_eq!(log["lines"], log["logs"]);
    assert!(log["lines"]
        .as_array()
        .unwrap()
        .iter()
        .all(|line| line["seq"].is_u64()
            && line["time"].is_string()
            && line["level"].is_string()
            && line["tag"].is_string()
            && line["text"].is_string()));

    let artifacts: Value = serde_json::from_str(
        by_id(16)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(by_id(16)["result"]["isError"], false);
    assert_eq!(artifacts, by_id(16)["result"]["structuredContent"]);
    assert_eq!(artifacts["ok"], true, "{artifacts}");
    assert_eq!(artifacts["job_id"], job_id);
    assert!(artifacts["artifacts"].is_array(), "{artifacts}");

    let artifact: Value = serde_json::from_str(
        by_id(17)["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(by_id(17)["result"]["isError"], false);
    assert_eq!(artifact, by_id(17)["result"]["structuredContent"]);
    assert_eq!(artifact["ok"], true, "{artifact}");
    assert_eq!(artifact["job_id"], job_id);
    assert_eq!(artifact["path"], "report.txt");
    assert_eq!(artifact["name"], "report.txt");
    assert_eq!(artifact["encoding"], "text");
    assert_eq!(artifact["truncated"], false);
    assert!(artifact["content"]
        .as_str()
        .unwrap()
        .contains("Fnet 分析报告"));
}
