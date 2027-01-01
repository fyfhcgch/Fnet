//! MCP tool contract tests (function-level JSON-RPC dispatch).

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::*;
use fnet_core::tshark::find_tool;
use fnet_web::mcp::{McpServer, MCP_LIST_JOBS_DEFAULT, MCP_LIST_JOBS_MAX, PROTOCOL_VERSION};
use serde_json::{json, Value};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("tests")
        .join("data")
        .join(name)
}

fn tshark_available() -> bool {
    find_tool("tshark", "").is_some()
}

fn server_with(
    state: &fnet_web::AppState,
    default_pcap: String,
    default_features: Option<Vec<String>>,
) -> McpServer {
    McpServer::new(
        Arc::new(state.config.lock().clone()),
        state.toolbox.clone(),
        state.jobs.clone(),
        default_pcap,
        default_features,
    )
}

fn call_tool(server: &mut McpServer, name: &str, arguments: Value) -> Value {
    let response = server
        .handle_message(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}
        }))
        .unwrap();
    assert!(response.get("error").is_none(), "{response}");
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing content text: {response}"));
    serde_json::from_str(text).unwrap()
}

#[test]
fn mcp_tool_schemas_protocol_errors_and_notifications() {
    let (_dir, state) = test_state();
    let mut server = server_with(&state, String::new(), None);

    let response = server
        .handle_message(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
        .unwrap();
    assert_eq!(response["result"]["protocolVersion"], PROTOCOL_VERSION);
    assert_eq!(response["result"]["serverInfo"]["name"], "fnet");
    assert_eq!(response["result"]["serverInfo"]["version"], fnet_core::VERSION);
    assert_eq!(response["result"]["capabilities"]["tools"]["listChanged"], false);
    assert!(response["result"]["instructions"]
        .as_str()
        .unwrap()
        .contains("follow_stream"));
    assert!(server
        .handle_message(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .is_none());
    let ping = server
        .handle_message(json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
        .unwrap();
    assert_eq!(ping["result"], json!({}));

    let response = server.handle_message(json!("not an object")).unwrap();
    assert_eq!(response["error"]["code"], -32600);
    assert_eq!(response["error"]["message"], "消息必须是 JSON 对象");

    let response = server
        .handle_message(json!({"jsonrpc": "2.0", "id": 3, "method": "nope"}))
        .unwrap();
    assert_eq!(response["error"]["code"], -32601);
    assert!(response["error"]["message"].as_str().unwrap().contains("未知方法: nope"));

    let tools = server
        .handle_message(json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}))
        .unwrap();
    let tools = tools["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 9);
    let by_name = |name: &str| -> &Value {
        tools
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap_or_else(|| panic!("missing tool {name}"))
    };
    for tool in tools {
        assert!(tool["description"].as_str().map(|s| !s.is_empty()).unwrap_or(false));
        assert_eq!(tool["inputSchema"]["type"], "object");
    }
    let analyze = by_name("analyze");
    for key in ["pcap_path", "features", "params", "shards"] {
        assert!(analyze["inputSchema"]["properties"].get(key).is_some(), "{key}");
    }
    assert_eq!(by_name("get_packet")["inputSchema"]["required"], json!(["frame"]));
    let follow_stream = by_name("follow_stream");
    assert_eq!(
        follow_stream["inputSchema"]["required"],
        json!(["job", "frame"])
    );
    assert_eq!(follow_stream["inputSchema"]["properties"]["job"]["type"], "string");
    assert_eq!(
        follow_stream["inputSchema"]["properties"]["frame"]["type"],
        json!(["string", "integer"])
    );
    assert_eq!(
        follow_stream["inputSchema"]["properties"]["format"]["enum"],
        json!(["ascii", "raw"])
    );
    assert_eq!(
        by_name("compare_jobs")["inputSchema"]["required"],
        json!(["base", "target"])
    );
    assert_eq!(
        by_name("get_report")["inputSchema"]["properties"]["format"]["enum"],
        json!(["markdown", "html", "txt"])
    );
    assert!(by_name("list_jobs")["inputSchema"]["properties"]["limit"].is_object());

    let response = server
        .handle_message(json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "nope", "arguments": {}}
        }))
        .unwrap();
    assert_eq!(response["error"]["code"], -32602);
    assert!(response["error"]["message"]
        .as_str()
        .unwrap()
        .contains("未知工具: nope"));

    let response = server
        .handle_message(json!({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": []
        }))
        .unwrap();
    assert_eq!(response["result"]["isError"], true);
    assert_eq!(response["result"]["content"][0]["text"], "params 必须是对象");

    let missing = call_tool(&mut server, "analyze", json!({}));
    assert_eq!(missing["ok"], false);
    assert!(missing["error"]
        .as_str()
        .unwrap()
        .contains("缺少 pcap_path"));

    let features = call_tool(&mut server, "list_features", json!({}));
    assert_eq!(features["ok"], true);
    assert_eq!(features["count"], 57);
    assert_eq!(features["features"].as_array().unwrap().len(), 57);
    assert!(features["features"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == "checkBox_61"
            && item["handler"] == "logs.summary"
            && item["category"] == "log"
            && item["category_name"] == "日志分析"));

    assert!(server.handle_line("   ").is_none());
    let parse_error: Value = serde_json::from_str(&server.handle_line("{oops").unwrap()).unwrap();
    assert_eq!(parse_error["error"]["code"], -32700);
    let line: Value = serde_json::from_str(
        &server
            .handle_line(r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(line["id"], 9);
    assert_eq!(line["result"], json!({}));
}

#[test]
fn mcp_analyze_validation_defaults_and_feature_forms() {
    let (dir, state) = test_state();
    let log = write_log(
        dir.path(),
        "mcp_analyze.log",
        "2026-01-02T03:04:05Z info flag{mcp_default_ok}\n",
    );
    let log_arg = log.to_string_lossy().to_string();
    let mut server = server_with(
        &state,
        log_arg.clone(),
        Some(vec!["checkBox_61".to_string()]),
    );

    // Defaults from the server constructor (preloaded pcap + default features).
    let summary = call_tool(&mut server, "analyze", json!({}));
    assert_eq!(summary["ok"], true, "{summary}");
    assert_eq!(summary["status"], "done");
    assert_eq!(summary["pcap_name"], "mcp_analyze.log");
    assert_eq!(summary["features"], json!(["checkBox_61"]));
    assert_eq!(summary["succeeded"], 1);
    assert_eq!(summary["failed"], 0);
    assert_eq!(summary["error"], "");
    assert!(summary["findings_count"].as_u64().unwrap() >= 1);
    assert!(summary["report"].as_str().map(|p| std::path::Path::new(p).is_file()).unwrap_or(false));
    assert!(summary["report_markdown"].as_str().map(|p| std::path::Path::new(p).is_file()).unwrap_or(false));
    assert!(summary["report_html"].as_str().map(|p| std::path::Path::new(p).is_file()).unwrap_or(false));
    let first_id = summary["job_id"].as_str().unwrap().to_string();
    assert_eq!(server.last_job_id, first_id);

    // Omitting features falls back to the server defaults.
    let summary = call_tool(&mut server, "analyze", json!({"pcap_path": log_arg}));
    assert_eq!(summary["ok"], true, "{summary}");
    assert_eq!(summary["features"], json!(["checkBox_61"]));

    // The `pcap` alias and comma-separated features string are accepted.
    let summary = call_tool(
        &mut server,
        "analyze",
        json!({"pcap": log_arg, "features": "checkBox_61, checkBox_64"}),
    );
    assert_eq!(summary["ok"], true, "{summary}");
    assert_eq!(
        summary["features"],
        json!(["checkBox_61", "checkBox_64"])
    );
    assert_eq!(summary["succeeded"], 2);
    let findings = summary["findings"].as_array().unwrap();
    assert!(findings.iter().any(|item| item["kind"] == "flag"));

    let missing = call_tool(
        &mut server,
        "analyze",
        json!({"pcap_path": "/definitely/no/such/file.pcap"}),
    );
    assert_eq!(missing["ok"], false);
    assert!(missing["error"]
        .as_str()
        .unwrap()
        .starts_with("输入文件不存在: "));

    let binary = dir.path().join("bad.exe");
    std::fs::write(&binary, [0u8, 1, 2, 3, 0xff, 0xfe]).unwrap();
    let unsupported = call_tool(
        &mut server,
        "analyze",
        json!({"pcap_path": binary.to_string_lossy()}),
    );
    assert_eq!(unsupported["ok"], false);
    assert!(
        unsupported["error"]
            .as_str()
            .unwrap()
            .contains("不支持的输入文件类型: .exe"),
        "{unsupported}"
    );
}

#[test]
fn mcp_findings_report_jobs_compare_and_resume_contracts() {
    let (dir, state) = test_state();
    let log_a = write_log(
        dir.path(),
        "mcp_a.log",
        "2026-01-02T03:04:05Z info flag{mcp_compare_a}\n",
    );
    let log_b = write_log(
        dir.path(),
        "mcp_b.log",
        "2026-01-02T03:04:05Z warn flag{mcp_compare_b} password=secret\n",
    );
    let mut server = server_with(&state, String::new(), None);

    let summary_a = call_tool(
        &mut server,
        "analyze",
        json!({"pcap_path": log_a.to_string_lossy(), "features": ["checkBox_61", "checkBox_64"]}),
    );
    assert_eq!(summary_a["ok"], true, "{summary_a}");
    let job_a = summary_a["job_id"].as_str().unwrap().to_string();
    let summary_b = call_tool(
        &mut server,
        "analyze",
        json!({"pcap_path": log_b.to_string_lossy(), "features": ["checkBox_61", "checkBox_64"]}),
    );
    assert_eq!(summary_b["ok"], true, "{summary_b}");
    let job_b = summary_b["job_id"].as_str().unwrap().to_string();
    assert_ne!(job_a, job_b);

    // get_findings defaults to the most recent job and supports filters.
    let findings = call_tool(&mut server, "get_findings", json!({}));
    assert_eq!(findings["ok"], true, "{findings}");
    assert_eq!(findings["job_id"], job_b);
    assert!(findings["total"].as_u64().unwrap() >= 1);
    assert!(findings["findings"].is_array());
    assert!(findings["kinds"].is_object());
    assert!(findings["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["kind"] == "flag"
            && item["summary"].as_str().unwrap_or("").contains("mcp_compare_b")));

    let flags = call_tool(
        &mut server,
        "get_findings",
        json!({"job_id": job_a, "kind": "flag"}),
    );
    assert_eq!(flags["ok"], true, "{flags}");
    assert_eq!(flags["job_id"], job_a);
    assert!(!flags["findings"].as_array().unwrap().is_empty());
    assert!(flags["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["kind"] == "flag"));

    let queried = call_tool(
        &mut server,
        "get_findings",
        json!({"job_id": job_a, "query": "mcp_compare_a"}),
    );
    assert!(queried["count"].as_u64().unwrap() >= 1, "{queried}");

    let limited = call_tool(
        &mut server,
        "get_findings",
        json!({"job_id": job_a, "level": "good", "limit": 1}),
    );
    assert_eq!(limited["ok"], true, "{limited}");
    assert!(limited["findings"].as_array().unwrap().len() <= 1);
    assert_eq!(
        limited["truncated"],
        json!(limited["count"].as_u64().unwrap() > 1)
    );

    let missing = call_tool(
        &mut server,
        "get_findings",
        json!({"job_id": "0123456789abcdef"}),
    );
    assert_eq!(missing["ok"], false);
    assert_eq!(missing["error"], "任务不存在: 0123456789abcdef");

    // get_report formats, sections, max_chars and error paths.
    let md = call_tool(&mut server, "get_report", json!({}));
    assert_eq!(md["ok"], true, "{md}");
    assert_eq!(md["job_id"], job_b);
    assert_eq!(md["format"], "markdown");
    assert_eq!(md["sections_applied"], true);
    assert_eq!(md["truncated"], false);
    assert!(md["content"].as_str().unwrap().contains("# Fnet 分析报告"));
    assert!(md["filename"].as_str().unwrap().ends_with(".md"));
    assert!(md["report_path"].as_str().unwrap().ends_with("report.md"));

    let html = call_tool(&mut server, "get_report", json!({"format": "html"}));
    assert_eq!(html["ok"], true, "{html}");
    assert_eq!(html["format"], "html");
    assert!(html["content"].as_str().unwrap().contains("<!doctype html>"));
    assert!(html["content_type"].as_str().unwrap().contains("text/html"));
    assert!(html["filename"].as_str().unwrap().ends_with(".html"));

    let txt = call_tool(&mut server, "get_report", json!({"format": "txt"}));
    assert_eq!(txt["ok"], true, "{txt}");
    assert_eq!(txt["format"], "txt");
    assert_eq!(txt["sections_applied"], false);
    assert_eq!(txt["note"], "");
    assert!(!txt["content"].as_str().unwrap().is_empty());
    let txt_filtered = call_tool(
        &mut server,
        "get_report",
        json!({"format": "txt", "sections": "summary"}),
    );
    assert_eq!(txt_filtered["ok"], true, "{txt_filtered}");
    assert_eq!(txt_filtered["sections_applied"], false);
    assert!(txt_filtered["note"]
        .as_str()
        .unwrap()
        .contains("不支持按章节筛选"));

    let sections = call_tool(
        &mut server,
        "get_report",
        json!({"job_id": job_a, "format": "md", "sections": "summary,findings"}),
    );
    assert_eq!(sections["ok"], true, "{sections}");
    assert_eq!(sections["sections"], json!(["summary", "findings"]));
    let content = sections["content"].as_str().unwrap();
    assert!(content.contains("## 概要"), "{content}");
    assert!(content.contains("## 关键发现"), "{content}");
    assert!(!content.contains("## 完整日志"), "{content}");

    let unknown_section = call_tool(
        &mut server,
        "get_report",
        json!({"sections": ["summary", "bogus"]}),
    );
    assert_eq!(unknown_section["ok"], false);
    let error = unknown_section["error"].as_str().unwrap();
    assert!(error.contains("未知报告章节") && error.contains("bogus"), "{error}");

    let bad_sections = call_tool(&mut server, "get_report", json!({"sections": 123}));
    assert_eq!(bad_sections["ok"], false);
    assert_eq!(bad_sections["error"], "sections 必须是逗号分隔字符串或字符串数组");

    let truncated = call_tool(&mut server, "get_report", json!({"max_chars": 30}));
    assert_eq!(truncated["ok"], true, "{truncated}");
    assert_eq!(truncated["truncated"], true);
    assert_eq!(truncated["max_chars"], 30);
    assert_eq!(truncated["returned_chars"], 30);
    assert!(truncated["total_chars"].as_u64().unwrap() > 30);
    assert_eq!(truncated["content"].as_str().unwrap().chars().count(), 30);
    assert!(truncated["truncation_note"].as_str().unwrap().contains("已截断"));

    for bad_max in [json!(0), json!(-5), json!("abc")] {
        let result = call_tool(&mut server, "get_report", json!({"max_chars": bad_max}));
        assert_eq!(result["ok"], false, "max_chars={bad_max}: {result}");
        assert_eq!(result["error"], "max_chars 必须是正整数");
    }

    let bad_format = call_tool(&mut server, "get_report", json!({"format": "pdf"}));
    assert_eq!(bad_format["ok"], false);
    assert!(bad_format["error"].as_str().unwrap().contains("不支持的报告格式"));

    let missing_report = call_tool(
        &mut server,
        "get_report",
        json!({"job_id": "0123456789abcdef"}),
    );
    assert_eq!(missing_report["ok"], false);
    assert_eq!(missing_report["error"], "任务不存在: 0123456789abcdef");
    let missing_txt = call_tool(
        &mut server,
        "get_report",
        json!({"job_id": "0123456789abcdef", "format": "txt"}),
    );
    assert_eq!(missing_txt["ok"], false);
    assert_eq!(missing_txt["error"], "任务不存在: 0123456789abcdef");

    // get_packet error path for unknown job.
    let packet = call_tool(
        &mut server,
        "get_packet",
        json!({"job_id": "0123456789abcdef", "frame": 1}),
    );
    assert_eq!(packet["ok"], false);
    assert_eq!(packet["error"], "任务的流量包不可用: 0123456789abcdef");

    // compare_jobs.
    let compared = call_tool(
        &mut server,
        "compare_jobs",
        json!({"base": job_a, "target": job_b}),
    );
    assert_eq!(compared["ok"], true, "{compared}");
    assert_eq!(compared["base"], job_a);
    assert_eq!(compared["target"], job_b);
    assert_eq!(compared["base_name"], "mcp_a.log");
    assert_eq!(compared["target_name"], "mcp_b.log");
    let added = compared["added"].as_array().unwrap();
    assert!(
        added
            .iter()
            .any(|item| item["kind"] == "flag"
                && item["summary"].as_str().unwrap_or("").contains("mcp_compare_b")),
        "{added:?}"
    );
    assert_eq!(
        compared["counts"]["added"].as_u64().unwrap() as usize,
        added.len()
    );
    assert!(compared["kinds"]["added"].is_object());
    assert!(compared["truncated"].is_boolean());

    let no_ids = call_tool(&mut server, "compare_jobs", json!({}));
    assert_eq!(no_ids["ok"], false);
    assert_eq!(no_ids["error"], "需要 base 和 target 任务 ID");
    let missing_compare = call_tool(
        &mut server,
        "compare_jobs",
        json!({"base": job_a, "target": "0123456789abcdef"}),
    );
    assert_eq!(missing_compare["ok"], false);
    let error = missing_compare["error"].as_str().unwrap();
    assert!(error.contains("任务不存在") && error.contains("target=0123456789abcdef"), "{error}");

    // list_jobs limits and clamping.
    let jobs = call_tool(&mut server, "list_jobs", json!({}));
    assert_eq!(jobs["ok"], true, "{jobs}");
    assert_eq!(jobs["limit"], MCP_LIST_JOBS_DEFAULT);
    let entries = jobs["jobs"].as_array().unwrap();
    assert_eq!(jobs["count"].as_u64().unwrap() as usize, entries.len());
    assert!(entries.iter().any(|item| item["id"] == job_a));
    assert!(entries.iter().any(|item| item["id"] == job_b));
    for entry in entries {
        assert!(entry["id"].is_string());
        assert!(entry["status"].is_string());
        assert!(entry["pcap_name"].is_string());
    }
    let one = call_tool(&mut server, "list_jobs", json!({"limit": 1}));
    assert_eq!(one["limit"], 1);
    assert_eq!(one["jobs"].as_array().unwrap().len(), 1);
    let clamped = call_tool(&mut server, "list_jobs", json!({"limit": 9999}));
    assert_eq!(clamped["limit"], MCP_LIST_JOBS_MAX);
    let zero = call_tool(&mut server, "list_jobs", json!({"limit": 0}));
    assert_eq!(zero["limit"], 1);
    let bad = call_tool(&mut server, "list_jobs", json!({"limit": "abc"}));
    assert_eq!(bad["limit"], MCP_LIST_JOBS_DEFAULT);

    // resume_job rejects finished and unknown jobs with actionable errors.
    let finished = call_tool(&mut server, "resume_job", json!({"job_id": job_b}));
    assert_eq!(finished["ok"], false, "{finished}");
    assert!(finished["error"]
        .as_str()
        .unwrap()
        .contains("任务不可恢复（当前状态: done"));
    let unknown = call_tool(
        &mut server,
        "resume_job",
        json!({"job_id": "0123456789abcdef"}),
    );
    assert_eq!(unknown["ok"], false);
    assert_eq!(unknown["error"], "任务不可恢复或不存在: 0123456789abcdef");
}

#[test]
fn mcp_follow_stream_contracts() {
    if !tshark_available() {
        return;
    }
    let (dir, state) = test_state();
    let capture = dir.path().join("http_ntlm.pcap");
    std::fs::copy(fixture("http_ntlm.pcap"), &capture).unwrap();
    let mut server = server_with(&state, String::new(), None);

    let summary = call_tool(
        &mut server,
        "analyze",
        json!({
            "pcap_path": capture.to_string_lossy(),
            "features": ["checkBox_10"],
        }),
    );
    assert_eq!(summary["ok"], true, "{summary}");
    let job_id = summary["job_id"].as_str().unwrap().to_string();

    let ascii = call_tool(
        &mut server,
        "follow_stream",
        json!({"job": job_id, "frame": 1}),
    );
    assert_eq!(ascii["ok"], true, "{ascii}");
    assert_eq!(ascii["job"], job_id);
    assert_eq!(ascii["frame"], 1);
    assert_eq!(ascii["protocol"], "tcp");
    assert_eq!(ascii["stream"], 0);
    assert_eq!(ascii["format"], "ascii");
    assert_eq!(ascii["encoding"], "utf-8");
    assert_eq!(ascii["truncated"], false);
    assert_eq!(ascii["limit"], 4 * 1024 * 1024);
    let text = ascii["text"].as_str().unwrap();
    assert_eq!(ascii["bytes"], text.len() as u64);
    assert!(text.contains("Follow: tcp,ascii"), "{text}");
    assert!(text.contains("GET /admin/ HTTP/1.1"), "{text}");
    assert!(text.contains("flag{http_basic_auth}"), "{text}");

    let numeric_frame = call_tool(
        &mut server,
        "follow_stream",
        json!({"job": job_id, "frame": "1", "format": "ASCII"}),
    );
    assert_eq!(numeric_frame["ok"], true, "{numeric_frame}");
    assert_eq!(numeric_frame["frame"], 1);
    assert_eq!(numeric_frame["format"], "ascii");
    assert_eq!(numeric_frame["stream"], 0);

    let raw = call_tool(
        &mut server,
        "follow_stream",
        json!({"job": job_id, "frame": 1, "format": "raw"}),
    );
    assert_eq!(raw["ok"], true, "{raw}");
    assert_eq!(raw["job"], job_id);
    assert_eq!(raw["frame"], 1);
    assert_eq!(raw["protocol"], "tcp");
    assert_eq!(raw["stream"], 0);
    assert_eq!(raw["format"], "raw");
    assert_eq!(raw["encoding"], "hex");
    assert_eq!(raw["truncated"], false);
    let raw_text = raw["text"].as_str().unwrap();
    assert_eq!(raw["bytes"], raw_text.len() as u64);
    assert!(raw_text.contains("Follow: tcp,raw"), "{raw_text}");
    assert!(raw_text.contains("474554202f61646d696e2f"), "{raw_text}");

    let missing_job = call_tool(&mut server, "follow_stream", json!({"frame": 1}));
    assert_eq!(missing_job["ok"], false);
    assert_eq!(missing_job["error"], "缺少 job 参数");

    let unknown_job = call_tool(
        &mut server,
        "follow_stream",
        json!({"job": "0123456789abcdef", "frame": 1}),
    );
    assert_eq!(unknown_job["ok"], false);
    assert_eq!(unknown_job["error"], "任务不存在或流量包已被删除");

    let no_frame = call_tool(&mut server, "follow_stream", json!({"job": job_id}));
    assert_eq!(no_frame["ok"], false);
    assert_eq!(no_frame["error"], "帧号无效");
    for bad_frame in [json!(0), json!("abc"), json!(-3), json!(null)] {
        let result = call_tool(
            &mut server,
            "follow_stream",
            json!({"job": job_id, "frame": bad_frame}),
        );
        assert_eq!(result["ok"], false, "frame={bad_frame}: {result}");
        assert_eq!(result["error"], "帧号无效");
    }

    let bad_format = call_tool(
        &mut server,
        "follow_stream",
        json!({"job": job_id, "frame": 1, "format": "hex"}),
    );
    assert_eq!(bad_format["ok"], false);
    assert_eq!(bad_format["error"], "format 仅支持 ascii 或 raw");
    let bad_format_type = call_tool(
        &mut server,
        "follow_stream",
        json!({"job": job_id, "frame": 1, "format": 1}),
    );
    assert_eq!(bad_format_type["ok"], false);
    assert_eq!(bad_format_type["error"], "format 仅支持 ascii 或 raw");

    let response = server
        .handle_message(json!({
            "jsonrpc": "2.0", "id": 99, "method": "tools/call",
            "params": {
                "name": "follow_stream",
                "arguments": {"job": job_id, "frame": 1, "format": "hex"}
            }
        }))
        .unwrap();
    assert_eq!(response["result"]["isError"], true);
    let error_payload: Value = serde_json::from_str(
        response["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(error_payload["ok"], false);
    assert_eq!(error_payload["error"], "format 仅支持 ascii 或 raw");

    let missing_frame = call_tool(
        &mut server,
        "follow_stream",
        json!({"job": job_id, "frame": 99999}),
    );
    assert_eq!(missing_frame["ok"], false);
    assert_eq!(missing_frame["error"], "抓包中没有帧 99999");

    let dns_capture = dir.path().join("dns_arp_icmp.pcap");
    std::fs::copy(fixture("dns_arp_icmp.pcap"), &dns_capture).unwrap();
    let dns_summary = call_tool(
        &mut server,
        "analyze",
        json!({
            "pcap_path": dns_capture.to_string_lossy(),
            "features": ["checkBox_10"],
        }),
    );
    assert_eq!(dns_summary["ok"], true, "{dns_summary}");
    let dns_job = dns_summary["job_id"].as_str().unwrap().to_string();
    let udp = call_tool(
        &mut server,
        "follow_stream",
        json!({"job": dns_job, "frame": 1}),
    );
    assert_eq!(udp["ok"], true, "{udp}");
    assert_eq!(udp["protocol"], "udp");
    assert_eq!(udp["stream"], 0);
    assert!(udp["text"].as_str().unwrap().contains("Follow: udp,ascii"));
    let non_stream = call_tool(
        &mut server,
        "follow_stream",
        json!({"job": dns_job, "frame": 4}),
    );
    assert_eq!(non_stream["ok"], false, "{non_stream}");
    assert!(non_stream["error"]
        .as_str()
        .unwrap()
        .contains("不是 TCP/UDP"));

    let log = write_log(dir.path(), "mcp_stream.log", "2026-01-02T03:04:05Z info hello\n");
    let log_summary = call_tool(
        &mut server,
        "analyze",
        json!({"pcap_path": log.to_string_lossy(), "features": ["checkBox_61"]}),
    );
    assert_eq!(log_summary["ok"], true, "{log_summary}");
    let log_job = log_summary["job_id"].as_str().unwrap().to_string();
    let log_stream = call_tool(
        &mut server,
        "follow_stream",
        json!({"job": log_job, "frame": 1}),
    );
    assert_eq!(log_stream["ok"], false, "{log_stream}");
    assert!(log_stream["error"].as_str().unwrap().contains("无法读取抓包"));
}
