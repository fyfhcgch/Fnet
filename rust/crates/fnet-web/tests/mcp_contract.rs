//! MCP tool contract tests (function-level JSON-RPC dispatch).

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::http::StatusCode;
use common::*;
use fnet_core::tshark::find_tool;
use fnet_web::mcp::{
    McpServer, MCP_ARTIFACT_HARD_MAX_BYTES, MCP_ARTIFACT_MAX_BYTES, MCP_GET_LOG_DEFAULT,
    MCP_GET_LOG_MAX, MCP_LIST_JOBS_DEFAULT, MCP_LIST_JOBS_MAX, PROTOCOL_VERSION,
};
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
    let result = call_tool_response(server, name, arguments);
    let text = result["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing content text: {result}"));
    serde_json::from_str(text).unwrap()
}

fn call_tool_response(server: &mut McpServer, name: &str, arguments: Value) -> Value {
    let response = server
        .handle_message(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}
        }))
        .unwrap();
    assert!(response.get("error").is_none(), "{response}");
    response["result"].clone()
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
    assert!(response["result"]["instructions"]
        .as_str()
        .unwrap()
        .contains("decode"));
    assert!(response["result"]["instructions"]
        .as_str()
        .unwrap()
        .contains("get_topology"));
    assert!(response["result"]["instructions"]
        .as_str()
        .unwrap()
        .contains("set_annotation"));
    assert!(response["result"]["instructions"]
        .as_str()
        .unwrap()
        .contains("get_stats"));
    assert!(response["result"]["instructions"]
        .as_str()
        .unwrap()
        .contains("get_log"));
    assert!(response["result"]["instructions"]
        .as_str()
        .unwrap()
        .contains("list_artifacts"));
    assert!(response["result"]["instructions"]
        .as_str()
        .unwrap()
        .contains("get_artifact"));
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
    assert_eq!(tools.len(), 17);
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
    let decode = by_name("decode");
    assert_eq!(decode["inputSchema"]["required"], json!(["text"]));
    assert_eq!(decode["inputSchema"]["properties"]["text"]["type"], "string");
    assert_eq!(
        decode["inputSchema"]["properties"]["mode"]["enum"],
        json!([
            "auto", "base64", "base32", "hex", "url", "rot13", "gbk", "gzip", "zlib"
        ])
    );
    let get_topology = by_name("get_topology");
    assert_eq!(get_topology["inputSchema"]["properties"]["job_id"]["type"], "string");
    assert!(get_topology["inputSchema"].get("required").is_none());
    let get_annotations = by_name("get_annotations");
    assert_eq!(
        get_annotations["inputSchema"]["properties"]["job_id"]["type"],
        "string"
    );
    assert!(get_annotations["inputSchema"].get("required").is_none());
    let set_annotation = by_name("set_annotation");
    assert_eq!(set_annotation["inputSchema"]["required"], json!(["seq"]));
    assert_eq!(
        set_annotation["inputSchema"]["properties"]["seq"]["type"],
        "integer"
    );
    assert_eq!(
        set_annotation["inputSchema"]["properties"]["status"]["enum"],
        json!(["confirmed", "false_positive", "starred", ""])
    );
    assert_eq!(
        set_annotation["inputSchema"]["properties"]["note"]["type"],
        "string"
    );
    let get_stats = by_name("get_stats");
    assert_eq!(get_stats["inputSchema"]["required"], json!(["sub"]));
    assert_eq!(
        get_stats["inputSchema"]["properties"]["job_id"]["type"],
        "string"
    );
    assert_eq!(
        get_stats["inputSchema"]["properties"]["sub"]["enum"],
        json!([
            "ports",
            "http_uri",
            "ip",
            "hierarchy",
            "timeline",
            "topology",
            "protocol",
            "timeline_packets",
            "entities"
        ])
    );
    for key in [
        "buckets",
        "limit",
        "protocol",
        "start",
        "end",
        "dimension",
        "success_regex",
        "fail_regex",
        "subnet_prefix",
    ] {
        assert!(
            get_stats["inputSchema"]["properties"].get(key).is_some(),
            "missing get_stats property {key}"
        );
    }
    let get_log = by_name("get_log");
    assert!(get_log["inputSchema"].get("required").is_none());
    for key in ["job_id", "since", "limit", "level", "query"] {
        assert!(
            get_log["inputSchema"]["properties"].get(key).is_some(),
            "missing get_log property {key}"
        );
    }
    assert_eq!(
        get_log["inputSchema"]["properties"]["job_id"]["type"],
        "string"
    );
    assert_eq!(
        get_log["inputSchema"]["properties"]["since"]["type"],
        "integer"
    );
    assert_eq!(
        get_log["inputSchema"]["properties"]["limit"]["type"],
        "integer"
    );
    assert_eq!(
        get_log["inputSchema"]["properties"]["level"]["enum"],
        json!(["debug", "info", "warn", "error"])
    );
    assert_eq!(
        get_log["inputSchema"]["properties"]["query"]["type"],
        "string"
    );
    let list_artifacts = by_name("list_artifacts");
    assert!(list_artifacts["inputSchema"].get("required").is_none());
    assert_eq!(
        list_artifacts["inputSchema"]["properties"]["job_id"]["type"],
        "string"
    );
    let get_artifact = by_name("get_artifact");
    assert_eq!(get_artifact["inputSchema"]["required"], json!(["path"]));
    for key in ["job_id", "path", "encoding", "max_bytes"] {
        assert!(
            get_artifact["inputSchema"]["properties"].get(key).is_some(),
            "missing get_artifact property {key}"
        );
    }
    assert_eq!(
        get_artifact["inputSchema"]["properties"]["path"]["type"],
        "string"
    );
    assert_eq!(
        get_artifact["inputSchema"]["properties"]["encoding"]["enum"],
        json!(["auto", "text", "base64"])
    );
    assert_eq!(
        get_artifact["inputSchema"]["properties"]["max_bytes"]["type"],
        "integer"
    );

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

    for (tool, arguments) in [
        ("get_topology", json!({})),
        ("get_annotations", json!({})),
        ("set_annotation", json!({"seq": 1})),
        ("get_stats", json!({"sub": "timeline"})),
        ("get_log", json!({})),
        ("list_artifacts", json!({})),
        ("get_artifact", json!({"path": "flag.txt"})),
    ] {
        let result = call_tool(&mut server, tool, arguments);
        assert_eq!(result["ok"], false, "{tool}: {result}");
        assert_eq!(result["error"], "没有可用任务（先调用 analyze）", "{tool}");
    }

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

#[test]
fn mcp_decode_contracts() {
    use base64::Engine;
    use std::io::Write;

    let (_dir, state) = test_state();
    let mut server = server_with(&state, String::new(), None);

    // Auto mode mirrors POST /api/decode: full candidate scan plus flags.
    let auto_b64 = base64::engine::general_purpose::STANDARD.encode("flag{mcp_decode_auto}");
    let result = call_tool_response(&mut server, "decode", json!({"text": auto_b64}));
    assert_eq!(result["isError"], false, "{result}");
    let content: Value =
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(content, result["structuredContent"]);
    assert_eq!(content["ok"], true, "{content}");
    assert!(content["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["label"] == "Base64"
            && item["value"]
                .as_str()
                .unwrap_or("")
                .contains("flag{mcp_decode_auto}")));
    assert!(content["flags"]
        .as_array()
        .unwrap()
        .iter()
        .any(|flag| flag == "flag{mcp_decode_auto}"));
    assert!(content["text"]
        .as_str()
        .unwrap()
        .contains("[Base64]\nflag{mcp_decode_auto}"));

    // Explicit modes return the same response shape as /api/decode.
    let base64_input = base64::engine::general_purpose::STANDARD.encode("flag{mcp_decode_mode}");
    let hex_input = hex::encode("flag{mcp_decode_hex}");
    let cases = [
        ("base64", base64_input.as_str(), "Base64", "flag{mcp_decode_mode}"),
        ("HEX", hex_input.as_str(), "Hex", "flag{mcp_decode_hex}"),
        ("url", "flag%7Bmcp_decode_url%7D", "URL", "flag{mcp_decode_url}"),
        ("rot13", "synt{zpc_qrpbqr_ebg13}", "ROT13", "flag{mcp_decode_rot13}"),
        ("base32", "MZXW6YTBOI======", "Base32", "foobar"),
        ("gbk", "\u{ba}\u{c3}", "GBK", "好"),
    ];
    for (mode, input, label, expected) in cases {
        let result = call_tool_response(
            &mut server,
            "decode",
            json!({"text": input, "mode": mode}),
        );
        assert_eq!(result["isError"], false, "mode={mode}: {result}");
        let content: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(content, result["structuredContent"], "mode={mode}");
        assert_eq!(content["ok"], true, "mode={mode}: {content}");
        let candidates = content["candidates"].as_array().unwrap();
        assert_eq!(candidates.len(), 1, "mode={mode}: {candidates:?}");
        assert_eq!(candidates[0]["label"], label, "mode={mode}: {candidates:?}");
        assert!(candidates[0]["value"]
            .as_str()
            .unwrap_or("")
            .contains(expected), "mode={mode}: {candidates:?}");
        assert_eq!(
            content["text"].as_str().unwrap(),
            format!("[{label}]\n{}", candidates[0]["value"].as_str().unwrap()),
            "mode={mode}"
        );
    }

    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(b"flag{mcp_decode_gzip}").unwrap();
    let gzip_b64 = base64::engine::general_purpose::STANDARD.encode(gz.finish().unwrap());
    for (mode, expected_label, expected_flag) in [
        ("gzip", "Gzip", "flag{mcp_decode_gzip}"),
        ("GZIP", "Gzip", "flag{mcp_decode_gzip}"),
    ] {
        let content = call_tool(
            &mut server,
            "decode",
            json!({"text": gzip_b64, "mode": mode}),
        );
        assert_eq!(content["ok"], true, "mode={mode}: {content}");
        assert!(content["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["label"] == expected_label
                && item["value"].as_str().unwrap_or("").contains(expected_flag)));
        assert!(content["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag == expected_flag));
    }
    let auto_gzip = call_tool(&mut server, "decode", json!({"text": gzip_b64}));
    assert_eq!(auto_gzip["ok"], true, "{auto_gzip}");
    assert!(auto_gzip["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["label"] == "Gzip"
            && item["value"]
                .as_str()
                .unwrap_or("")
                .contains("flag{mcp_decode_gzip}")));

    let mut zl = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    zl.write_all(b"flag{mcp_decode_zlib}").unwrap();
    let zlib_b64 = base64::engine::general_purpose::STANDARD.encode(zl.finish().unwrap());
    let zlib = call_tool(
        &mut server,
        "decode",
        json!({"text": zlib_b64, "mode": "zlib"}),
    );
    assert_eq!(zlib["ok"], true, "{zlib}");
    assert!(zlib["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["label"] == "Zlib"
            && item["value"]
                .as_str()
                .unwrap_or("")
                .contains("flag{mcp_decode_zlib}")));

    // Error paths: missing/invalid text, invalid mode, oversized input, decode failures.
    let error_cases = [
        (json!({}), "缺少 text 参数"),
        (json!({"text": null}), "缺少 text 参数"),
        (json!({"text": 123}), "text 必须是字符串"),
        (json!({"text": ""}), "text 不能为空"),
        (json!({"text": "   "}), "text 不能为空"),
    ];
    for (arguments, expected) in error_cases {
        let result = call_tool_response(&mut server, "decode", arguments.clone());
        assert_eq!(result["isError"], true, "{arguments}: {result}");
        let payload: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload, result["structuredContent"], "{arguments}");
        assert_eq!(payload["ok"], false, "{arguments}: {payload}");
        assert_eq!(payload["error"], expected, "{arguments}: {payload}");
    }

    for bad_mode in [json!("rot47"), json!(1), json!(["base64"])] {
        let result = call_tool_response(
            &mut server,
            "decode",
            json!({"text": "Zm9v", "mode": bad_mode}),
        );
        assert_eq!(result["isError"], true, "mode={bad_mode}: {result}");
        let payload: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload, result["structuredContent"]);
        assert_eq!(payload["ok"], false, "mode={bad_mode}: {payload}");
        let error = payload["error"].as_str().unwrap();
        assert!(error.contains("不支持的 mode"), "mode={bad_mode}: {error}");
        let needle = bad_mode
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| bad_mode.to_string());
        assert!(error.contains(&needle), "mode={bad_mode}: {error}");
    }

    let huge = "a".repeat(fnet_web::MAX_DECODE_TEXT + 1);
    let result = call_tool_response(&mut server, "decode", json!({"text": huge}));
    assert_eq!(result["isError"], true, "{result}");
    let payload: Value =
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload, result["structuredContent"]);
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["error"], "文本过长（上限 2 MiB）");

    for (arguments, expected) in [
        (json!({"text": "zz", "mode": "hex"}), "Hex 解码失败"),
        (json!({"text": "hello", "mode": "base64"}), "Base64 解码失败"),
        (json!({"text": "Zm9v", "mode": "gzip"}), "Gzip 解码失败"),
        (json!({"text": "Zm9v", "mode": "zlib"}), "Zlib 解码失败"),
        (json!({"text": "12345", "mode": "rot13"}), "ROT13 解码失败"),
        (json!({"text": "plain", "mode": "url"}), "URL 解码失败"),
    ] {
        let result = call_tool_response(&mut server, "decode", arguments.clone());
        assert_eq!(result["isError"], true, "{arguments}: {result}");
        let payload: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload, result["structuredContent"], "{arguments}");
        assert_eq!(payload["ok"], false, "{arguments}: {payload}");
        let error = payload["error"].as_str().unwrap();
        assert!(
            error.contains(expected) && error.contains("解码失败"),
            "{arguments}: {error}"
        );
    }
}

#[tokio::test]
async fn mcp_topology_and_annotation_contracts() {
    let (dir, state) = test_state();
    let router = fnet_web::build_router(state.clone());
    let log = write_log(
        dir.path(),
        "mcp_topo.log",
        "2026-01-02T03:04:05Z info client_ip=10.0.0.7 server=web01 GET /a flag{mcp_topo_a}\n\
         2026-01-02T03:04:06Z info client_ip=10.0.0.8 server=web01 GET /b flag{mcp_topo_b}\n",
    );
    let mut server = server_with(&state, String::new(), None);
    let summary = call_tool(
        &mut server,
        "analyze",
        json!({"pcap_path": log.to_string_lossy(), "features": ["checkBox_61", "checkBox_64"]}),
    );
    assert_eq!(summary["ok"], true, "{summary}");
    let job_id = summary["job_id"].as_str().unwrap().to_string();

    // get_topology defaults to the most recent job and mirrors GET /api/topology.
    let (status, http_topology) = get_json(&router, &format!("/api/topology?job={job_id}")).await;
    assert_eq!(status, StatusCode::OK, "{http_topology}");
    assert_eq!(http_topology["ok"], true, "{http_topology}");
    let response = call_tool_response(&mut server, "get_topology", json!({}));
    assert_eq!(response["isError"], false, "{response}");
    let topology: Value =
        serde_json::from_str(response["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(topology, response["structuredContent"]);
    assert_eq!(topology, http_topology);
    assert_eq!(topology["job"], job_id);
    assert_eq!(topology["nodes"].as_array().unwrap().len(), 3);
    assert_eq!(topology["links"].as_array().unwrap().len(), 2);
    assert!(topology["text"].as_str().unwrap().contains("3 个节点"));
    let nodes = topology["nodes"].as_array().unwrap();
    let web01 = nodes
        .iter()
        .find(|node| node["id"] == "web01")
        .unwrap_or_else(|| panic!("missing web01 node: {topology}"));
    assert_eq!(web01["label"], "web01");
    assert_eq!(web01["count"], 2);
    let client = nodes
        .iter()
        .find(|node| node["id"] == "10.0.0.7")
        .unwrap_or_else(|| panic!("missing client node: {topology}"));
    assert_eq!(client["label"], "10.0.0.7");
    assert_eq!(client["count"], 1);
    for link in topology["links"].as_array().unwrap() {
        assert_eq!(link["protocol"], "日志");
        assert_eq!(link["protocols"], json!(["日志"]));
        assert_eq!(link["frames"], 1);
        assert_eq!(link["bytes"], 0);
    }
    let explicit = call_tool(&mut server, "get_topology", json!({"job_id": job_id}));
    assert_eq!(explicit, http_topology);

    let unknown_topology = call_tool_response(
        &mut server,
        "get_topology",
        json!({"job_id": "0123456789abcdef"}),
    );
    assert_eq!(unknown_topology["isError"], true, "{unknown_topology}");
    let payload: Value = serde_json::from_str(
        unknown_topology["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(payload, unknown_topology["structuredContent"]);
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["error"], "任务不存在或流量包已被删除");

    // get_annotations mirrors GET /api/annotations (initially empty).
    let (status, http_empty) = get_json(&router, &format!("/api/annotations?job={job_id}")).await;
    assert_eq!(status, StatusCode::OK, "{http_empty}");
    let empty = call_tool(&mut server, "get_annotations", json!({}));
    assert_eq!(empty, http_empty);
    assert_eq!(empty["ok"], true);
    assert_eq!(empty["job"], job_id);
    assert_eq!(empty["annotations"], json!({}));

    let findings_before = call_tool(&mut server, "get_findings", json!({"job_id": job_id}));
    let first_seq = findings_before["findings"][0]["seq"]
        .as_i64()
        .unwrap_or_else(|| panic!("missing finding seq: {findings_before}"));

    // set_annotation persists through the same path as POST /api/annotations.
    let saved_response = call_tool_response(
        &mut server,
        "set_annotation",
        json!({"seq": first_seq, "status": "confirmed", "note": "reviewed"}),
    );
    assert_eq!(saved_response["isError"], false, "{saved_response}");
    let saved: Value = serde_json::from_str(
        saved_response["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(saved, saved_response["structuredContent"]);
    assert_eq!(saved["ok"], true, "{saved}");
    assert_eq!(saved["text"], format!("已保存结果 #{first_seq} 的标注"));
    assert_eq!(saved["annotations"][first_seq.to_string()]["status"], "confirmed");
    assert_eq!(saved["annotations"][first_seq.to_string()]["note"], "reviewed");
    assert!(saved["annotations"][first_seq.to_string()]["updated"].is_string());

    let (status, http_after) = get_json(&router, &format!("/api/annotations?job={job_id}")).await;
    assert_eq!(status, StatusCode::OK, "{http_after}");
    let read_back = call_tool(&mut server, "get_annotations", json!({}));
    assert_eq!(read_back, http_after);
    assert_eq!(
        read_back["annotations"][first_seq.to_string()]["status"],
        "confirmed"
    );
    assert_eq!(
        read_back["annotations"][first_seq.to_string()]["note"],
        "reviewed"
    );

    let annotation_file = state
        .jobs
        .output_dir_for(&job_id)
        .expect("job output dir")
        .join("annotations.json");
    let on_disk: Value =
        serde_json::from_str(&std::fs::read_to_string(&annotation_file).unwrap()).unwrap();
    assert_eq!(on_disk[first_seq.to_string()]["status"], "confirmed");

    let (status, findings_after) =
        get_json(&router, &format!("/api/findings?job={job_id}")).await;
    assert_eq!(status, StatusCode::OK, "{findings_after}");
    let annotated = findings_after["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["seq"] == first_seq)
        .unwrap_or_else(|| panic!("finding {first_seq} missing: {findings_after}"));
    assert_eq!(annotated["annotation"]["status"], "confirmed");
    assert_eq!(annotated["annotation"]["note"], "reviewed");

    // Annotations written through HTTP are visible to MCP and vice versa.
    let (status, http_set) = post_json(
        &router,
        "/api/annotations",
        json!({"job": job_id, "seq": 2, "status": "false_positive", "note": "http"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{http_set}");
    assert_eq!(http_set["ok"], true);
    let after_http = call_tool(&mut server, "get_annotations", json!({"job_id": job_id}));
    assert_eq!(after_http["annotations"]["2"]["status"], "false_positive");
    assert_eq!(after_http["annotations"]["2"]["note"], "http");

    // Clearing works with empty status/note or omitted fields.
    let cleared = call_tool(
        &mut server,
        "set_annotation",
        json!({"seq": 2, "status": "", "note": ""}),
    );
    assert_eq!(cleared["ok"], true, "{cleared}");
    assert_eq!(cleared["text"], "已清除结果 #2 的标注");
    assert!(cleared["annotations"].as_object().unwrap().get("2").is_none());
    let cleared_default = call_tool(&mut server, "set_annotation", json!({"seq": 2}));
    assert_eq!(cleared_default["text"], "已清除结果 #2 的标注");

    let note_only = call_tool(
        &mut server,
        "set_annotation",
        json!({"seq": 3, "note": "note only"}),
    );
    assert_eq!(note_only["annotations"]["3"]["status"], "");
    assert_eq!(note_only["annotations"]["3"]["note"], "note only");
    let starred = call_tool(
        &mut server,
        "set_annotation",
        json!({"seq": 3, "status": "STARRED"}),
    );
    assert_eq!(starred["annotations"]["3"]["status"], "starred");

    let cleared_first = call_tool(
        &mut server,
        "set_annotation",
        json!({"seq": first_seq, "status": "", "note": ""}),
    );
    assert_eq!(cleared_first["ok"], true, "{cleared_first}");
    assert_eq!(
        cleared_first["text"],
        format!("已清除结果 #{first_seq} 的标注")
    );
    assert!(cleared_first["annotations"]
        .as_object()
        .unwrap()
        .get(&first_seq.to_string())
        .is_none());

    // Invalid parameters and unknown jobs return isError with Chinese messages.
    let error_cases = [
        (json!({}), "缺少 seq 参数"),
        (json!({"seq": null}), "缺少 seq 参数"),
        (json!({"seq": "abc"}), "seq 必须是正整数"),
        (json!({"seq": 0}), "seq 必须是正整数"),
        (json!({"seq": -2}), "seq 必须是正整数"),
        (json!({"seq": 1.5}), "seq 必须是正整数"),
        (json!({"seq": true}), "seq 必须是正整数"),
        (
            json!({"seq": first_seq, "status": "bogus"}),
            "status 仅支持 confirmed / false_positive / starred",
        ),
        (
            json!({"seq": first_seq, "status": 123}),
            "status 仅支持 confirmed / false_positive / starred",
        ),
        (json!({"seq": first_seq, "note": 123}), "note 必须是字符串"),
        (json!({"seq": first_seq, "note": ["x"]}), "note 必须是字符串"),
    ];
    for (arguments, expected) in error_cases {
        let response = call_tool_response(&mut server, "set_annotation", arguments.clone());
        assert_eq!(response["isError"], true, "{arguments}: {response}");
        let payload: Value = serde_json::from_str(
            response["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(payload, response["structuredContent"], "{arguments}");
        assert_eq!(payload["ok"], false, "{arguments}: {payload}");
        assert_eq!(payload["error"], expected, "{arguments}: {payload}");
    }

    for (tool, arguments, expected) in [
        (
            "set_annotation",
            json!({"job_id": "0123456789abcdef", "seq": 1, "status": "confirmed"}),
            "任务不存在",
        ),
        (
            "get_annotations",
            json!({"job_id": "0123456789abcdef"}),
            "任务不存在",
        ),
    ] {
        let response = call_tool_response(&mut server, tool, arguments);
        assert_eq!(response["isError"], true, "{tool}: {response}");
        let payload: Value = serde_json::from_str(
            response["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(payload, response["structuredContent"], "{tool}");
        assert_eq!(payload["ok"], false, "{tool}: {payload}");
        assert_eq!(payload["error"], expected, "{tool}: {payload}");
    }

    // A log job without client/peer fields reports the topology error text.
    let plain_log = write_log(
        dir.path(),
        "mcp_plain.log",
        "2026-01-02T03:04:05Z info plain message\n",
    );
    let plain_summary = call_tool(
        &mut server,
        "analyze",
        json!({"pcap_path": plain_log.to_string_lossy(), "features": ["checkBox_61"]}),
    );
    assert_eq!(plain_summary["ok"], true, "{plain_summary}");
    let plain_job = plain_summary["job_id"].as_str().unwrap().to_string();
    let no_data_response = call_tool_response(&mut server, "get_topology", json!({}));
    assert_eq!(no_data_response["isError"], true, "{no_data_response}");
    let no_data: Value = serde_json::from_str(
        no_data_response["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(no_data, no_data_response["structuredContent"]);
    assert_eq!(no_data["ok"], false);
    assert!(
        no_data["error"]
            .as_str()
            .unwrap()
            .contains("无法同时得到客户端 IP 与对端标识"),
        "{no_data}"
    );
    let plain_annotations = call_tool(&mut server, "get_annotations", json!({}));
    assert_eq!(plain_annotations["ok"], true);
    assert_eq!(plain_annotations["job"], plain_job);
    assert_eq!(plain_annotations["annotations"], json!({}));
}

#[test]
fn mcp_get_topology_pcap_contract() {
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

    let response = call_tool_response(&mut server, "get_topology", json!({}));
    assert_eq!(response["isError"], false, "{response}");
    let payload: Value =
        serde_json::from_str(response["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload, response["structuredContent"]);
    assert_eq!(payload["ok"], true, "{payload}");
    assert_eq!(payload["job"], job_id);
    let nodes = payload["nodes"].as_array().unwrap();
    let links = payload["links"].as_array().unwrap();
    assert!(!nodes.is_empty(), "{payload}");
    assert!(!links.is_empty(), "{payload}");
    for node in nodes {
        for key in ["id", "label", "protocols", "count", "bytes"] {
            assert!(node.get(key).is_some(), "node missing {key}: {node}");
        }
    }
    for link in links {
        for key in ["source", "target", "protocol", "protocols", "frames", "bytes"] {
            assert!(link.get(key).is_some(), "link missing {key}: {link}");
        }
    }
    let text = payload["text"].as_str().unwrap();
    assert!(text.contains("个节点") && text.contains("条会话"), "{text}");
    let explicit = call_tool(&mut server, "get_topology", json!({"job_id": job_id}));
    assert_eq!(explicit, payload);
}

fn tool_payload(response: &Value) -> Value {
    let text = response["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing content text: {response}"));
    assert_eq!(
        text,
        serde_json::to_string_pretty(&response["structuredContent"]).unwrap(),
        "content text must serialize structuredContent: {response}"
    );
    serde_json::from_str(text).unwrap()
}

#[tokio::test]
async fn mcp_get_stats_pcap_contracts() {
    if !tshark_available() {
        return;
    }
    let (dir, state) = test_state();
    let capture = dir.path().join("http_ntlm.pcap");
    std::fs::copy(fixture("http_ntlm.pcap"), &capture).unwrap();
    let pcap_arg = capture.to_string_lossy().to_string();
    let router = fnet_web::build_router(state.clone());
    let mut server = server_with(&state, String::new(), None);
    let summary = call_tool(
        &mut server,
        "analyze",
        json!({"pcap_path": pcap_arg, "features": ["checkBox_10"]}),
    );
    assert_eq!(summary["ok"], true, "{summary}");
    let job_id = summary["job_id"].as_str().unwrap().to_string();

    // Default job + HTTP-consistent timeline payload (content == structuredContent).
    let response = call_tool_response(&mut server, "get_stats", json!({"sub": "timeline"}));
    assert_eq!(response["isError"], false, "{response}");
    let timeline = tool_payload(&response);
    assert_eq!(timeline["ok"], true, "{timeline}");
    assert_eq!(timeline["buckets"], 60);
    assert!(!timeline["points"].as_array().unwrap().is_empty(), "{timeline}");
    assert!(timeline["total_frames"].as_u64().unwrap() >= 1);
    let (status, http_timeline) = post_json(
        &router,
        "/api/action",
        json!({"action": "stats", "sub": "timeline", "pcap": pcap_arg}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{http_timeline}");
    assert_eq!(timeline, http_timeline);

    // Explicit job_id and buckets mirror HTTP parameters.
    let timeline10 = call_tool(
        &mut server,
        "get_stats",
        json!({"job_id": job_id, "sub": "timeline", "buckets": 10}),
    );
    assert_eq!(timeline10["ok"], true, "{timeline10}");
    assert_eq!(timeline10["buckets"], 10);
    let (status, http_timeline10) = post_json(
        &router,
        "/api/action",
        json!({"action": "stats", "sub": "timeline", "buckets": 10, "pcap": pcap_arg}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{http_timeline10}");
    assert_eq!(timeline10, http_timeline10);

    // protocol detail with limit.
    let protocol = call_tool(
        &mut server,
        "get_stats",
        json!({"sub": "protocol", "protocol": "http", "limit": 5}),
    );
    assert_eq!(protocol["ok"], true, "{protocol}");
    assert_eq!(protocol["protocol"], "http");
    let packets = protocol["packets"].as_array().unwrap();
    assert!(!packets.is_empty(), "{protocol}");
    assert!(packets.len() <= 5, "{protocol}");
    let (status, http_protocol) = post_json(
        &router,
        "/api/action",
        json!({
            "action": "stats", "sub": "protocol", "protocol": "http",
            "limit": 5, "pcap": pcap_arg
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{http_protocol}");
    assert_eq!(protocol, http_protocol);

    // ports (SYN scan summary).
    let ports = call_tool(&mut server, "get_stats", json!({"sub": "ports"}));
    assert_eq!(ports["ok"], true, "{ports}");
    assert_eq!(ports["count"], 1);
    assert!(ports["text"].as_str().unwrap().contains("10.0.0.80"));
    let (status, http_ports) = post_json(
        &router,
        "/api/action",
        json!({"action": "stats", "sub": "ports", "pcap": pcap_arg}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{http_ports}");
    assert_eq!(ports, http_ports);

    // timeline_packets with start/end/limit from the timeline response.
    let low = timeline["start"].as_f64().unwrap();
    let high = timeline["end"].as_f64().unwrap();
    let packets_in_range = call_tool(
        &mut server,
        "get_stats",
        json!({"sub": "timeline_packets", "start": low, "end": high, "limit": 5}),
    );
    assert_eq!(packets_in_range["ok"], true, "{packets_in_range}");
    let listed = packets_in_range["packets"].as_array().unwrap();
    assert!(!listed.is_empty(), "{packets_in_range}");
    assert!(listed.len() <= 5, "{packets_in_range}");
    let (status, http_packets) = post_json(
        &router,
        "/api/action",
        json!({
            "action": "stats", "sub": "timeline_packets",
            "start": low, "end": high, "limit": 5, "pcap": pcap_arg
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{http_packets}");
    assert_eq!(packets_in_range, http_packets);

    // HTTP unknown stats sub still returns 400 with the original message.
    let (status, http_unknown) = post_json(
        &router,
        "/api/action",
        json!({"action": "stats", "sub": "bogus", "pcap": pcap_arg}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{http_unknown}");
    assert_eq!(http_unknown, json!({"ok": false, "error": "未知统计项"}));

    // Missing/invalid sub errors list the supported items.
    for arguments in [json!({}), json!({"sub": ""}), json!({"sub": null})] {
        let response = call_tool_response(&mut server, "get_stats", arguments.clone());
        assert_eq!(response["isError"], true, "{arguments}: {response}");
        let payload = tool_payload(&response);
        assert_eq!(payload["ok"], false, "{arguments}: {payload}");
        let error = payload["error"].as_str().unwrap();
        assert!(error.contains("缺少 sub 参数"), "{arguments}: {error}");
        for sub in ["ports", "entities", "timeline_packets"] {
            assert!(error.contains(sub), "{arguments}: {error}");
        }
    }
    let response = call_tool_response(&mut server, "get_stats", json!({"sub": "bogus"}));
    assert_eq!(response["isError"], true, "{response}");
    let payload = tool_payload(&response);
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap();
    assert!(error.contains("不支持的统计项"), "{error}");
    assert!(error.contains("bogus"), "{error}");
    for sub in ["ports", "entities", "timeline_packets"] {
        assert!(error.contains(sub), "{error}");
    }

    // Log-only sub on a pcap job is rejected with the pcap support list.
    let response = call_tool_response(&mut server, "get_stats", json!({"sub": "entities"}));
    assert_eq!(response["isError"], true, "{response}");
    let payload = tool_payload(&response);
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap();
    assert!(error.contains("抓包任务不支持该统计项"), "{error}");
    assert!(error.contains("entities") && error.contains("ports"), "{error}");

    // Service-level failures surface as tool errors with the service text.
    let response = call_tool_response(
        &mut server,
        "get_stats",
        json!({"sub": "protocol", "protocol": "bad name!"}),
    );
    assert_eq!(response["isError"], true, "{response}");
    let payload = tool_payload(&response);
    assert_eq!(payload["error"], "协议名称无效");

    // Unknown job.
    let response = call_tool_response(
        &mut server,
        "get_stats",
        json!({"job_id": "0123456789abcdef", "sub": "timeline"}),
    );
    assert_eq!(response["isError"], true, "{response}");
    let payload = tool_payload(&response);
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["error"], "任务不存在或流量包已被删除");
}

#[tokio::test]
async fn mcp_get_stats_log_contracts() {
    let (dir, state) = test_state();
    let log = write_log(
        dir.path(),
        "mcp_stats.log",
        "2026-01-02T03:04:05Z info client_ip=10.0.0.7 server=web01 client_id=alice GET /login ok\n\
         2026-01-02T03:04:06Z warn client_ip=10.0.0.8 server=web01 client_id=bob GET /admin failed\n\
         2026-01-02T03:04:07Z error client_ip=10.0.0.7 server=web01 client_id=alice GET /admin invalid key\n",
    );
    let log_arg = log.to_string_lossy().to_string();
    let router = fnet_web::build_router(state.clone());
    let mut server = server_with(&state, String::new(), None);
    let summary = call_tool(
        &mut server,
        "analyze",
        json!({"pcap_path": log_arg, "features": ["checkBox_61"]}),
    );
    assert_eq!(summary["ok"], true, "{summary}");
    let job_id = summary["job_id"].as_str().unwrap().to_string();

    // Default job timeline matches HTTP log timeline.
    let response = call_tool_response(&mut server, "get_stats", json!({"sub": "timeline"}));
    assert_eq!(response["isError"], false, "{response}");
    let timeline = tool_payload(&response);
    assert_eq!(timeline["ok"], true, "{timeline}");
    assert_eq!(timeline["kind"], "log");
    assert!(!timeline["points"].as_array().unwrap().is_empty(), "{timeline}");
    assert_eq!(timeline["total_frames"], 3);
    let (status, http_timeline) = post_json(
        &router,
        "/api/action",
        json!({"action": "stats", "sub": "timeline", "pcap": log_arg}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{http_timeline}");
    assert_eq!(timeline, http_timeline);

    // Level hierarchy.
    let hierarchy = call_tool(&mut server, "get_stats", json!({"sub": "hierarchy"}));
    assert_eq!(hierarchy["ok"], true, "{hierarchy}");
    assert_eq!(hierarchy["kind"], "log");
    let items = hierarchy["items"].as_array().unwrap();
    for level in ["info", "warn", "error"] {
        assert!(
            items.iter().any(|item| item["label"] == level && item["frames"] == 1),
            "{level}: {hierarchy}"
        );
    }
    let (status, http_hierarchy) = post_json(
        &router,
        "/api/action",
        json!({"action": "stats", "sub": "hierarchy", "pcap": log_arg}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{http_hierarchy}");
    assert_eq!(hierarchy, http_hierarchy);

    // Entity stats with dimension, limit, success/fail regex and subnet prefix.
    let entity_args = json!({
        "sub": "entities",
        "dimension": "client_ip",
        "limit": 10,
        "success_regex": "ok",
        "fail_regex": "failed|invalid",
    });
    let response = call_tool_response(&mut server, "get_stats", entity_args.clone());
    assert_eq!(response["isError"], false, "{response}");
    let entities = tool_payload(&response);
    assert_eq!(entities["ok"], true, "{entities}");
    assert_eq!(entities["kind"], "log");
    assert_eq!(entities["dimension"], "client_ip");
    assert_eq!(entities["total"], 2);
    let items = entities["items"].as_array().unwrap();
    let client_a = items
        .iter()
        .find(|item| item["value"] == "10.0.0.7")
        .unwrap_or_else(|| panic!("missing 10.0.0.7: {entities}"));
    assert_eq!(client_a["count"], 2);
    assert_eq!(client_a["fail"], 1);
    assert_eq!(client_a["success"], 1);
    let client_b = items
        .iter()
        .find(|item| item["value"] == "10.0.0.8")
        .unwrap_or_else(|| panic!("missing 10.0.0.8: {entities}"));
    assert_eq!(client_b["count"], 1);
    assert_eq!(client_b["fail"], 1);
    assert_eq!(client_b["success"], 0);
    let mut http_body = entity_args.clone();
    http_body["action"] = json!("stats");
    http_body["pcap"] = json!(log_arg);
    let (status, http_entities) = post_json(&router, "/api/action", http_body).await;
    assert_eq!(status, StatusCode::OK, "{http_entities}");
    assert_eq!(entities, http_entities);

    // Subnet dimension honours subnet_prefix.
    let subnets = call_tool(
        &mut server,
        "get_stats",
        json!({"job_id": job_id, "sub": "entities", "dimension": "网段", "subnet_prefix": 24}),
    );
    assert_eq!(subnets["ok"], true, "{subnets}");
    assert_eq!(subnets["subnet_prefix"], 24);
    assert!(subnets["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["value"] == "10.0.0.0/24" && item["count"] == 3));

    // Log protocol detail (level/source filter).
    let protocol = call_tool(
        &mut server,
        "get_stats",
        json!({"sub": "protocol", "protocol": "error", "limit": 10}),
    );
    assert_eq!(protocol["ok"], true, "{protocol}");
    assert_eq!(protocol["kind"], "log");
    assert_eq!(protocol["protocol"], "error");
    assert_eq!(protocol["packets"].as_array().unwrap().len(), 1);
    let (status, http_protocol) = post_json(
        &router,
        "/api/action",
        json!({
            "action": "stats", "sub": "protocol", "protocol": "error",
            "limit": 10, "pcap": log_arg
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{http_protocol}");
    assert_eq!(protocol, http_protocol);

    // Pcap-only sub on a log job returns isError with a Chinese reason and log support list.
    let response = call_tool_response(&mut server, "get_stats", json!({"sub": "ports"}));
    assert_eq!(response["isError"], true, "{response}");
    let payload = tool_payload(&response);
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap();
    assert!(error.contains("日志任务不支持该统计项"), "{error}");
    assert!(error.contains("ports"), "{error}");
    for sub in ["timeline", "hierarchy", "entities", "timeline_packets"] {
        assert!(error.contains(sub), "{error}");
    }

    // HTTP log stats unsupported response stays byte-for-byte compatible.
    let (status, http_unsupported) = post_json(
        &router,
        "/api/action",
        json!({"action": "stats", "sub": "ports", "pcap": log_arg}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{http_unsupported}");
    assert_eq!(
        http_unsupported,
        json!({"ok": false, "text": "日志任务不支持该统计项", "kind": "log"})
    );
}

#[tokio::test]
async fn mcp_get_log_matches_http_filters_paginates_and_since() {
    use fnet_core::logger::LogSink;

    let (dir, state) = test_state();
    let log_file = write_log(
        dir.path(),
        "mcp_get_log.log",
        "2026-01-02T03:04:05Z info client_ip=10.0.0.7 user=alice 用户登录成功 flag{mcp_get_log}\n\
         2026-01-02T03:04:06Z warn client_ip=10.0.0.8 user=bob 登录失败 password=bad\n\
         2026-01-02T03:04:07Z error client_ip=10.0.0.7 数据库连接失败\n",
    );
    let router = fnet_web::build_router(state.clone());
    let mut server = server_with(&state, String::new(), None);
    let summary = call_tool(
        &mut server,
        "analyze",
        json!({
            "pcap_path": log_file.to_string_lossy(),
            "features": ["checkBox_61", "checkBox_64"],
        }),
    );
    assert_eq!(summary["ok"], true, "{summary}");
    let job_id = summary["job_id"].as_str().unwrap().to_string();

    // Add deterministic lines with every level plus Chinese text to the live job.
    let job_log = state
        .jobs
        .get(&job_id)
        .expect("live job")
        .lock()
        .log
        .clone();
    job_log.debug("调试：中文 debug 行");
    job_log.info("信息：中文 info 行");
    job_log.warn("警告：中文 warn 行");
    job_log.error("错误：数据库连接失败 ERROR");
    job_log.error("错误：第二个错误");
    job_log.good("成功：中文 good 行");

    // Default job mirrors GET /api/log?job=<id>&cursor=0 field-for-field.
    let (status, http_log) = get_json(&router, &format!("/api/log?job={job_id}&cursor=0")).await;
    assert_eq!(status, StatusCode::OK, "{http_log}");
    assert_eq!(http_log["ok"], true);
    let response = call_tool_response(&mut server, "get_log", json!({}));
    assert_eq!(response["isError"], false, "{response}");
    let payload = tool_payload(&response);
    assert_eq!(payload["ok"], true, "{payload}");
    assert_eq!(payload["job_id"], job_id);
    assert_eq!(payload["lines"], http_log["logs"]);
    assert_eq!(payload["logs"], payload["lines"]);
    assert_eq!(payload["since"], 0);
    assert_eq!(payload["limit"], MCP_GET_LOG_DEFAULT);
    assert_eq!(payload["level"], "");
    assert_eq!(payload["query"], "");
    let lines = payload["lines"].as_array().unwrap();
    assert!(!lines.is_empty(), "{payload}");
    assert_eq!(payload["count"].as_u64().unwrap() as usize, lines.len());
    assert_eq!(payload["total"].as_u64().unwrap() as usize, lines.len());
    assert_eq!(payload["log_total"].as_u64().unwrap() as usize, lines.len());
    assert_eq!(payload["cursor"], http_log["cursor"]);
    assert_eq!(payload["next_cursor"], http_log["cursor"]);
    assert_eq!(payload["has_more"], false);
    assert_eq!(payload["truncated"], false);
    for line in lines {
        for key in ["seq", "time", "level", "tag", "text"] {
            assert!(line.get(key).is_some(), "line missing {key}: {line}");
        }
    }
    assert!(lines.iter().any(|line| line["text"]
        .as_str()
        .unwrap_or("")
        .contains("错误：数据库连接失败 ERROR")));

    // Explicit job_id matches the default selection.
    let explicit = call_tool(&mut server, "get_log", json!({"job_id": job_id}));
    assert_eq!(explicit, payload);

    // The cursor value is the exclusive `since` boundary.
    let log_seq = payload["cursor"].as_u64().unwrap();
    let (status, http_after_cursor) =
        get_json(&router, &format!("/api/log?job={job_id}&cursor={log_seq}")).await;
    assert_eq!(status, StatusCode::OK, "{http_after_cursor}");
    assert!(http_after_cursor["logs"].as_array().unwrap().is_empty());
    let empty = call_tool(&mut server, "get_log", json!({"since": log_seq}));
    assert_eq!(empty["ok"], true, "{empty}");
    assert!(empty["lines"].as_array().unwrap().is_empty());
    assert_eq!(empty["count"], 0);
    assert_eq!(empty["total"], 0);
    assert_eq!(empty["next_cursor"], log_seq);

    // Incremental since: only records appended after the previous cursor.
    let since_before = payload["cursor"].as_u64().unwrap();
    job_log.error("错误：数据库增量新增行 中文");
    let (status, http_incremental) =
        get_json(&router, &format!("/api/log?job={job_id}&cursor={since_before}")).await;
    assert_eq!(status, StatusCode::OK, "{http_incremental}");
    let incremental = call_tool(
        &mut server,
        "get_log",
        json!({"job_id": job_id, "since": since_before}),
    );
    assert_eq!(incremental["ok"], true, "{incremental}");
    assert_eq!(incremental["lines"], http_incremental["logs"]);
    let new_lines = incremental["lines"].as_array().unwrap();
    assert_eq!(new_lines.len(), 1, "{incremental}");
    assert_eq!(new_lines[0]["seq"], since_before + 1);
    assert!(new_lines[0]["text"]
        .as_str()
        .unwrap()
        .contains("增量新增行"));
    assert_eq!(incremental["cursor"], since_before + 1);
    assert_eq!(incremental["next_cursor"], since_before + 1);

    // Re-read HTTP after the append for filter parity checks.
    let (status, http_all) = get_json(&router, &format!("/api/log?job={job_id}&cursor=0")).await;
    assert_eq!(status, StatusCode::OK, "{http_all}");
    let all_lines = http_all["logs"].as_array().unwrap();

    // Level filtering (case-insensitive) returns only matching levels.
    for (level, needle) in [
        ("error", "数据库连接失败 ERROR"),
        ("ERROR", "数据库连接失败 ERROR"),
        ("warn", "中文 warn 行"),
        ("debug", "中文 debug 行"),
        ("info", "中文 info 行"),
    ] {
        let filtered = call_tool(
            &mut server,
            "get_log",
            json!({"job_id": job_id, "level": level, "limit": 5000}),
        );
        assert_eq!(filtered["ok"], true, "level={level}: {filtered}");
        let filtered_lines = filtered["lines"].as_array().unwrap();
        assert!(!filtered_lines.is_empty(), "level={level}: {filtered}");
        assert!(
            filtered_lines.iter().all(|line| line["level"]
                .as_str()
                .unwrap()
                .eq_ignore_ascii_case(level)),
            "level={level}: {filtered}"
        );
        assert!(
            filtered_lines
                .iter()
                .any(|line| line["text"].as_str().unwrap_or("").contains(needle)),
            "level={level}: {filtered}"
        );
        assert_eq!(filtered["level"], level.to_lowercase());
        assert_eq!(filtered["count"].as_u64().unwrap() as usize, filtered_lines.len());
        assert!(filtered["total"].as_u64().unwrap() as usize >= filtered_lines.len());
        assert_eq!(filtered["log_total"].as_u64().unwrap() as usize, all_lines.len());
        assert_eq!(filtered["cursor"], http_all["cursor"]);
    }

    // Query filtering is case-insensitive and handles Chinese substrings.
    let chinese = call_tool(
        &mut server,
        "get_log",
        json!({"job_id": job_id, "query": "数据库", "limit": 5000}),
    );
    assert_eq!(chinese["ok"], true, "{chinese}");
    let chinese_lines = chinese["lines"].as_array().unwrap();
    assert!(!chinese_lines.is_empty(), "{chinese}");
    assert!(chinese_lines
        .iter()
        .all(|line| line["text"].as_str().unwrap_or("").contains("数据库")));
    assert!(chinese_lines.iter().any(|line| line["text"]
        .as_str()
        .unwrap()
        .contains("增量新增行")));

    let case_insensitive = call_tool(
        &mut server,
        "get_log",
        json!({"job_id": job_id, "query": "eRrOr", "limit": 5000}),
    );
    assert_eq!(case_insensitive["ok"], true, "{case_insensitive}");
    let case_lines = case_insensitive["lines"].as_array().unwrap();
    assert!(!case_lines.is_empty(), "{case_insensitive}");
    assert!(case_lines.iter().all(|line| line["text"]
        .as_str()
        .unwrap()
        .to_lowercase()
        .contains("error")));

    let combined = call_tool(
        &mut server,
        "get_log",
        json!({"job_id": job_id, "level": "error", "query": "数据库", "limit": 5000}),
    );
    assert_eq!(combined["ok"], true, "{combined}");
    assert!(!combined["lines"].as_array().unwrap().is_empty());
    assert!(combined["lines"].as_array().unwrap().iter().all(|line| {
        line["level"] == "error"
            && line["text"].as_str().unwrap_or("").contains("数据库")
    }));
    assert_eq!(combined["query"], "数据库");

    let no_match = call_tool(
        &mut server,
        "get_log",
        json!({"job_id": job_id, "query": "不存在的关键字xyz"}),
    );
    assert_eq!(no_match["ok"], true, "{no_match}");
    assert!(no_match["lines"].as_array().unwrap().is_empty());
    assert_eq!(no_match["total"], 0);
    assert_eq!(no_match["count"], 0);
    assert_eq!(no_match["next_cursor"], http_all["cursor"]);

    // Limit + next_cursor pagination covers every line exactly once.
    let mut collected: Vec<Value> = Vec::new();
    let mut since = 0u64;
    let mut pages = 0;
    loop {
        let page = call_tool(
            &mut server,
            "get_log",
            json!({"job_id": job_id, "since": since, "limit": 3}),
        );
        assert_eq!(page["ok"], true, "{page}");
        assert_eq!(page["limit"], 3);
        assert_eq!(page["since"], since);
        let page_lines = page["lines"].as_array().unwrap();
        assert!(page_lines.len() <= 3, "{page}");
        assert_eq!(page["count"].as_u64().unwrap() as usize, page_lines.len());
        assert_eq!(
            page["has_more"],
            page["count"].as_u64().unwrap() < page["total"].as_u64().unwrap()
        );
        collected.extend(page_lines.iter().cloned());
        since = page["next_cursor"].as_u64().unwrap();
        pages += 1;
        if page["has_more"] != true {
            break;
        }
        assert!(pages < 100, "pagination did not terminate");
    }
    assert!(pages > 1, "expected multiple pages");
    assert_eq!(&collected, all_lines);
    assert_eq!(since, http_all["cursor"]);

    // Filtered pagination continues from next_cursor without duplicates.
    let mut error_seqs: Vec<u64> = Vec::new();
    let mut since = 0u64;
    loop {
        let page = call_tool(
            &mut server,
            "get_log",
            json!({"job_id": job_id, "level": "error", "since": since, "limit": 1}),
        );
        assert_eq!(page["ok"], true, "{page}");
        let page_lines = page["lines"].as_array().unwrap();
        assert_eq!(page_lines.len(), 1, "{page}");
        error_seqs.push(page_lines[0]["seq"].as_u64().unwrap());
        since = page["next_cursor"].as_u64().unwrap();
        if page["has_more"] != true {
            break;
        }
    }
    let expected_errors: Vec<u64> = all_lines
        .iter()
        .filter(|line| line["level"] == "error")
        .map(|line| line["seq"].as_u64().unwrap())
        .collect();
    assert_eq!(error_seqs, expected_errors);

    // Numeric strings are accepted and large limits clamp to the maximum.
    let string_args = call_tool(
        &mut server,
        "get_log",
        json!({"job_id": job_id, "since": "0", "limit": "2"}),
    );
    assert_eq!(string_args["ok"], true, "{string_args}");
    assert_eq!(string_args["since"], 0);
    assert_eq!(string_args["limit"], 2);
    assert_eq!(string_args["lines"].as_array().unwrap().len(), 2);
    let clamped = call_tool(
        &mut server,
        "get_log",
        json!({"job_id": job_id, "limit": 999999}),
    );
    assert_eq!(clamped["ok"], true, "{clamped}");
    assert_eq!(clamped["limit"], MCP_GET_LOG_MAX);
}

#[test]
fn mcp_get_log_errors_and_historical_jobs() {
    use fnet_core::job::JobManager;

    let (dir, state) = test_state();
    let log_file = write_log(
        dir.path(),
        "mcp_get_log_history.log",
        "2026-01-02T03:04:05Z info client_ip=10.0.0.7 用户登录成功 flag{mcp_log_history}\n\
         2026-01-02T03:04:06Z warn client_ip=10.0.0.8 登录失败\n",
    );
    let mut server = server_with(&state, String::new(), None);
    let summary = call_tool(
        &mut server,
        "analyze",
        json!({
            "pcap_path": log_file.to_string_lossy(),
            "features": ["checkBox_61", "checkBox_64"],
        }),
    );
    assert_eq!(summary["ok"], true, "{summary}");
    let job_id = summary["job_id"].as_str().unwrap().to_string();

    let error_cases = [
        (
            json!({"job_id": "0123456789abcdef"}),
            "任务不存在: 0123456789abcdef".to_string(),
        ),
        (json!({"job_id": 123}), "job_id 必须是字符串".to_string()),
        (json!({"level": "fatal"}), "不支持的日志级别: fatal（支持 debug / info / warn / error）".to_string()),
        (json!({"level": 123}), "level 必须是字符串".to_string()),
        (json!({"level": ["error"]}), "level 必须是字符串".to_string()),
        (json!({"since": -1}), "since 必须是非负整数".to_string()),
        (json!({"since": 1.5}), "since 必须是非负整数".to_string()),
        (json!({"since": "abc"}), "since 必须是非负整数".to_string()),
        (json!({"since": true}), "since 必须是非负整数".to_string()),
        (json!({"since": ["0"]}), "since 必须是非负整数".to_string()),
        (
            json!({"limit": 0}),
            format!("limit 必须是正整数（最大 {MCP_GET_LOG_MAX}）"),
        ),
        (
            json!({"limit": -5}),
            format!("limit 必须是正整数（最大 {MCP_GET_LOG_MAX}）"),
        ),
        (
            json!({"limit": 1.5}),
            format!("limit 必须是正整数（最大 {MCP_GET_LOG_MAX}）"),
        ),
        (
            json!({"limit": "abc"}),
            format!("limit 必须是正整数（最大 {MCP_GET_LOG_MAX}）"),
        ),
        (
            json!({"limit": true}),
            format!("limit 必须是正整数（最大 {MCP_GET_LOG_MAX}）"),
        ),
        (json!({"query": 123}), "query 必须是字符串".to_string()),
        (json!({"query": ["x"]}), "query 必须是字符串".to_string()),
    ];
    for (arguments, expected) in error_cases {
        let response = call_tool_response(&mut server, "get_log", arguments.clone());
        assert_eq!(response["isError"], true, "{arguments}: {response}");
        let payload = tool_payload(&response);
        assert_eq!(payload["ok"], false, "{arguments}: {payload}");
        assert_eq!(payload["error"], expected, "{arguments}: {payload}");
    }

    // Empty/omitted filters are accepted and mean "no filter".
    let baseline = call_tool(
        &mut server,
        "get_log",
        json!({"job_id": job_id, "since": null, "limit": null, "level": "", "query": "  "}),
    );
    assert_eq!(baseline["ok"], true, "{baseline}");
    assert!(!baseline["lines"].as_array().unwrap().is_empty(), "{baseline}");
    assert_eq!(baseline["level"], "");
    assert_eq!(baseline["query"], "");

    // A fresh server/state without jobs reports the shared no-job error.
    let (_empty_dir, empty_state) = test_state();
    let mut empty_server = server_with(&empty_state, String::new(), None);
    let no_job = call_tool_response(&mut empty_server, "get_log", json!({}));
    assert_eq!(no_job["isError"], true, "{no_job}");
    let payload = tool_payload(&no_job);
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["error"], "没有可用任务（先调用 analyze）");

    // Simulate a restart: a new JobManager reads the persisted job/report and
    // get_log falls back to the historical log parsed from report.txt.
    let history_jobs = JobManager::with_handlers(
        Arc::new(state.config.lock().clone()),
        state.toolbox.clone(),
        Arc::new(fnet_features::handler_registry()),
    )
    .with_cache_dir(dir.path().join("cache"));
    let mut history_server = McpServer::new(
        Arc::new(state.config.lock().clone()),
        state.toolbox.clone(),
        history_jobs,
        String::new(),
        None,
    );
    let historical = call_tool(&mut history_server, "get_log", json!({}));
    assert_eq!(historical["ok"], true, "{historical}");
    assert_eq!(historical["job_id"], job_id);
    let historical_lines = historical["lines"].as_array().unwrap();
    assert!(!historical_lines.is_empty(), "{historical}");
    assert_eq!(historical["logs"], historical["lines"]);
    assert_eq!(historical["cursor"], historical["next_cursor"]);
    for line in historical_lines {
        for key in ["seq", "time", "level", "tag", "text"] {
            assert!(line.get(key).is_some(), "line missing {key}: {line}");
        }
    }
    let first_line = &historical_lines[0];
    let first_level = first_line["level"].as_str().unwrap().to_string();
    let first_text = first_line["text"].as_str().unwrap().to_string();
    let needle: String = first_text.chars().take(4).collect();
    let filtered = call_tool(
        &mut history_server,
        "get_log",
        json!({"job_id": job_id, "level": first_level, "query": needle}),
    );
    assert_eq!(filtered["ok"], true, "{filtered}");
    assert!(!filtered["lines"].as_array().unwrap().is_empty(), "{filtered}");
    assert!(filtered["lines"].as_array().unwrap().iter().all(|line| {
        line["level"] == first_level.as_str()
            && line["text"]
                .as_str()
                .unwrap_or("")
                .to_lowercase()
                .contains(&needle.to_lowercase())
    }));
    let history_unknown = call_tool(
        &mut history_server,
        "get_log",
        json!({"job_id": "0123456789abcdef"}),
    );
    assert_eq!(history_unknown["ok"], false);
    assert_eq!(history_unknown["error"], "任务不存在: 0123456789abcdef");
}

#[tokio::test]
async fn mcp_list_artifacts_and_get_artifact_contracts() {
    use base64::Engine;

    let (dir, state) = test_state();
    let log_file = write_log(
        dir.path(),
        "mcp_artifacts.log",
        "2026-01-02T03:04:05Z info client_ip=10.0.0.7 用户登录成功 flag{mcp_artifacts}\n",
    );
    let router = fnet_web::build_router(state.clone());
    let mut server = server_with(&state, String::new(), None);
    let summary = call_tool(
        &mut server,
        "analyze",
        json!({
            "pcap_path": log_file.to_string_lossy(),
            "features": ["checkBox_61", "checkBox_64"],
        }),
    );
    assert_eq!(summary["ok"], true, "{summary}");
    let job_id = summary["job_id"].as_str().unwrap().to_string();
    let output = state.jobs.get(&job_id).unwrap().lock().output_dir.clone();

    // Deterministic artifacts: nested text, binary and multi-byte text.
    let text_bytes = "第一行 flag{artifact_text}\n第二行 tail\n".as_bytes().to_vec();
    std::fs::write(output.join("flag.txt"), &text_bytes).unwrap();
    let binary_bytes: Vec<u8> = vec![0x00, 0xff, 0x10, 0x80, 0xfe, 0x01, 0x02, 0x03, 0x04, 0x05];
    std::fs::create_dir_all(output.join("sub")).unwrap();
    std::fs::write(output.join("sub").join("data.bin"), &binary_bytes).unwrap();
    let full_text = "abcdefghij中文边界测试\n".repeat(20);
    std::fs::write(output.join("big.txt"), full_text.as_bytes()).unwrap();

    // GET /api/jobs artifacts must match list_artifacts.
    let (status, http_job) = get_json(&router, &format!("/api/jobs/{job_id}?cursor=0")).await;
    assert_eq!(status, StatusCode::OK, "{http_job}");
    let http_names: Vec<String> = http_job["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap().to_string())
        .collect();

    // Default job selection and explicit job id return the same list.
    let listed = call_tool(&mut server, "list_artifacts", json!({}));
    assert_eq!(listed["ok"], true, "{listed}");
    assert_eq!(listed["job_id"], job_id);
    assert_eq!(
        listed["count"].as_u64().unwrap() as usize,
        listed["artifacts"].as_array().unwrap().len()
    );
    let explicit = call_tool(&mut server, "list_artifacts", json!({"job_id": job_id}));
    assert_eq!(explicit, listed);
    let artifacts = listed["artifacts"].as_array().unwrap();
    let names: Vec<String> = artifacts
        .iter()
        .map(|item| item["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(names, http_names, "{listed}");
    for expected in ["flag.txt", "sub/data.bin", "big.txt"] {
        assert!(
            names.iter().any(|name| name == expected),
            "missing {expected}: {listed}"
        );
    }
    for filtered in [
        "report.txt",
        "report.md",
        "report.html",
        "findings.json",
        "findings.csv",
        "job.json",
    ] {
        assert!(
            !names.iter().any(|name| name == filtered),
            "should filter {filtered}: {listed}"
        );
    }
    for item in artifacts {
        assert_eq!(item["name"], item["path"]);
        assert!(item["size"].is_u64());
        let disk = std::fs::metadata(output.join(item["name"].as_str().unwrap())).unwrap();
        assert_eq!(item["size"].as_u64().unwrap(), disk.len());
    }
    let flag_size = text_bytes.len() as u64;
    assert!(artifacts
        .iter()
        .any(|item| item["name"] == "flag.txt" && item["size"] == flag_size));

    // auto text on default job matches HTTP /api/download byte-for-byte.
    let (status, _headers, http_text) =
        get(&router, &format!("/api/download?job={job_id}&path=flag.txt")).await;
    assert_eq!(status, StatusCode::OK);
    let auto = call_tool(&mut server, "get_artifact", json!({"path": "flag.txt"}));
    assert_eq!(auto["ok"], true, "{auto}");
    assert_eq!(auto["job_id"], job_id);
    assert_eq!(auto["path"], "flag.txt");
    assert_eq!(auto["name"], "flag.txt");
    assert_eq!(auto["encoding"], "text");
    assert_eq!(auto["requested_encoding"], "auto");
    assert_eq!(auto["size"], flag_size);
    assert_eq!(auto["bytes"], flag_size);
    assert_eq!(auto["max_bytes"], MCP_ARTIFACT_MAX_BYTES);
    assert_eq!(auto["truncated"], false);
    assert_eq!(
        auto["content"].as_str().unwrap().as_bytes(),
        http_text.as_slice()
    );
    assert_eq!(
        auto["content"].as_str().unwrap().as_bytes(),
        text_bytes.as_slice()
    );

    // Explicit text / base64 agree with disk.
    let explicit_text = call_tool(
        &mut server,
        "get_artifact",
        json!({"job_id": job_id, "path": "flag.txt", "encoding": "text"}),
    );
    assert_eq!(explicit_text["ok"], true, "{explicit_text}");
    assert_eq!(explicit_text["encoding"], "text");
    assert_eq!(explicit_text["content"], auto["content"]);
    let text_as_b64 = call_tool(
        &mut server,
        "get_artifact",
        json!({"job_id": job_id, "path": "flag.txt", "encoding": "base64"}),
    );
    assert_eq!(text_as_b64["ok"], true, "{text_as_b64}");
    assert_eq!(text_as_b64["encoding"], "base64");
    assert_eq!(
        text_as_b64["content"].as_str().unwrap(),
        base64::engine::general_purpose::STANDARD.encode(&text_bytes)
    );

    // auto base64 for the nested binary artifact matches HTTP download.
    let (status, _headers, http_binary) = get(
        &router,
        &format!("/api/download?job={job_id}&path=sub/data.bin"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let binary = call_tool(&mut server, "get_artifact", json!({"path": "sub/data.bin"}));
    assert_eq!(binary["ok"], true, "{binary}");
    assert_eq!(binary["encoding"], "base64");
    assert_eq!(binary["requested_encoding"], "auto");
    assert_eq!(binary["name"], "data.bin");
    assert_eq!(binary["path"], "sub/data.bin");
    assert_eq!(binary["size"], binary_bytes.len() as u64);
    assert_eq!(binary["bytes"], binary_bytes.len() as u64);
    assert_eq!(binary["truncated"], false);
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(binary["content"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded, http_binary);
    assert_eq!(decoded, binary_bytes);

    // Explicit text on binary data is rejected with a Chinese error.
    let bad_text = call_tool_response(
        &mut server,
        "get_artifact",
        json!({"path": "sub/data.bin", "encoding": "text"}),
    );
    assert_eq!(bad_text["isError"], true, "{bad_text}");
    let payload = tool_payload(&bad_text);
    assert_eq!(payload["ok"], false);
    assert!(
        payload["error"].as_str().unwrap().contains("UTF-8 文本"),
        "{payload}"
    );

    // max_bytes truncates text on a UTF-8 boundary.
    let cut = call_tool(
        &mut server,
        "get_artifact",
        json!({"path": "big.txt", "encoding": "text", "max_bytes": 15}),
    );
    assert_eq!(cut["ok"], true, "{cut}");
    assert_eq!(cut["encoding"], "text");
    assert_eq!(cut["truncated"], true);
    assert_eq!(cut["max_bytes"], 15);
    assert_eq!(cut["size"], full_text.len() as u64);
    let cut_content = cut["content"].as_str().unwrap();
    assert!(cut_content.len() < 15, "must stop at a UTF-8 boundary: {cut}");
    assert!(full_text.starts_with(cut_content), "{cut}");
    assert_eq!(cut["bytes"], cut_content.len() as u64);
    let next_char = full_text[cut_content.len()..].chars().next().unwrap();
    assert!(!next_char.is_ascii(), "{cut}");
    let cut_auto = call_tool(
        &mut server,
        "get_artifact",
        json!({"path": "big.txt", "max_bytes": 15}),
    );
    assert_eq!(cut_auto["encoding"], "text");
    assert_eq!(cut_auto["content"], cut["content"]);
    assert_eq!(cut_auto["truncated"], true);
    // max_bytes equal to the exact file size is not truncated.
    let exact = call_tool(
        &mut server,
        "get_artifact",
        json!({"path": "flag.txt", "encoding": "text", "max_bytes": flag_size}),
    );
    assert_eq!(exact["truncated"], false);
    assert_eq!(exact["bytes"], flag_size);
    assert_eq!(exact["content"], auto["content"]);
    // Numeric strings are accepted for max_bytes.
    let string_max = call_tool(
        &mut server,
        "get_artifact",
        json!({"path": "flag.txt", "encoding": "text", "max_bytes": "5"}),
    );
    assert_eq!(string_max["ok"], true, "{string_max}");
    assert_eq!(string_max["max_bytes"], 5);
    assert_eq!(string_max["truncated"], true);

    // base64 truncation cuts on raw bytes.
    let cut_b64 = call_tool(
        &mut server,
        "get_artifact",
        json!({"path": "sub/data.bin", "max_bytes": 4}),
    );
    assert_eq!(cut_b64["ok"], true, "{cut_b64}");
    assert_eq!(cut_b64["encoding"], "base64");
    assert_eq!(cut_b64["truncated"], true);
    assert_eq!(cut_b64["bytes"], 4);
    assert_eq!(cut_b64["max_bytes"], 4);
    let cut_decoded = base64::engine::general_purpose::STANDARD
        .decode(cut_b64["content"].as_str().unwrap())
        .unwrap();
    assert_eq!(cut_decoded, binary_bytes[..4]);

    // Restart fallback: a fresh JobManager reads the persisted job/artifacts.
    let history_jobs = fnet_core::job::JobManager::with_handlers(
        Arc::new(state.config.lock().clone()),
        state.toolbox.clone(),
        Arc::new(fnet_features::handler_registry()),
    )
    .with_cache_dir(dir.path().join("cache"));
    let mut history_server = McpServer::new(
        Arc::new(state.config.lock().clone()),
        state.toolbox.clone(),
        history_jobs,
        String::new(),
        None,
    );
    let history_list = call_tool(&mut history_server, "list_artifacts", json!({}));
    assert_eq!(history_list["ok"], true, "{history_list}");
    assert_eq!(history_list["job_id"], job_id);
    assert_eq!(history_list["artifacts"], listed["artifacts"]);
    let history_get = call_tool(&mut history_server, "get_artifact", json!({"path": "flag.txt"}));
    assert_eq!(history_get["ok"], true, "{history_get}");
    assert_eq!(history_get["job_id"], job_id);
    assert_eq!(history_get["content"], auto["content"]);
}

#[tokio::test]
async fn mcp_artifact_errors_path_safety_and_limits() {
    let (dir, state) = test_state();
    let log_file = write_log(
        dir.path(),
        "mcp_artifact_errors.log",
        "2026-01-02T03:04:05Z info client_ip=10.0.0.7 用户登录成功 flag{mcp_artifact_errors}\n",
    );
    let mut server = server_with(&state, String::new(), None);
    let summary = call_tool(
        &mut server,
        "analyze",
        json!({
            "pcap_path": log_file.to_string_lossy(),
            "features": ["checkBox_61", "checkBox_64"],
        }),
    );
    assert_eq!(summary["ok"], true, "{summary}");
    let job_id = summary["job_id"].as_str().unwrap().to_string();
    let output = state.jobs.get(&job_id).unwrap().lock().output_dir.clone();
    std::fs::write(output.join("flag.txt"), "secret flag\n").unwrap();
    std::fs::create_dir_all(output.join("sub")).unwrap();
    std::fs::write(output.join("sub").join("nested.txt"), "nested\n").unwrap();

    // Unknown job and no-job errors.
    for tool in ["list_artifacts", "get_artifact"] {
        let args = if tool == "list_artifacts" {
            json!({"job_id": "0123456789abcdef"})
        } else {
            json!({"job_id": "0123456789abcdef", "path": "flag.txt"})
        };
        let response = call_tool_response(&mut server, tool, args);
        assert_eq!(response["isError"], true, "{tool}: {response}");
        let payload = tool_payload(&response);
        assert_eq!(payload["ok"], false);
        assert_eq!(payload["error"], "任务不存在: 0123456789abcdef");
    }
    let (_empty_dir, empty_state) = test_state();
    let mut empty_server = server_with(&empty_state, String::new(), None);
    let no_job_list = call_tool_response(&mut empty_server, "list_artifacts", json!({}));
    assert_eq!(no_job_list["isError"], true);
    assert_eq!(
        tool_payload(&no_job_list)["error"],
        "没有可用任务（先调用 analyze）"
    );
    let no_job_get =
        call_tool_response(&mut empty_server, "get_artifact", json!({"path": "flag.txt"}));
    assert_eq!(no_job_get["isError"], true);
    assert_eq!(
        tool_payload(&no_job_get)["error"],
        "没有可用任务（先调用 analyze）"
    );
    // Non-string job_id is rejected by both tools.
    let bad_job_list =
        call_tool_response(&mut server, "list_artifacts", json!({"job_id": 123}));
    assert_eq!(bad_job_list["isError"], true);
    assert_eq!(tool_payload(&bad_job_list)["error"], "job_id 必须是字符串");
    let bad_job_get = call_tool_response(
        &mut server,
        "get_artifact",
        json!({"job_id": 123, "path": "flag.txt"}),
    );
    assert_eq!(bad_job_get["isError"], true);
    assert_eq!(tool_payload(&bad_job_get)["error"], "job_id 必须是字符串");

    // Outside file plus symlink escaping the output directory.
    let outside = dir.path().join("outside_secret.txt");
    std::fs::write(&outside, "outside secret\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, output.join("escape.txt")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&output.join("flag.txt"), output.join("inside_link.txt")).unwrap();

    let path_cases = [
        json!({"path": "../outside_secret.txt"}),
        json!({"path": "sub/../../outside_secret.txt"}),
        json!({"path": ".."}),
        json!({"path": "."}),
        json!({"path": "./flag.txt"}),
        json!({"path": outside.to_string_lossy()}),
        json!({"path": "/etc/passwd"}),
        json!({"path": "sub/../flag.txt"}),
        json!({"path": "flag.txt\0.txt"}),
    ];
    for args in path_cases {
        let response = call_tool_response(&mut server, "get_artifact", args.clone());
        assert_eq!(response["isError"], true, "{args}: {response}");
        let payload = tool_payload(&response);
        assert_eq!(payload["ok"], false, "{args}: {payload}");
        let error = payload["error"].as_str().unwrap();
        assert!(error.contains("路径非法"), "{args}: {payload}");
    }
    #[cfg(unix)]
    {
        let response =
            call_tool_response(&mut server, "get_artifact", json!({"path": "escape.txt"}));
        assert_eq!(response["isError"], true, "{response}");
        let payload = tool_payload(&response);
        assert_eq!(payload["ok"], false);
        assert!(
            payload["error"].as_str().unwrap().contains("路径非法"),
            "{payload}"
        );
        // A symlink that stays inside the output directory is still readable.
        let inside = call_tool(&mut server, "get_artifact", json!({"path": "inside_link.txt"}));
        assert_eq!(inside["ok"], true, "{inside}");
        assert_eq!(inside["content"], "secret flag\n");
    }

    // Missing / invalid path arguments.
    let missing_path = call_tool_response(&mut server, "get_artifact", json!({}));
    assert_eq!(missing_path["isError"], true);
    assert_eq!(tool_payload(&missing_path)["error"], "缺少 path 参数");
    let bad_path_type = call_tool_response(&mut server, "get_artifact", json!({"path": 123}));
    assert_eq!(bad_path_type["isError"], true);
    assert_eq!(tool_payload(&bad_path_type)["error"], "path 必须是字符串");
    let empty_path = call_tool_response(&mut server, "get_artifact", json!({"path": "   "}));
    assert_eq!(empty_path["isError"], true);
    assert_eq!(tool_payload(&empty_path)["error"], "path 不能为空");

    // Nonexistent file and directory path.
    let missing_file =
        call_tool_response(&mut server, "get_artifact", json!({"path": "nope.txt"}));
    assert_eq!(missing_file["isError"], true, "{missing_file}");
    assert_eq!(
        tool_payload(&missing_file)["error"],
        "产出文件不存在: nope.txt"
    );
    let dir_path = call_tool_response(&mut server, "get_artifact", json!({"path": "sub"}));
    assert_eq!(dir_path["isError"], true, "{dir_path}");
    assert_eq!(tool_payload(&dir_path)["error"], "产出文件不存在: sub");

    // Invalid encoding values.
    for (encoding, expected_part) in [
        (json!("hex"), "不支持的 encoding: hex"),
        (json!("utf8"), "不支持的 encoding: utf8"),
        (json!(123), "不支持的 encoding: 123"),
        (json!(["text"]), "不支持的 encoding"),
    ] {
        let response = call_tool_response(
            &mut server,
            "get_artifact",
            json!({"path": "flag.txt", "encoding": encoding}),
        );
        assert_eq!(response["isError"], true, "{encoding}: {response}");
        let payload = tool_payload(&response);
        assert_eq!(payload["ok"], false);
        let error = payload["error"].as_str().unwrap();
        assert!(error.contains(expected_part), "{encoding}: {payload}");
        assert!(error.contains("auto / text / base64"), "{encoding}: {payload}");
    }
    // Empty/null encoding defaults to auto; case-insensitive names work.
    for encoding in [json!(""), json!(null), json!("TEXT"), json!("Base64")] {
        let result = call_tool(
            &mut server,
            "get_artifact",
            json!({"path": "flag.txt", "encoding": encoding}),
        );
        assert_eq!(result["ok"], true, "{encoding}: {result}");
    }

    // max_bytes validation and hard limit.
    let limit_error = format!(
        "max_bytes 必须是 1 到 {MCP_ARTIFACT_HARD_MAX_BYTES} 之间的整数（默认 {MCP_ARTIFACT_MAX_BYTES}，最大 8 MiB）"
    );
    for max_bytes in [
        json!(0),
        json!(-1),
        json!(1.5),
        json!("abc"),
        json!(true),
        json!(["10"]),
        json!(MCP_ARTIFACT_HARD_MAX_BYTES + 1),
    ] {
        let response = call_tool_response(
            &mut server,
            "get_artifact",
            json!({"path": "flag.txt", "max_bytes": max_bytes}),
        );
        assert_eq!(response["isError"], true, "{max_bytes}: {response}");
        let payload = tool_payload(&response);
        assert_eq!(payload["ok"], false);
        assert_eq!(payload["error"], limit_error, "{max_bytes}: {payload}");
    }
    // Boundary max_bytes values are accepted.
    for max_bytes in [json!(1), json!(MCP_ARTIFACT_HARD_MAX_BYTES)] {
        let result = call_tool(
            &mut server,
            "get_artifact",
            json!({"path": "flag.txt", "encoding": "base64", "max_bytes": max_bytes}),
        );
        assert_eq!(result["ok"], true, "{max_bytes}: {result}");
        assert_eq!(result["max_bytes"], max_bytes);
    }
}
