//! ``fnet`` command line entry point: headless CLI, WebUI server, MCP stdio
//! and PCAP-over-IP modes.

use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use clap::Parser;
use fnet_core::config::Config;
use fnet_core::job::{Job, JobManager};
use fnet_core::logfile::classify_input;
use fnet_core::paths;
use fnet_core::registry::{self, CATEGORIES, FEATURES};
use fnet_core::findings::MAX_FINDINGS;
use fnet_core::tshark::{
    prune_cache, tool_version, ToolBox, DEFAULT_CACHE_MAX_MB, DEFAULT_CACHE_TTL_DAYS, TOOL_NAMES,
};
use fnet_core::VERSION;
use fnet_features::{handler_registry, is_known_handler, KNOWN_EXTRA_HANDLERS};
use fnet_web::{mcp, pcapoip, serve_blocking_with};
use parking_lot::Mutex as PlMutex;
use serde_json::{json, Map, Value};

#[derive(Debug)]
enum LineOutcome {
    Ok,
    BrokenPipe,
    Failed(std::io::Error),
}

fn classify_write_result(result: std::io::Result<()>) -> LineOutcome {
    match result {
        Ok(()) => LineOutcome::Ok,
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => LineOutcome::BrokenPipe,
        Err(err) => LineOutcome::Failed(err),
    }
}

fn write_line_checked(mut stream: impl Write, text: &str) -> LineOutcome {
    classify_write_result(
        stream
            .write_all(text.as_bytes())
            .and_then(|()| stream.write_all(b"\n"))
            .and_then(|()| stream.flush()),
    )
}

fn write_text_checked(mut stream: impl Write, text: &str) -> LineOutcome {
    classify_write_result(
        stream
            .write_all(text.as_bytes())
            .and_then(|()| stream.flush()),
    )
}

fn line_exit_code(outcome: LineOutcome, name: &str, mut diagnostics: impl Write) -> Option<i32> {
    match outcome {
        LineOutcome::Ok => None,
        LineOutcome::BrokenPipe => Some(0),
        LineOutcome::Failed(err) => {
            let _ = writeln!(diagnostics, "写入 {name} 失败: {err}");
            Some(1)
        }
    }
}

fn write_line(stream: impl Write, text: &str, name: &str) {
    let outcome = write_line_checked(stream, text);
    if let Some(code) = line_exit_code(outcome, name, std::io::stderr().lock()) {
        std::process::exit(code);
    }
}

macro_rules! outln {
    ($($arg:tt)*) => {
        write_line(std::io::stdout().lock(), &format!($($arg)*), "stdout")
    };
}

macro_rules! errln {
    ($($arg:tt)*) => {
        write_line(std::io::stderr().lock(), &format!($($arg)*), "stderr")
    };
}

#[derive(Parser, Debug)]
#[command(
    name = "fnet",
    disable_version_flag = true,
    about = concat!("Fnet - CTF 流量分析工具箱 ", env!("CARGO_PKG_VERSION"))
)]
struct Args {
    /// 要分析的 pcap/pcapng 流量包或 .log/.txt/.jsonl/.csv 日志
    capture: Option<String>,

    /// 不启动 WebUI，直接在终端运行分析
    #[arg(short = 'C', long = "cli")]
    cli: bool,

    /// WebUI 监听地址（默认 127.0.0.1）
    #[arg(long)]
    host: Option<String>,

    /// WebUI 端口（默认 8765）
    #[arg(long)]
    port: Option<i64>,

    /// 启动后不自动打开浏览器
    #[arg(long = "no-browser")]
    no_browser: bool,

    /// 使用指定的 config.ini
    #[arg(long)]
    config: Option<String>,

    /// 逗号分隔的功能（checkBox_10 或 http.extract）；缺省按输入类型选择（抓包 2 项、日志 5 项）
    #[arg(long, default_value = "")]
    features: String,

    /// 运行全部 57 个功能
    #[arg(long = "all")]
    all: bool,

    /// 场景预设 ID（web/creds/c2/ics/logs/full）；与 --features 同用时取并集（预设在前）
    #[arg(long, default_value = "")]
    preset: String,

    /// 传给分析功能的额外参数，可重复
    #[arg(long = "param", value_name = "KEY=VALUE", action = clap::ArgAction::Append)]
    param: Vec<String>,

    /// 只向 stdout 输出 JSON（任务、结构化结果与统计）
    #[arg(long = "json")]
    json: bool,

    /// 导入正则/YARA 子集规则文件，命中写入 findings
    #[arg(long, default_value = "")]
    rules: String,

    /// 无状态功能按 N 个帧区间分片执行（默认 1）
    #[arg(long, default_value_t = 1)]
    shards: i64,

    /// 继续一个已暂停/中断的任务
    #[arg(long = "resume", value_name = "JOB_ID", default_value = "")]
    resume: String,

    /// 对比两个任务的 findings（输出新增/消失项）
    #[arg(long, num_args = 2, value_names = ["BASE", "TARGET"])]
    compare: Option<Vec<String>>,

    /// 对比结果输出格式：text、json、csv、html 或 markdown（仅与 --compare 搭配）
    #[arg(long = "compare-format", value_name = "FORMAT")]
    compare_format: Option<String>,

    /// 将对比结果写入文件（仅与 --compare 搭配；缺省输出到 stdout）
    #[arg(long = "compare-output", value_name = "FILE")]
    compare_output: Option<String>,

    /// 已知 WPA/WPA2 PSK，用于解密 802.11 数据帧
    #[arg(long = "wpa-psk", default_value = "")]
    wpa_psk: String,

    /// 以 MCP（Model Context Protocol）stdio 模式运行
    #[arg(long)]
    mcp: bool,

    /// 监听 127.0.0.1:PORT 接收 PCAP-over-IP 字节流
    #[arg(long = "pcap-over-ip", value_name = "PORT")]
    pcap_over_ip: Option<i64>,

    /// Kerberos keytab，用于解密 AS/TGS 响应与 PAC
    #[arg(long, default_value = "")]
    keytab: String,

    /// Kerberos 账号密码，用于派生密钥并解密响应
    #[arg(long = "kerberos-password", default_value = "")]
    kerberos_password: String,

    /// Kerberos 原始密钥（hex），优先级最高
    #[arg(long = "kerberos-key", default_value = "")]
    kerberos_key: String,

    /// 清理 tshark 结果缓存（按 TTL 与容量上限）后退出
    #[arg(long = "clean-cache")]
    clean_cache: bool,

    /// 列出全部功能后退出
    #[arg(long = "list-features")]
    list_features: bool,

    /// 列出场景预设后退出
    #[arg(long = "list-presets")]
    list_presets: bool,

    /// 列出依赖的外部工具后退出
    #[arg(long = "list-tools")]
    list_tools: bool,

    /// 检查运行环境后退出
    #[arg(long)]
    doctor: bool,

    /// 显示版本后退出
    #[arg(long = "version")]
    version: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompareFormat {
    Text,
    Json,
    Csv,
    Html,
    Markdown,
}

fn parse_compare_format(raw: &str) -> Option<CompareFormat> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "text" => Some(CompareFormat::Text),
        "json" => Some(CompareFormat::Json),
        "csv" => Some(CompareFormat::Csv),
        "html" => Some(CompareFormat::Html),
        "markdown" => Some(CompareFormat::Markdown),
        _ => None,
    }
}

fn validate_compare_args(args: &Args) -> Result<CompareFormat, String> {
    let explicit = match args.compare_format.as_deref() {
        Some(raw) => Some(parse_compare_format(raw).ok_or_else(|| {
            format!(
                "未知的对比输出格式: {}（可选: text、json、csv、html、markdown）",
                raw.trim()
            )
        })?),
        None => None,
    };
    if let Some(format) = explicit {
        if args.json && format != CompareFormat::Json {
            return Err(format!(
                "--json 与 --compare-format {} 冲突：请只指定一种输出格式",
                args.compare_format.as_deref().unwrap_or("").trim()
            ));
        }
    }
    if let Some(output) = args.compare_output.as_deref() {
        if output.trim().is_empty() {
            return Err("--compare-output 需要指定输出文件路径".to_string());
        }
    }
    let mut stray = Vec::new();
    if args.compare_format.is_some() {
        stray.push("--compare-format");
    }
    if args.compare_output.is_some() {
        stray.push("--compare-output");
    }
    if !stray.is_empty() && args.compare.is_none() {
        return Err(format!("{} 仅可与 --compare 搭配使用", stray.join(" 和 ")));
    }
    Ok(match (explicit, args.json) {
        (Some(format), _) => format,
        (None, true) => CompareFormat::Json,
        (None, false) => CompareFormat::Text,
    })
}

struct Runtime {
    config: Arc<Config>,
    toolbox: ToolBox,
    jobs: JobManager,
}

fn build(config: Option<Config>) -> Runtime {
    let config = Arc::new(config.unwrap_or_else(|| Config::new(None)));
    let toolbox = ToolBox::new(config.clone());
    let jobs = JobManager::with_handlers(
        config.clone(),
        toolbox.clone(),
        Arc::new(handler_registry()),
    );
    Runtime {
        config,
        toolbox,
        jobs,
    }
}

fn parse_params(items: &[String]) -> Map<String, Value> {
    let mut params = Map::new();
    for item in items {
        let (key, value) = match item.split_once('=') {
            Some((key, value)) => (key, value),
            None => (item.as_str(), "1"),
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        let lowered = value.trim().to_lowercase();
        let parsed = match lowered.as_str() {
            "true" | "yes" | "on" => Value::Bool(true),
            "false" | "no" | "off" => Value::Bool(false),
            _ => Value::String(value.to_string()),
        };
        params.insert(key.to_string(), parsed);
    }
    params
}

fn collect_params(args: &Args) -> Map<String, Value> {
    let mut params = parse_params(&args.param);
    if !args.rules.is_empty() {
        params.insert("rules".into(), Value::String(args.rules.clone()));
    }
    if !args.wpa_psk.is_empty() {
        params.insert("wifi_psk".into(), Value::String(args.wpa_psk.clone()));
    }
    if !args.keytab.is_empty() {
        params.insert(
            "kerberos_keytab".into(),
            Value::String(args.keytab.clone()),
        );
    }
    if !args.kerberos_password.is_empty() {
        params.insert(
            "kerberos_password".into(),
            Value::String(args.kerberos_password.clone()),
        );
    }
    if !args.kerberos_key.is_empty() {
        params.insert(
            "kerberos_key".into(),
            Value::String(args.kerberos_key.clone()),
        );
    }
    params
}

fn parse_feature_tokens(
    spec: &str,
    selected: &mut Vec<String>,
    registry: &fnet_core::handler::HandlerRegistry,
) -> Result<(), String> {
    for token in spec.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let feature = registry::by_checkbox(token).or_else(|| registry::by_handler(token));
        match feature {
            Some(feature) => {
                if !selected.iter().any(|item| item == feature.checkbox) {
                    selected.push(feature.checkbox.to_string());
                }
            }
            None => {
                if !token.contains('.') || !is_known_handler(registry, token) {
                    return Err(format!("未知功能: {token}（用 --list-features 查看）"));
                }
                if !selected.iter().any(|item| item == token) {
                    selected.push(token.to_string());
                }
            }
        }
    }
    Ok(())
}

fn unknown_preset_error(id: &str) -> String {
    let available: Vec<&str> = registry::PRESETS.iter().map(|preset| preset.id).collect();
    format!(
        "未知预设: {id}（可用预设: {}；用 --list-presets 查看）",
        available.join("、")
    )
}

fn select_features_with_preset(
    spec: &str,
    preset: &str,
    run_all: bool,
    kind: &str,
    registry: &fnet_core::handler::HandlerRegistry,
) -> Result<Vec<String>, String> {
    let preset_id = preset.trim();
    let preset_selected = if preset_id.is_empty() {
        None
    } else {
        match registry::preset_features(preset_id) {
            Some(features) => Some(features),
            None => return Err(unknown_preset_error(preset_id)),
        }
    };
    if run_all {
        return Ok(FEATURES.iter().map(|f| f.checkbox.to_string()).collect());
    }
    if let Some(features) = preset_selected {
        let mut selected: Vec<String> = features.iter().map(|id| id.to_string()).collect();
        if !spec.is_empty() {
            parse_feature_tokens(spec, &mut selected, registry)?;
        }
        return Ok(selected);
    }
    if spec.is_empty() {
        return Ok(registry::default_features_for(kind)
            .into_iter()
            .map(str::to_string)
            .collect());
    }
    let mut selected: Vec<String> = Vec::new();
    parse_feature_tokens(spec, &mut selected, registry)?;
    Ok(selected)
}

#[cfg(test)]
fn select_features(
    spec: &str,
    run_all: bool,
    kind: &str,
    registry: &fnet_core::handler::HandlerRegistry,
) -> Result<Vec<String>, String> {
    select_features_with_preset(spec, "", run_all, kind, registry)
}

fn list_features() {
    outln!("{:<14} {:<10} {:<26} 标题", "复选框", "分类", "处理器");
    outln!("{}", "-".repeat(96));
    let mut by_category: HashMap<&str, Vec<&registry::Feature>> = HashMap::new();
    for feature in FEATURES {
        by_category.entry(feature.category).or_default().push(feature);
    }
    let names: HashMap<&str, &str> = CATEGORIES
        .iter()
        .map(|category| (category.key, category.name))
        .collect();
    for category in CATEGORIES {
        let Some(items) = by_category.get(category.key) else {
            continue;
        };
        if items.is_empty() {
            continue;
        }
        outln!("\n[{}]", names.get(category.key).copied().unwrap_or(category.key));
        for feature in items {
            let flag = if feature.default { "*" } else { " " };
            outln!(
                "{}{:<13} {:<10} {:<26} {}",
                flag, feature.checkbox, feature.category, feature.handler, feature.title
            );
            if !feature.needs.is_empty() {
                outln!("{:<14} 需要: {}", "", feature.needs.join(", "));
            }
        }
    }
    outln!("\n* = 默认勾选（抓包）；日志输入默认勾选 checkBox_61–checkBox_65");
}

fn features_in_display_order() -> Vec<(&'static registry::Category, Vec<&'static registry::Feature>)>
{
    let mut by_category: HashMap<&str, Vec<&registry::Feature>> = HashMap::new();
    for feature in FEATURES {
        by_category.entry(feature.category).or_default().push(feature);
    }
    let mut ordered = Vec::new();
    for category in CATEGORIES {
        if let Some(items) = by_category.remove(category.key) {
            if !items.is_empty() {
                ordered.push((category, items));
            }
        }
    }
    ordered
}

fn feature_json(feature: &registry::Feature, category: &registry::Category) -> Value {
    let mut item = Map::new();
    item.insert("id".into(), json!(feature.checkbox));
    item.insert("checkbox".into(), json!(feature.checkbox));
    item.insert("kind".into(), json!("checkbox"));
    if let Value::Object(rest) = registry::feature_dict(feature) {
        for (key, value) in rest {
            if key != "checkbox" {
                item.insert(key, value);
            }
        }
    }
    item.insert("category_name".into(), json!(category.name));
    item.insert("category_name_en".into(), json!(category.name_en));
    Value::Object(item)
}

fn extra_handler_json(
    handler: &str,
    kind: &str,
    category: &str,
    category_name: &str,
    category_name_en: &str,
    registry: &fnet_core::handler::HandlerRegistry,
) -> Value {
    json!({
        "id": handler,
        "handler": handler,
        "kind": kind,
        "category": category,
        "category_name": category_name,
        "category_name_en": category_name_en,
        "has_checkbox": false,
        "default": false,
        "registered": registry.contains(handler),
        "selectable": is_known_handler(registry, handler),
    })
}

fn list_features_json() -> Value {
    let registry = handler_registry();
    let mut features = Vec::new();
    let mut categories = Vec::new();
    for (category, items) in features_in_display_order() {
        categories.push(json!({
            "key": category.key,
            "name": category.name,
            "name_en": category.name_en,
            "count": items.len(),
        }));
        for feature in items {
            features.push(feature_json(feature, category));
        }
    }
    let protocols: Vec<Value> = registry
        .names()
        .into_iter()
        .filter(|name| name.starts_with("protocols."))
        .map(|name| {
            extra_handler_json(
                name,
                "protocol",
                "protocols",
                "扩展协议处理器",
                "Extended protocol handlers",
                &registry,
            )
        })
        .collect();
    let extra_handlers: Vec<Value> = KNOWN_EXTRA_HANDLERS
        .iter()
        .map(|name| {
            extra_handler_json(
                name,
                "extra",
                "extra",
                "额外处理器",
                "Extra handlers",
                &registry,
            )
        })
        .collect();
    let feature_count = features.len();
    let category_count = categories.len();
    let protocol_count = protocols.len();
    let extra_count = extra_handlers.len();
    json!({
        "ok": true,
        "version": VERSION,
        "count": feature_count,
        "category_count": category_count,
        "categories": categories,
        "features": features,
        "protocols": protocols,
        "extra_handlers": extra_handlers,
        "counts": {
            "features": feature_count,
            "categories": category_count,
            "protocols": protocol_count,
            "extra_handlers": extra_count,
            "handlers": feature_count + protocol_count + extra_count,
        },
        "defaults": {
            "pcap": registry::default_features_for("pcap"),
            "log": registry::default_features_for("log"),
        },
    })
}

fn list_presets_text() -> String {
    let mut out = String::new();
    out.push_str("场景预设（--preset <ID>）：\n");
    out.push_str(&format!("{:<8} {:<6} {}", "预设", "功能数", "标题 / 英文标题"));
    out.push('\n');
    out.push_str(&"-".repeat(96));
    for preset in registry::PRESETS {
        out.push_str(&format!(
            "\n{:<8} {:<6} {} / {}",
            preset.id,
            preset.features.len(),
            preset.title,
            preset.title_en
        ));
        out.push_str(&format!("\n{:<8} 说明: {}", "", preset.description));
        out.push_str(&format!("\n{:<8} 功能: {}", "", preset.features.join(", ")));
    }
    out.push_str("\n\n用 --preset <ID> 应用场景预设；与 --features 同用时取并集（预设在前）");
    out
}

fn list_presets_json() -> Value {
    let presets: Vec<Value> = registry::PRESETS.iter().map(registry::preset_dict).collect();
    json!({
        "ok": true,
        "version": VERSION,
        "count": presets.len(),
        "presets": presets,
    })
}

fn tool_status(key: &str, available: bool) -> &'static str {
    if available {
        "ok"
    } else if key == "tshark" {
        "fail"
    } else {
        "warn"
    }
}

fn list_tools_json(runtime: &Runtime) -> Value {
    let mut tools = Vec::new();
    let mut missing = Vec::new();
    let mut available_count = 0usize;
    for &(key, command) in TOOL_NAMES {
        let path = runtime.toolbox.path(key);
        let available = path.is_some();
        if available {
            available_count += 1;
        } else {
            missing.push(key);
        }
        tools.push(json!({
            "name": key,
            "command": command,
            "available": available,
            "status": tool_status(key, available),
            "path": path,
        }));
    }
    let tool_count = tools.len();
    json!({
        "ok": true,
        "version": VERSION,
        "config": runtime.config.path.display().to_string(),
        "count": tool_count,
        "available": available_count,
        "missing": missing,
        "tools": tools,
    })
}

fn combine_status<'a>(statuses: impl IntoIterator<Item = &'a str>) -> &'static str {
    let mut result = "ok";
    for status in statuses {
        match status {
            "fail" => return "fail",
            "warn" => result = "warn",
            _ => {}
        }
    }
    result
}

fn doctor_json(runtime: &Runtime) -> Value {
    let config_path = runtime.config.path.display().to_string();
    let config_exists = runtime.config.path.exists();
    let config_loaded = runtime.config.load_error.is_empty();
    let config_detail = if config_loaded {
        format!("配置文件: {config_path}")
    } else {
        format!("配置文件: {config_path}（{}）", runtime.config.load_error)
    };
    let rust_version = env!("FNET_RUSTC_VERSION");
    let os = std::env::consts::OS;
    let version_tools = ["tshark", "java", "hashcat"];
    let mut checks = Vec::new();
    checks.push(json!({
        "name": "config",
        "status": if config_loaded { "ok" } else { "fail" },
        "detail": config_detail,
        "path": config_path,
        "exists": config_exists,
    }));
    checks.push(json!({
        "name": "rust",
        "status": "ok",
        "detail": format!("Rust: {rust_version} ({os})"),
        "version": rust_version,
        "os": os,
    }));
    let mut tools = Vec::new();
    let mut missing = Vec::new();
    for &(key, command) in TOOL_NAMES {
        let path = runtime.toolbox.path(key);
        let available = path.is_some();
        if !available {
            missing.push(key);
        }
        let version = if available && version_tools.contains(&key) {
            path.as_deref()
                .map(|path| tool_version(path, 5))
                .filter(|version| !version.is_empty())
        } else {
            None
        };
        let status = if !available {
            if key == "tshark" {
                "fail"
            } else {
                "warn"
            }
        } else if version_tools.contains(&key) && version.is_none() {
            "warn"
        } else {
            "ok"
        };
        let detail = if version_tools.contains(&key) {
            match &version {
                Some(version) => format!("{key} 版本: {version}"),
                None => format!("{key} 版本: 未找到"),
            }
        } else if let Some(path) = &path {
            path.clone()
        } else {
            "未找到".to_string()
        };
        let mut tool = Map::new();
        tool.insert("name".into(), json!(key));
        tool.insert("command".into(), json!(command));
        tool.insert("available".into(), json!(available));
        tool.insert("status".into(), json!(status));
        tool.insert("path".into(), json!(path));
        if version_tools.contains(&key) {
            tool.insert("version".into(), json!(version));
        }
        tool.insert("detail".into(), json!(detail));
        tools.push(Value::Object(tool.clone()));
        let mut check = tool;
        check.insert("kind".into(), json!("tool"));
        check.insert("required".into(), json!(key == "tshark"));
        checks.push(Value::Object(check));
    }
    let missing_detail = format!(
        "缺失工具: {}",
        if missing.is_empty() {
            "无".to_string()
        } else {
            missing.join(", ")
        }
    );
    let missing_status = if missing.is_empty() {
        "ok"
    } else if missing.contains(&"tshark") {
        "fail"
    } else {
        "warn"
    };
    let missing_json = json!(missing);
    checks.push(json!({
        "name": "missing_tools",
        "status": missing_status,
        "detail": missing_detail,
        "missing": missing_json,
    }));
    let status = combine_status(
        checks
            .iter()
            .filter_map(|check| check.get("status").and_then(Value::as_str)),
    );
    json!({
        "ok": true,
        "status": status,
        "version": VERSION,
        "config": config_path,
        "config_exists": config_exists,
        "rust": {
            "version": rust_version,
            "os": os,
        },
        "tools": tools,
        "missing_tools": missing,
        "checks": checks,
    })
}

fn clean_cache() -> i32 {
    let directory = paths::cache_dir().join("tshark");
    if !directory.is_dir() {
        outln!("缓存目录为空: {}", directory.display());
        return 0;
    }
    let before: u64 = std::fs::read_dir(&directory)
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| {
                    let path = entry.path();
                    path.is_file() && path.extension().map(|ext| ext == "tsv").unwrap_or(false)
                })
                .filter_map(|entry| entry.metadata().ok().map(|meta| meta.len()))
                .sum()
        })
        .unwrap_or(0);
    let max_bytes = DEFAULT_CACHE_MAX_MB * 1024 * 1024;
    let ttl_seconds = (DEFAULT_CACHE_TTL_DAYS * 86_400) as f64;
    let (removed, freed) = prune_cache(&directory, max_bytes, ttl_seconds, None);
    let after = before.saturating_sub(freed);
    outln!("缓存目录: {}", directory.display());
    outln!(
        "删除 {} 个文件，释放 {:.1} MB；剩余 {:.1} MB（上限 {} MB / {} 天）",
        removed,
        freed as f64 / 1024.0 / 1024.0,
        after as f64 / 1024.0 / 1024.0,
        DEFAULT_CACHE_MAX_MB,
        DEFAULT_CACHE_TTL_DAYS
    );
    0
}

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

fn install_interrupt_handler() {
    let _ = ctrlc::set_handler(|| {
        INTERRUPTED.store(true, Ordering::SeqCst);
    });
}

fn wait_for_job(job: &Arc<PlMutex<Job>>, manager: &JobManager, json_mode: bool) -> i32 {
    if json_mode {
        loop {
            let generation = manager.completion_generation();
            let status = job.lock().status.clone();
            if matches!(status.as_str(), "done" | "error" | "cancelled" | "paused") {
                return 0;
            }
            if INTERRUPTED.load(Ordering::SeqCst) {
                errln!("\n收到中断，正在取消任务…");
                let job_id = job.lock().id.clone();
                manager.cancel(&job_id);
                let deadline = Instant::now() + Duration::from_secs(10);
                while Instant::now() < deadline {
                    let status = job.lock().status.clone();
                    if matches!(status.as_str(), "done" | "error" | "cancelled" | "paused") {
                        break;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                return 130;
            }
            manager.wait_for_completion(generation);
        }
    }
    let mut cursor = 0u64;
    loop {
        let (records, status) = {
            let guard = job.lock();
            (guard.log.records_since(cursor, None), guard.status.clone())
        };
        for record in &records {
            outln!("{}", record.line());
            cursor = record.seq;
        }
        if matches!(status.as_str(), "done" | "error" | "cancelled" | "paused") {
            let remaining = job.lock().log.records_since(cursor, None);
            for record in remaining {
                outln!("{}", record.line());
            }
            return 0;
        }
        if INTERRUPTED.load(Ordering::SeqCst) {
            errln!("\n收到中断，正在取消任务…");
            let job_id = job.lock().id.clone();
            manager.cancel(&job_id);
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                let status = job.lock().status.clone();
                if matches!(status.as_str(), "done" | "error" | "cancelled" | "paused") {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            return 130;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn print_json(value: &Value) {
    match serde_json::to_string_pretty(value) {
        Ok(text) => outln!("{text}"),
        Err(_) => outln!("{{}}"),
    }
}

fn json_payload(job: &Arc<PlMutex<Job>>, manager: &JobManager, include_artifacts: bool) -> Value {
    let job_id = job.lock().id.clone();
    let found = manager
        .findings_for(&job_id, "", "", "", MAX_FINDINGS)
        .unwrap_or_else(|| json!({}));
    let job_dict = job.lock().as_dict();
    let status = job.lock().status.clone();
    let findings = found
        .get("findings")
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new()));
    let count = found
        .get("total")
        .cloned()
        .unwrap_or_else(|| json!(job.lock().findings.len()));
    let kinds = found
        .get("kinds")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let mut payload = Map::new();
    payload.insert(
        "ok".into(),
        Value::Bool(status == "done" || status == "cancelled"),
    );
    payload.insert("job".into(), job_dict);
    payload.insert("findings".into(), findings);
    payload.insert("count".into(), count);
    payload.insert("kinds".into(), kinds);
    if include_artifacts {
        payload.insert(
            "artifacts".into(),
            Value::Array(manager.artifacts_json(job)),
        );
    }
    Value::Object(payload)
}

fn run_headless(args: &Args, runtime: &Runtime) -> i32 {
    install_interrupt_handler();
    let Some(raw_capture) = args.capture.as_deref() else {
        errln!("需要指定输入文件（流量包或日志）");
        return 2;
    };
    let capture = paths::expanduser(raw_capture);
    if !capture.is_file() {
        errln!("输入文件不存在: {}", capture.display());
        return 2;
    }
    let Some(kind) = classify_input(&capture) else {
        let suffix = capture
            .extension()
            .map(|ext| format!(".{}", ext.to_string_lossy()))
            .or_else(|| capture.file_name().map(|n| n.to_string_lossy().to_string()))
            .unwrap_or_else(|| capture.to_string_lossy().to_string());
        errln!("不支持的输入文件类型: {suffix}");
        return 2;
    };
    let checkboxes = match select_features_with_preset(
        &args.features,
        &args.preset,
        args.all,
        kind,
        runtime.jobs.handlers(),
    ) {
        Ok(selected) => selected,
        Err(message) => {
            errln!("{message}");
            return 2;
        }
    };
    if checkboxes.is_empty() {
        errln!("没有选择任何功能");
        return 2;
    }
    let params = collect_params(args);
    let capture_str = capture.to_string_lossy().to_string();
    let job = match runtime
        .jobs
        .submit(&capture_str, &checkboxes, params, args.shards.max(1) as u32)
    {
        Ok(job) => job,
        Err(err) => {
            errln!("无法创建任务: {err}");
            return 2;
        }
    };
    let (job_id, output_dir, feature_count) = {
        let guard = job.lock();
        (guard.id.clone(), guard.output_dir.clone(), guard.features.len())
    };
    let capture_name = capture
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| capture_str.clone());
    if !args.json {
        outln!("任务 {job_id} | {capture_name} | {feature_count} 个功能");
        outln!("输出目录: {}", output_dir.display());
        outln!("{}", "-".repeat(78));
    }
    let code = wait_for_job(&job, &runtime.jobs, args.json);
    if code != 0 {
        return code;
    }
    let status = job.lock().status.clone();
    if args.json {
        print_json(&json_payload(&job, &runtime.jobs, true));
    } else {
        outln!("{}", "-".repeat(78));
        let paths: Vec<(&str, String)> = {
            let guard = job.lock();
            vec![
                ("报告", guard.report_path.clone()),
                ("Markdown 报告", guard.report_markdown_path.clone()),
                ("HTML 报告", guard.report_html_path.clone()),
                ("结构化结果", guard.findings_path.clone()),
                ("结果 CSV", guard.findings_csv_path.clone()),
            ]
        };
        for (label, path) in paths {
            if !path.is_empty() {
                outln!("{label}: {path}");
            }
        }
        let finding_count = job.lock().findings.len();
        if finding_count > 0 {
            outln!("共记录 {finding_count} 条结构化结果（WebUI 的“分析结果”页可排序筛选）");
        }
    }
    if status == "done" {
        0
    } else if status == "cancelled" || status == "paused" {
        130
    } else {
        1
    }
}

fn run_resume(args: &Args, runtime: &Runtime) -> i32 {
    install_interrupt_handler();
    let Some(job) = runtime.jobs.resume(&args.resume) else {
        errln!("任务不可恢复或不存在: {}", args.resume);
        return 2;
    };
    let (job_id, pcap_name, completed, total) = {
        let guard = job.lock();
        (
            guard.id.clone(),
            guard.pcap_name(),
            guard.completed.len(),
            guard.features.len(),
        )
    };
    if !args.json {
        outln!("继续任务 {job_id} | {pcap_name} | 已完成 {completed}/{total}");
        outln!("{}", "-".repeat(78));
    }
    let code = wait_for_job(&job, &runtime.jobs, args.json);
    if code != 0 {
        return code;
    }
    let status = job.lock().status.clone();
    if args.json {
        print_json(&json_payload(&job, &runtime.jobs, false));
    }
    if status == "done" {
        0
    } else {
        1
    }
}

fn render_compare_text(result: &Value, base: &str, target: &str) -> String {
    let base_name = result
        .get("base_name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("?");
    let target_name = result
        .get("target_name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("?");
    let counts = result.get("counts").cloned().unwrap_or_else(|| json!({}));
    let count_of = |key: &str| counts.get(key).and_then(Value::as_u64).unwrap_or(0);
    let mut out = String::new();
    out.push_str(&format!("基准 {base} ({base_name})\n"));
    out.push_str(&format!("对比 {target} ({target_name})\n"));
    out.push_str(&format!(
        "新增 {} 条，消失 {} 条，共有 {} 条\n",
        count_of("added"),
        count_of("removed"),
        count_of("common")
    ));
    for (label, key) in [("新增", "added"), ("消失", "removed")] {
        let Some(items) = result.get(key).and_then(Value::as_array) else {
            continue;
        };
        if items.is_empty() {
            continue;
        }
        out.push_str(&format!("\n== {label} ==\n"));
        for item in items.iter().take(100) {
            let kind = item.get("kind").and_then(Value::as_str).unwrap_or("");
            let summary = item.get("summary").and_then(Value::as_str).unwrap_or("");
            out.push_str(&format!("  [{kind}] {summary}\n"));
        }
    }
    out
}

fn write_compare_file(path: &std::path::Path, content: &str) -> Result<(), String> {
    let mut file = std::fs::File::create(path)
        .map_err(|err| format!("写入 {} 失败: {err}", path.display()))?;
    match write_text_checked(&mut file, content) {
        LineOutcome::Ok => Ok(()),
        LineOutcome::BrokenPipe => Err(format!("写入 {} 失败: 管道已关闭", path.display())),
        LineOutcome::Failed(err) => Err(format!("写入 {} 失败: {err}", path.display())),
    }
}

fn run_compare(args: &Args, runtime: &Runtime, format: CompareFormat) -> i32 {
    let pair = args.compare.as_ref().expect("compare args");
    let base = pair[0].as_str();
    let target = pair[1].as_str();
    let Some(result) = runtime.jobs.compare(base, target, MAX_FINDINGS) else {
        errln!("任务不存在");
        return 2;
    };
    let content = match format {
        CompareFormat::Text => render_compare_text(&result, base, target),
        CompareFormat::Json => match serde_json::to_string_pretty(&fnet_web::compare_json(&result)) {
            Ok(text) => format!("{text}\n"),
            Err(_) => "{}\n".to_string(),
        },
        CompareFormat::Csv => fnet_web::compare_csv(&result),
        CompareFormat::Html => fnet_web::compare_html(&result),
        CompareFormat::Markdown => fnet_web::compare_markdown(&result),
    };
    if let Some(raw_output) = args.compare_output.as_deref() {
        let path = paths::expanduser(raw_output);
        match write_compare_file(&path, &content) {
            Ok(()) => 0,
            Err(message) => {
                errln!("{message}");
                1
            }
        }
    } else {
        let outcome = write_text_checked(std::io::stdout().lock(), &content);
        line_exit_code(outcome, "stdout", std::io::stderr().lock()).unwrap_or(0)
    }
}

fn serve(args: &Args, runtime: &Runtime) -> i32 {
    let host = args
        .host
        .clone()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            let configured = runtime.config.get("host", "config", "");
            if configured.is_empty() {
                "127.0.0.1".to_string()
            } else {
                configured
            }
        });
    let port = args
        .port
        .filter(|value| *value != 0)
        .unwrap_or_else(|| runtime.config.get_int("port", "config", 8765));
    let open_browser =
        !args.no_browser && runtime.config.get_bool("open_browser", "config", true);

    let mut initial_pcap = String::new();
    if let Some(raw_capture) = args.capture.as_deref() {
        let capture = paths::expanduser(raw_capture);
        if !capture.is_file() {
            errln!("警告: 输入文件不存在: {}", capture.display());
        } else if classify_input(&capture).is_none() {
            let suffix = capture
                .extension()
                .map(|ext| format!(".{}", ext.to_string_lossy()))
                .unwrap_or_default();
            errln!("警告: 不支持的文件类型: {suffix}");
        } else {
            initial_pcap = capture
                .canonicalize()
                .unwrap_or(capture)
                .to_string_lossy()
                .to_string();
        }
    }
    let mut initial_features: Vec<String> = Vec::new();
    if !args.features.is_empty() || args.all || !args.preset.is_empty() {
        match select_features_with_preset(
            &args.features,
            &args.preset,
            args.all,
            "pcap",
            runtime.jobs.handlers(),
        ) {
            Ok(selected) => initial_features = selected,
            Err(message) => {
                errln!("{message}");
                return 2;
            }
        }
    }
    if port < 0 || port > 65535 {
        errln!("无法在 {host}:{port} 启动服务: 端口超出范围");
        return 1;
    }
    if let Err(err) = serve_blocking_with(
        runtime.config.clone(),
        runtime.toolbox.clone(),
        Some(runtime.jobs.clone()),
        &host,
        port as u16,
        initial_pcap,
        initial_features,
        open_browser,
    ) {
        let message = if err.starts_with("无法在") {
            err
        } else {
            format!("无法在 {host}:{port} 启动服务: {err}")
        };
        errln!("{message}");
        errln!("可以换一个端口: fnet --port 9000");
        return 1;
    }
    0
}

fn run_mcp(args: &Args, runtime: &Runtime) -> i32 {
    let mut default_pcap = String::new();
    let mut input_kind = "pcap";
    if let Some(raw_capture) = args.capture.as_deref() {
        let capture = paths::expanduser(raw_capture);
        if capture.is_file() {
            default_pcap = capture
                .canonicalize()
                .unwrap_or(capture.clone())
                .to_string_lossy()
                .to_string();
            input_kind = classify_input(&capture).unwrap_or("pcap");
        } else {
            errln!("警告: 输入文件不存在: {}", capture.display());
        }
    }
    let mut default_features: Option<Vec<String>> = None;
    if !args.features.is_empty() || args.all || !args.preset.is_empty() {
        match select_features_with_preset(
            &args.features,
            &args.preset,
            args.all,
            input_kind,
            runtime.jobs.handlers(),
        ) {
            Ok(selected) => default_features = Some(selected),
            Err(message) => {
                errln!("{message}");
                return 2;
            }
        }
    }
    mcp::serve_stdio(
        runtime.config.clone(),
        runtime.toolbox.clone(),
        runtime.jobs.clone(),
        default_pcap,
        default_features,
    )
}

fn run_pcap_over_ip(args: &Args, runtime: &Runtime) -> i32 {
    install_interrupt_handler();
    let checkboxes = match select_features_with_preset(
        &args.features,
        &args.preset,
        args.all,
        "pcap",
        runtime.jobs.handlers(),
    ) {
        Ok(selected) => selected,
        Err(message) => {
            errln!("{message}");
            return 2;
        }
    };
    if checkboxes.is_empty() {
        errln!("没有选择任何功能");
        return 2;
    }
    let port = args.pcap_over_ip.unwrap_or_default();
    let params = collect_params(args);
    let shards = args.shards.max(1) as u32;
    pcapoip::run_server(
        &runtime.config,
        runtime.jobs.clone(),
        port,
        args.host.clone(),
        checkboxes,
        params,
        shards,
        || INTERRUPTED.load(Ordering::SeqCst),
    )
}

fn main() {
    let args = Args::parse();

    if args.version {
        outln!("Fnet {VERSION}");
        return;
    }
    if args.list_presets {
        if args.json {
            print_json(&list_presets_json());
        } else {
            outln!("{}", list_presets_text());
        }
        return;
    }
    if args.list_features {
        if args.json {
            print_json(&list_features_json());
        } else {
            list_features();
        }
        return;
    }
    if args.clean_cache {
        std::process::exit(clean_cache());
    }
    let compare_format = match validate_compare_args(&args) {
        Ok(format) => format,
        Err(message) => {
            errln!("{message}");
            std::process::exit(2);
        }
    };

    let config = if let Some(path) = args.config.as_deref() {
        let config = Config::new(Some(paths::expanduser(path)));
        if !config.load_error.is_empty() {
            errln!("{}", config.load_error);
            std::process::exit(2);
        }
        Some(config)
    } else {
        None
    };
    let runtime = build(config);

    if args.list_tools {
        if args.json {
            print_json(&list_tools_json(&runtime));
        } else {
            outln!("{}", runtime.jobs.describe_environment());
        }
        return;
    }
    if args.doctor {
        if args.json {
            print_json(&doctor_json(&runtime));
            return;
        }
        outln!("{}", runtime.jobs.describe_environment());
        outln!("配置文件: {}", runtime.config.path.display());
        outln!(
            "Rust: {} ({})",
            env!("FNET_RUSTC_VERSION"),
            std::env::consts::OS
        );
        for tool in ["tshark", "java", "hashcat"] {
            let version = runtime
                .toolbox
                .path(tool)
                .map(|path| tool_version(&path, 5))
                .filter(|version| !version.is_empty())
                .unwrap_or_else(|| "未找到".to_string());
            outln!("{tool} 版本: {version}");
        }
        let missing: Vec<&str> = TOOL_NAMES
            .iter()
            .filter(|(key, _)| runtime.toolbox.path(key).is_none())
            .map(|(key, _)| *key)
            .collect();
        outln!(
            "缺失工具: {}",
            if missing.is_empty() {
                "无".to_string()
            } else {
                missing.join(", ")
            }
        );
        return;
    }

    let code = if args.mcp {
        run_mcp(&args, &runtime)
    } else if args.pcap_over_ip.is_some() {
        run_pcap_over_ip(&args, &runtime)
    } else if args.cli {
        run_headless(&args, &runtime)
    } else if !args.resume.is_empty() {
        run_resume(&args, &runtime)
    } else if args.compare.is_some() {
        run_compare(&args, &runtime, compare_format)
    } else {
        serve(&args, &runtime)
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_params_handles_booleans_and_bare_keys() {
        let params = parse_params(&[
            "key=value".into(),
            "flag".into(),
            "yes=true".into(),
            "no=OFF".into(),
            " spaced = x ".into(),
            "=ignored".into(),
        ]);
        assert_eq!(params["key"], json!("value"));
        assert_eq!(params["flag"], json!("1"));
        assert_eq!(params["yes"], json!(true));
        assert_eq!(params["no"], json!(false));
        assert_eq!(params["spaced"], json!(" x "));
        assert!(!params.contains_key(""));
    }

    #[test]
    fn select_features_matches_registry_rules() {
        let registry = handler_registry();
        let defaults = select_features("", false, "pcap", &registry).unwrap();
        assert_eq!(defaults.len(), 2);
        let log_defaults = select_features("", false, "log", &registry).unwrap();
        assert_eq!(log_defaults.len(), 5);
        let all = select_features("", true, "pcap", &registry).unwrap();
        assert_eq!(all.len(), 57);
        let picked =
            select_features("checkBox_10,http.extract,webshell.decrypt", false, "pcap", &registry)
                .unwrap();
        assert_eq!(
            picked,
            vec!["checkBox_10", "checkBox_30", "webshell.decrypt"]
        );
        assert!(select_features("nope", false, "pcap", &registry).is_err());
        assert!(select_features("nope.handler", false, "pcap", &registry).is_err());
    }

    #[test]
    fn preset_args_parse_and_default_empty() {
        let defaults = parse_cli_args(&[]);
        assert!(defaults.preset.is_empty());
        assert!(!defaults.list_presets);
        let args = parse_cli_args(&["--preset", "web", "--list-presets", "--json"]);
        assert_eq!(args.preset, "web");
        assert!(args.list_presets);
        assert!(args.json);
        let human = parse_cli_args(&["--list-presets"]);
        assert!(human.list_presets);
        assert!(!human.json);
    }

    #[test]
    fn select_features_applies_presets_and_unions_features() {
        let registry = handler_registry();
        for preset in registry::PRESETS {
            let expanded =
                select_features_with_preset("", preset.id, false, "pcap", &registry).unwrap();
            let expected: Vec<String> =
                preset.features.iter().map(|id| id.to_string()).collect();
            assert_eq!(expanded, expected, "{}", preset.id);
        }
        let logs = select_features_with_preset("", "logs", false, "pcap", &registry).unwrap();
        assert_eq!(
            logs,
            vec![
                "checkBox_61",
                "checkBox_62",
                "checkBox_63",
                "checkBox_64",
                "checkBox_65"
            ]
        );
        let union = select_features_with_preset(
            "http.extract,webshell.decrypt,checkBox_15",
            "web",
            false,
            "pcap",
            &registry,
        )
        .unwrap();
        let mut expected: Vec<String> = registry::preset_features("web")
            .unwrap()
            .iter()
            .map(|id| id.to_string())
            .collect();
        expected.push("webshell.decrypt".into());
        expected.push("checkBox_15".into());
        assert_eq!(union, expected);

        let all = select_features_with_preset("", "logs", true, "pcap", &registry).unwrap();
        assert_eq!(all.len(), 57);
        let all_with_features =
            select_features_with_preset("checkBox_15", "web", true, "pcap", &registry).unwrap();
        assert_eq!(all_with_features.len(), 57);
    }

    #[test]
    fn unknown_preset_reports_available_ids() {
        let registry = handler_registry();
        for spec in ["", "checkBox_15"] {
            let err = select_features_with_preset(spec, "nope", false, "pcap", &registry)
                .unwrap_err();
            assert!(err.contains("未知预设: nope"), "{err}");
            assert!(err.contains("--list-presets"), "{err}");
            for id in ["web", "creds", "c2", "ics", "logs", "full"] {
                assert!(err.contains(id), "{err}");
            }
        }
        let err =
            select_features_with_preset("", "nope", true, "pcap", &registry).unwrap_err();
        assert!(err.contains("未知预设: nope"), "{err}");
    }

    #[test]
    fn list_presets_json_and_text_shape() {
        let payload = list_presets_json();
        assert_eq!(payload["ok"], json!(true));
        assert_eq!(payload["version"], json!(VERSION));
        assert_eq!(payload["count"], json!(6));
        let presets = payload["presets"].as_array().expect("presets");
        assert_eq!(presets.len(), 6);
        let expected_ids = ["web", "creds", "c2", "ics", "logs", "full"];
        for (item, expected_id) in presets.iter().zip(expected_ids) {
            let preset = registry::preset(expected_id).expect("registry preset");
            assert_eq!(item["id"], json!(expected_id));
            assert_eq!(item["title"], json!(preset.title));
            assert_eq!(item["title_en"], json!(preset.title_en));
            assert_eq!(item["description"], json!(preset.description));
            assert_eq!(item["description_en"], json!(preset.description_en));
            assert_eq!(item["features"], json!(preset.features));
            assert_eq!(item["count"], json!(preset.features.len()));
        }
        let full = presets
            .iter()
            .find(|item| item["id"] == json!("full"))
            .expect("full preset");
        assert_eq!(full["count"], json!(57));
        assert_eq!(full["features"].as_array().unwrap().len(), 57);

        let text = list_presets_text();
        assert!(text.contains("场景预设"), "{text}");
        assert!(text.contains("--preset <ID>"), "{text}");
        for preset in registry::PRESETS {
            assert!(text.contains(preset.id), "{text}");
            assert!(text.contains(preset.title), "{text}");
            assert!(text.contains(preset.title_en), "{text}");
            assert!(text.contains(preset.description), "{text}");
            assert!(text.contains(preset.features[0]), "{text}");
        }
    }

    #[test]
    fn list_features_output_shape() {
        let mut lines = Vec::new();
        lines.push(format!("{:<14} {:<10} {:<26} 标题", "复选框", "分类", "处理器"));
        lines.push("-".repeat(96));
        let mut by_category: HashMap<&str, Vec<&registry::Feature>> = HashMap::new();
        for feature in FEATURES {
            by_category.entry(feature.category).or_default().push(feature);
        }
        for category in CATEGORIES {
            let Some(items) = by_category.get(category.key) else {
                continue;
            };
            if items.is_empty() {
                continue;
            }
            lines.push(format!("\n[{}]", category.name));
            for feature in items {
                let flag = if feature.default { "*" } else { " " };
                lines.push(format!(
                    "{}{:<13} {:<10} {:<26} {}",
                    flag, feature.checkbox, feature.category, feature.handler, feature.title
                ));
                if !feature.needs.is_empty() {
                    lines.push(format!("{:<14} 需要: {}", "", feature.needs.join(", ")));
                }
            }
        }
        lines.push("\n* = 默认勾选（抓包）；日志输入默认勾选 checkBox_61–checkBox_65".into());
        let text = lines.join("\n");
        let count = text.lines().count();
        assert_eq!(count, 91, "line count mismatch:\n{text}");
        assert!(text.contains("checkBox_10"));
        assert!(text.contains("* = 默认勾选"));
    }

    struct RecordingWriter {
        data: Vec<u8>,
        flushes: usize,
    }

    impl Write for RecordingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.data.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    struct FailingWriter {
        kind: std::io::ErrorKind,
        fail_write: Option<usize>,
        writes: usize,
    }

    impl FailingWriter {
        fn on_write(kind: std::io::ErrorKind) -> Self {
            Self {
                kind,
                fail_write: Some(1),
                writes: 0,
            }
        }

        fn on_write_call(kind: std::io::ErrorKind, call: usize) -> Self {
            Self {
                kind,
                fail_write: Some(call),
                writes: 0,
            }
        }

        fn on_flush(kind: std::io::ErrorKind) -> Self {
            Self {
                kind,
                fail_write: None,
                writes: 0,
            }
        }
    }

    impl Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.writes += 1;
            if self.fail_write == Some(self.writes) {
                return Err(std::io::Error::new(self.kind, "write failed"));
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            if self.fail_write.is_none() {
                return Err(std::io::Error::new(self.kind, "flush failed"));
            }
            Ok(())
        }
    }

    #[test]
    fn write_line_checked_writes_text_newline_and_flushes() {
        let mut writer = RecordingWriter {
            data: Vec::new(),
            flushes: 0,
        };
        assert!(matches!(
            write_line_checked(&mut writer, "Fnet 输出测试"),
            LineOutcome::Ok
        ));
        assert_eq!(String::from_utf8(writer.data).unwrap(), "Fnet 输出测试\n");
        assert_eq!(writer.flushes, 1);
    }

    #[test]
    fn write_line_checked_classifies_broken_pipe_without_panicking() {
        let mut writers = [
            FailingWriter::on_write(std::io::ErrorKind::BrokenPipe),
            FailingWriter::on_write_call(std::io::ErrorKind::BrokenPipe, 2),
            FailingWriter::on_flush(std::io::ErrorKind::BrokenPipe),
        ];
        for writer in &mut writers {
            assert!(
                matches!(write_line_checked(writer, "hello"), LineOutcome::BrokenPipe),
                "expected BrokenPipe"
            );
        }
    }

    #[test]
    fn write_line_checked_reports_other_io_errors_without_panicking() {
        for (mut writer, kind) in [
            (
                FailingWriter::on_write(std::io::ErrorKind::PermissionDenied),
                std::io::ErrorKind::PermissionDenied,
            ),
            (
                FailingWriter::on_write_call(std::io::ErrorKind::Other, 2),
                std::io::ErrorKind::Other,
            ),
            (
                FailingWriter::on_flush(std::io::ErrorKind::PermissionDenied),
                std::io::ErrorKind::PermissionDenied,
            ),
        ] {
            match write_line_checked(&mut writer, "hello") {
                LineOutcome::Failed(err) => assert_eq!(err.kind(), kind),
                other => panic!("expected Failed({kind:?}), got {other:?}"),
            }
        }
    }

    #[test]
    fn line_exit_code_keeps_success_and_broken_pipe_quiet() {
        let mut diagnostics = Vec::new();
        assert_eq!(
            line_exit_code(LineOutcome::Ok, "stdout", &mut diagnostics),
            None
        );
        assert_eq!(
            line_exit_code(LineOutcome::BrokenPipe, "stdout", &mut diagnostics),
            Some(0)
        );
        assert!(diagnostics.is_empty());
    }

    #[test]
    fn line_exit_code_reports_io_error_to_stderr_and_exits_nonzero() {
        let mut diagnostics = Vec::new();
        let err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        let code = line_exit_code(LineOutcome::Failed(err), "stdout", &mut diagnostics);
        assert_eq!(code, Some(1));
        let text = String::from_utf8(diagnostics).unwrap();
        assert!(text.contains("写入 stdout 失败"), "{text}");
        assert!(text.contains("denied"), "{text}");
        assert!(text.ends_with('\n'), "{text}");
    }

    #[test]
    fn line_exit_code_survives_failing_diagnostic_stream() {
        let mut diagnostics = FailingWriter::on_write(std::io::ErrorKind::BrokenPipe);
        let err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        assert_eq!(
            line_exit_code(LineOutcome::Failed(err), "stderr", &mut diagnostics),
            Some(1)
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_line_checked_detects_real_closed_stream() {
        use std::os::unix::net::UnixStream;

        let (reader, writer) = UnixStream::pair().expect("unix socket pair");
        drop(reader);
        assert!(matches!(
            write_line_checked(writer, "hello"),
            LineOutcome::BrokenPipe
        ));
    }

    fn parse_cli_args(argv: &[&str]) -> Args {
        let mut full = vec!["fnet"];
        full.extend_from_slice(argv);
        Args::try_parse_from(full).expect("args parse")
    }

    #[test]
    fn compare_format_defaults_and_explicit_values() {
        assert_eq!(
            validate_compare_args(&parse_cli_args(&[])).unwrap(),
            CompareFormat::Text
        );
        assert_eq!(
            validate_compare_args(&parse_cli_args(&["--json"])).unwrap(),
            CompareFormat::Json
        );
        assert_eq!(
            validate_compare_args(&parse_cli_args(&[
                "--compare",
                "a",
                "b",
                "--compare-format",
                "CSV"
            ]))
            .unwrap(),
            CompareFormat::Csv
        );
        assert_eq!(
            validate_compare_args(&parse_cli_args(&[
                "--compare",
                "a",
                "b",
                "--compare-format",
                " Markdown "
            ]))
            .unwrap(),
            CompareFormat::Markdown
        );
        assert_eq!(
            validate_compare_args(&parse_cli_args(&[
                "--compare",
                "a",
                "b",
                "--compare-format",
                "html"
            ]))
            .unwrap(),
            CompareFormat::Html
        );
        assert_eq!(
            validate_compare_args(&parse_cli_args(&[
                "--compare",
                "a",
                "b",
                "--compare-format",
                "text"
            ]))
            .unwrap(),
            CompareFormat::Text
        );
        assert_eq!(
            validate_compare_args(&parse_cli_args(&[
                "--compare",
                "a",
                "b",
                "--json",
                "--compare-format",
                "json"
            ]))
            .unwrap(),
            CompareFormat::Json
        );
    }

    #[test]
    fn compare_format_rejects_unknown_conflicts_and_stray_options() {
        let err = validate_compare_args(&parse_cli_args(&[
            "--compare",
            "a",
            "b",
            "--compare-format",
            "xml",
        ]))
        .unwrap_err();
        assert!(err.contains("未知的对比输出格式: xml"), "{err}");
        assert!(err.contains("text、json、csv、html、markdown"), "{err}");

        let err = validate_compare_args(&parse_cli_args(&[
            "--compare",
            "a",
            "b",
            "--json",
            "--compare-format",
            "csv",
        ]))
        .unwrap_err();
        assert!(err.contains("--json") && err.contains("冲突"), "{err}");

        let err = validate_compare_args(&parse_cli_args(&["--compare-format", "csv"])).unwrap_err();
        assert!(
            err.contains("--compare-format 仅可与 --compare 搭配使用"),
            "{err}"
        );

        let err =
            validate_compare_args(&parse_cli_args(&["--compare-output", "out.csv"])).unwrap_err();
        assert!(
            err.contains("--compare-output 仅可与 --compare 搭配使用"),
            "{err}"
        );

        let err = validate_compare_args(&parse_cli_args(&[
            "--compare",
            "a",
            "b",
            "--compare-output",
            "",
        ]))
        .unwrap_err();
        assert!(err.contains("--compare-output 需要指定输出文件路径"), "{err}");
    }

    #[test]
    fn render_compare_text_matches_legacy_lines() {
        let result = json!({
            "base": "base1234",
            "target": "target5678",
            "base_name": "base.log",
            "target_name": "",
            "counts": {"added": 1, "removed": 0, "common": 2},
            "added": [{"kind": "flag", "summary": "new flag"}],
            "removed": []
        });
        let text = render_compare_text(&result, "base1234", "target5678");
        assert_eq!(
            text,
            "基准 base1234 (base.log)\n对比 target5678 (?)\n新增 1 条，消失 0 条，共有 2 条\n\n== 新增 ==\n  [flag] new flag\n"
        );
    }

    #[test]
    fn write_text_checked_writes_exact_text_without_extra_newline() {
        let mut writer = RecordingWriter {
            data: Vec::new(),
            flushes: 0,
        };
        assert!(matches!(
            write_text_checked(&mut writer, "a\r\nb"),
            LineOutcome::Ok
        ));
        assert_eq!(String::from_utf8(writer.data).unwrap(), "a\r\nb");
        assert_eq!(writer.flushes, 1);
    }

    #[test]
    fn write_text_checked_classifies_broken_pipe_and_errors() {
        assert!(matches!(
            write_text_checked(FailingWriter::on_write(std::io::ErrorKind::BrokenPipe), "x"),
            LineOutcome::BrokenPipe
        ));
        assert!(matches!(
            write_text_checked(
                FailingWriter::on_write(std::io::ErrorKind::PermissionDenied),
                "x"
            ),
            LineOutcome::Failed(_)
        ));
    }

    #[test]
    fn write_compare_file_writes_content_and_reports_chinese_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.csv");
        write_compare_file(&path, "a,b\r\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"a,b\r\n");
        let err = write_compare_file(dir.path(), "x").unwrap_err();
        assert!(err.contains("写入") && err.contains("失败"), "{err}");
    }

    fn temp_runtime() -> (tempfile::TempDir, Runtime) {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::new(Some(dir.path().join("config.ini")));
        (dir, build(Some(config)))
    }

    #[test]
    fn list_features_json_matches_catalogue_and_human_order() {
        let payload = list_features_json();
        assert_eq!(payload["ok"], json!(true));
        assert_eq!(payload["version"], json!(VERSION));
        assert_eq!(payload["count"], json!(57));
        assert_eq!(payload["category_count"], json!(14));
        let features = payload["features"].as_array().expect("features");
        let categories = payload["categories"].as_array().expect("categories");
        assert_eq!(features.len(), 57);
        assert_eq!(categories.len(), 14);

        let ordered = features_in_display_order();
        let expected_ids: Vec<&str> = ordered
            .iter()
            .flat_map(|(_, items)| items.iter().map(|feature| feature.checkbox))
            .collect();
        let actual_ids: Vec<&str> = features
            .iter()
            .map(|item| item["id"].as_str().expect("id"))
            .collect();
        assert_eq!(actual_ids, expected_ids);
        assert_eq!(actual_ids.first().copied(), Some("checkBox_10"));
        assert_eq!(actual_ids.last().copied(), Some("checkBox_65"));

        let mut defaults = Vec::new();
        for item in features {
            let checkbox = item["checkbox"].as_str().expect("checkbox");
            assert_eq!(item["id"].as_str(), Some(checkbox));
            assert_eq!(item["kind"], json!("checkbox"));
            let feature = registry::by_checkbox(checkbox).expect("registry feature");
            let category = registry::category(feature.category).expect("registry category");
            assert_eq!(item["handler"].as_str(), Some(feature.handler));
            assert_eq!(item["title"].as_str(), Some(feature.title));
            assert_eq!(item["category"].as_str(), Some(feature.category));
            assert_eq!(item["category_name"].as_str(), Some(category.name));
            assert_eq!(item["category_name_en"].as_str(), Some(category.name_en));
            assert_eq!(item["default"], json!(feature.default));
            assert_eq!(item["needs"], json!(feature.needs));
            assert_eq!(item["shardable"], json!(feature.shardable));
            assert!(item["title_en"].as_str().is_some_and(|value| !value.is_empty()));
            assert!(item["description"].as_str().is_some_and(|value| !value.is_empty()));
            assert!(item["description_en"].as_str().is_some_and(|value| !value.is_empty()));
            if feature.default {
                defaults.push(checkbox);
            }
        }
        assert_eq!(defaults, vec!["checkBox_10", "checkBox_30"]);
        assert_eq!(payload["defaults"]["pcap"], json!(defaults));
        assert_eq!(
            payload["defaults"]["log"],
            json!([
                "checkBox_61",
                "checkBox_62",
                "checkBox_63",
                "checkBox_64",
                "checkBox_65"
            ])
        );

        let category_total: usize = categories
            .iter()
            .map(|category| category["count"].as_u64().expect("count") as usize)
            .sum();
        assert_eq!(category_total, 57);
        for category in categories {
            let key = category["key"].as_str().expect("key");
            let registry_category = registry::category(key).expect("category");
            assert_eq!(category["name"].as_str(), Some(registry_category.name));
            assert_eq!(
                category["count"].as_u64().expect("count") as usize,
                registry::features_in_category(key).len()
            );
        }

        let protocols = payload["protocols"].as_array().expect("protocols");
        assert_eq!(protocols.len(), 9);
        for item in protocols {
            let handler = item["handler"].as_str().expect("handler");
            assert!(handler.starts_with("protocols."), "{handler}");
            assert_eq!(item["id"].as_str(), Some(handler));
            assert_eq!(item["kind"], json!("protocol"));
            assert_eq!(item["category"], json!("protocols"));
            assert_eq!(item["has_checkbox"], json!(false));
            assert_eq!(item["default"], json!(false));
            assert_eq!(item["registered"], json!(true));
            assert_eq!(item["selectable"], json!(true));
        }
        let extra_handlers = payload["extra_handlers"].as_array().expect("extra_handlers");
        assert_eq!(extra_handlers.len(), 7);
        let extra_names: Vec<&str> = extra_handlers
            .iter()
            .map(|item| item["handler"].as_str().expect("handler"))
            .collect();
        assert_eq!(extra_names, KNOWN_EXTRA_HANDLERS);
        for item in extra_handlers {
            assert_eq!(item["kind"], json!("extra"));
            assert_eq!(item["category"], json!("extra"));
            assert_eq!(item["has_checkbox"], json!(false));
            assert_eq!(item["registered"], json!(true));
            assert_eq!(item["selectable"], json!(true));
        }
        assert_eq!(payload["counts"]["features"], json!(57));
        assert_eq!(payload["counts"]["categories"], json!(14));
        assert_eq!(payload["counts"]["protocols"], json!(9));
        assert_eq!(payload["counts"]["extra_handlers"], json!(7));
        assert_eq!(payload["counts"]["handlers"], json!(73));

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
        let mut registered: Vec<String> = handler_registry()
            .names()
            .into_iter()
            .map(str::to_string)
            .collect();
        registered.sort();
        assert_eq!(classified, registered);
    }

    #[test]
    fn list_tools_json_matches_toolbox_and_human_environment() {
        let (_dir, runtime) = temp_runtime();
        let payload = list_tools_json(&runtime);
        assert_eq!(payload["ok"], json!(true));
        assert_eq!(payload["version"], json!(VERSION));
        assert_eq!(
            payload["config"],
            json!(runtime.config.path.display().to_string())
        );
        let tools = payload["tools"].as_array().expect("tools");
        assert_eq!(tools.len(), TOOL_NAMES.len());
        assert_eq!(payload["count"], json!(TOOL_NAMES.len()));
        let names: Vec<&str> = tools
            .iter()
            .map(|tool| tool["name"].as_str().expect("name"))
            .collect();
        let expected: Vec<&str> = TOOL_NAMES.iter().map(|(key, _)| *key).collect();
        assert_eq!(names, expected);
        let mut missing = Vec::new();
        let mut available_count = 0usize;
        for (tool, (key, command)) in tools.iter().zip(TOOL_NAMES) {
            let expected_path = runtime.toolbox.path(key);
            assert_eq!(tool["name"].as_str(), Some(*key));
            assert_eq!(tool["command"].as_str(), Some(*command));
            assert_eq!(tool["available"], json!(expected_path.is_some()));
            assert_eq!(tool["path"], json!(expected_path));
            assert_eq!(
                tool["status"],
                json!(tool_status(key, expected_path.is_some()))
            );
            if expected_path.is_some() {
                available_count += 1;
            } else {
                missing.push(*key);
            }
        }
        assert_eq!(payload["available"], json!(available_count));
        assert_eq!(payload["missing"], json!(missing));
    }

    #[test]
    fn doctor_json_reports_checks_tools_and_overall_status() {
        let (_dir, runtime) = temp_runtime();
        let payload = doctor_json(&runtime);
        assert_eq!(payload["ok"], json!(true));
        assert_eq!(payload["version"], json!(VERSION));
        assert_eq!(
            payload["config"],
            json!(runtime.config.path.display().to_string())
        );
        assert_eq!(payload["rust"]["version"], json!(env!("FNET_RUSTC_VERSION")));
        assert_eq!(payload["rust"]["os"], json!(std::env::consts::OS));
        let tools = payload["tools"].as_array().expect("tools");
        let checks = payload["checks"].as_array().expect("checks");
        assert_eq!(tools.len(), TOOL_NAMES.len());
        let mut expected_check_names: Vec<&str> = vec!["config", "rust"];
        expected_check_names.extend(TOOL_NAMES.iter().map(|(key, _)| *key));
        expected_check_names.push("missing_tools");
        let check_names: Vec<&str> = checks
            .iter()
            .map(|check| check["name"].as_str().expect("name"))
            .collect();
        assert_eq!(check_names, expected_check_names);
        for check in checks {
            let status = check["status"].as_str().expect("status");
            assert!(matches!(status, "ok" | "warn" | "fail"), "{status}");
            assert!(check["detail"].as_str().is_some(), "{check}");
        }
        let mut missing = Vec::new();
        for tool in tools {
            let name = tool["name"].as_str().expect("tool name");
            let check = checks
                .iter()
                .find(|check| check["name"].as_str() == Some(name))
                .expect("tool check");
            assert_eq!(tool["available"], check["available"]);
            assert_eq!(tool["path"], check["path"]);
            assert_eq!(tool["status"], check["status"]);
            assert_eq!(check["kind"], json!("tool"));
            assert_eq!(check["required"], json!(name == "tshark"));
            if tool["available"] == json!(false) {
                missing.push(name);
            }
            if ["tshark", "java", "hashcat"].contains(&name) {
                assert!(tool.get("version").is_some(), "{tool}");
                assert!(check.get("version").is_some(), "{check}");
            } else {
                assert!(tool.get("version").is_none(), "{tool}");
            }
        }
        assert_eq!(payload["missing_tools"], json!(missing));
        let missing_check = checks
            .iter()
            .find(|check| check["name"] == json!("missing_tools"))
            .expect("missing_tools check");
        assert_eq!(missing_check["missing"], json!(missing));
        let derived = combine_status(
            checks
                .iter()
                .filter_map(|check| check["status"].as_str()),
        );
        assert_eq!(payload["status"], json!(derived));
    }

    #[test]
    fn combine_status_prioritizes_fail_over_warn() {
        assert_eq!(combine_status(Vec::<&str>::new()), "ok");
        assert_eq!(combine_status(["ok", "ok"]), "ok");
        assert_eq!(combine_status(["ok", "warn"]), "warn");
        assert_eq!(combine_status(["warn", "ok"]), "warn");
        assert_eq!(combine_status(["warn", "fail"]), "fail");
        assert_eq!(combine_status(["fail", "warn"]), "fail");
    }

    #[test]
    fn tool_status_marks_required_tshark_as_fail_and_optional_tools_as_warn() {
        assert_eq!(tool_status("tshark", true), "ok");
        assert_eq!(tool_status("tshark", false), "fail");
        assert_eq!(tool_status("java", true), "ok");
        assert_eq!(tool_status("java", false), "warn");
        assert_eq!(tool_status("wireshark", false), "warn");
    }

    #[test]
    fn json_flag_parses_with_introspection_flags() {
        for argv in [
            vec!["--list-features", "--json"],
            vec!["--list-tools", "--json"],
            vec!["--doctor", "--json"],
        ] {
            assert!(parse_cli_args(&argv).json, "{argv:?}");
        }
        assert!(!parse_cli_args(&["--list-features"]).json);
        assert!(!parse_cli_args(&["--list-tools"]).json);
        assert!(!parse_cli_args(&["--doctor"]).json);
    }
}
