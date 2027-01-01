//! MCP (Model Context Protocol) stdio server — line-delimited JSON-RPC 2.0.
//!
//! Mirrors ``fnet/mcp_server.py``: seventeen tools (``list_features``,
//! ``analyze``, ``get_findings``, ``get_packet``, ``follow_stream``,
//! ``compare_jobs``, ``get_report``, ``resume_job``, ``list_jobs``,
//! ``decode``, ``get_topology``, ``get_annotations``, ``set_annotation``,
//! ``get_stats``, ``get_log``, ``list_artifacts``, ``get_artifact``).
//! stdout only carries protocol messages; diagnostics go to stderr.

use std::fs;
use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use fnet_core::config::Config;
use fnet_core::job::{Job, JobManager};
use fnet_core::paths;
use fnet_core::registry::{self, CATEGORIES, FEATURES};
use fnet_core::report::{self, DEFAULT_SECTIONS, MAX_REPORT_CHARS};
use fnet_core::tshark::ToolBox;
use fnet_core::webapi;
use fnet_core::VERSION;
use parking_lot::Mutex;
use serde_json::{json, Map, Value};

use crate::services;

pub const PROTOCOL_VERSION: &str = "2024-11-05";
pub const MCP_JOB_TIMEOUT: u64 = 900;
pub const MCP_REPORT_MAX_CHARS: usize = 200_000;
pub const MCP_LIST_JOBS_DEFAULT: i64 = 20;
pub const MCP_LIST_JOBS_MAX: i64 = 200;
pub const MCP_GET_LOG_DEFAULT: i64 = 200;
pub const MCP_GET_LOG_MAX: i64 = 5000;
pub const MCP_ARTIFACT_MAX_BYTES: usize = 1024 * 1024;
pub const MCP_ARTIFACT_HARD_MAX_BYTES: usize = 8 * 1024 * 1024;

const JSONRPC_VERSION: &str = "2.0";
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

fn log(message: &str) {
    crate::output::log_stderr(format_args!("[fnet-mcp] {message}"));
}

fn category_name(key: &str) -> String {
    CATEGORIES
        .iter()
        .find(|category| category.key == key)
        .map(|category| {
            if category.name.is_empty() {
                category.key.to_string()
            } else {
                category.name.to_string()
            }
        })
        .unwrap_or_else(|| key.to_string())
}

fn value_text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    }
}

fn positive_int(value: Option<&Value>, default: i64, maximum: Option<i64>) -> i64 {
    let parsed = match value {
        None | Some(Value::Null) => return default,
        Some(Value::String(text)) => {
            if text.trim().is_empty() {
                return default;
            }
            match text.trim().parse::<i64>() {
                Ok(number) => number,
                Err(_) => return default,
            }
        }
        Some(Value::Number(number)) => number.as_i64().unwrap_or(default),
        Some(other) => match other.to_string().trim().parse::<i64>() {
            Ok(number) => number,
            Err(_) => return default,
        },
    };
    let mut number = parsed.max(1);
    if let Some(maximum) = maximum {
        number = number.min(maximum);
    }
    number
}

fn log_since(value: Option<&Value>) -> Result<u64, String> {
    match value {
        None | Some(Value::Null) => Ok(0),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok(0);
            }
            trimmed
                .parse::<u64>()
                .map_err(|_| "since 必须是非负整数".to_string())
        }
        Some(Value::Number(number)) => number
            .as_u64()
            .ok_or_else(|| "since 必须是非负整数".to_string()),
        Some(_) => Err("since 必须是非负整数".to_string()),
    }
}

fn log_limit(value: Option<&Value>) -> Result<usize, String> {
    let error = || format!("limit 必须是正整数（最大 {MCP_GET_LOG_MAX}）");
    let parsed = match value {
        None | Some(Value::Null) => MCP_GET_LOG_DEFAULT,
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                MCP_GET_LOG_DEFAULT
            } else {
                trimmed.parse::<i64>().map_err(|_| error())?
            }
        }
        Some(Value::Number(number)) => number.as_i64().ok_or_else(error)?,
        Some(_) => return Err(error()),
    };
    if parsed < 1 {
        return Err(error());
    }
    Ok(parsed.min(MCP_GET_LOG_MAX) as usize)
}

fn log_level(value: Option<&Value>) -> Result<Option<String>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            let raw = text.trim().to_lowercase();
            if raw.is_empty() {
                return Ok(None);
            }
            if services::LOG_LEVELS.contains(&raw.as_str()) {
                Ok(Some(raw))
            } else {
                Err(format!(
                    "不支持的日志级别: {}（支持 {}）",
                    text.trim(),
                    services::LOG_LEVELS.join(" / ")
                ))
            }
        }
        Some(_) => Err("level 必须是字符串".to_string()),
    }
}

fn log_query(value: Option<&Value>) -> Result<String, String> {
    match value {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.trim().to_string()),
        Some(_) => Err("query 必须是字符串".to_string()),
    }
}

fn artifact_encoding(value: Option<&Value>) -> Result<String, String> {
    match value {
        None | Some(Value::Null) => Ok("auto".to_string()),
        Some(Value::String(text)) => {
            let raw = text.trim().to_lowercase();
            if raw.is_empty() {
                Ok("auto".to_string())
            } else if matches!(raw.as_str(), "auto" | "text" | "base64") {
                Ok(raw)
            } else {
                Err(format!(
                    "不支持的 encoding: {}（支持 auto / text / base64）",
                    text.trim()
                ))
            }
        }
        Some(other) => Err(format!(
            "不支持的 encoding: {}（支持 auto / text / base64）",
            value_text(Some(other))
        )),
    }
}

fn artifact_max_bytes(value: Option<&Value>) -> Result<usize, String> {
    let error = || {
        format!(
            "max_bytes 必须是 1 到 {MCP_ARTIFACT_HARD_MAX_BYTES} 之间的整数（默认 {MCP_ARTIFACT_MAX_BYTES}，最大 8 MiB）"
        )
    };
    let parsed = match value {
        None | Some(Value::Null) => MCP_ARTIFACT_MAX_BYTES as i64,
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                MCP_ARTIFACT_MAX_BYTES as i64
            } else {
                trimmed.parse::<i64>().map_err(|_| error())?
            }
        }
        Some(Value::Number(number)) => number.as_i64().ok_or_else(error)?,
        Some(_) => return Err(error()),
    };
    if parsed < 1 || parsed as u64 > MCP_ARTIFACT_HARD_MAX_BYTES as u64 {
        return Err(error());
    }
    Ok(parsed as usize)
}

/// JSON schemas for the exposed tools (``tools/list`` payload).
pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "list_features",
            "description": "列出 Fnet 全部分析功能（复选框 id、标题、分类、是否默认勾选）。",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": true},
        }),
        json!({
            "name": "analyze",
            "description": "对一个 pcap/pcapng 流量包或 .log/.txt/.jsonl/.csv 日志文件同步运行分析任务并等待完成，返回 findings 摘要、统计与报告路径。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pcap_path": {
                        "type": "string",
                        "description": "流量包或日志文件路径；缺省时使用启动 fnet 时预载的文件",
                    },
                    "features": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "功能列表（checkBox_10 或 http.extract 等 handler 名）；缺省为默认勾选项",
                    },
                    "params": {
                        "type": "object",
                        "description": "传给分析功能的额外参数，如 {\"wifi_psk\": \"...\"}",
                        "additionalProperties": true,
                    },
                    "shards": {
                        "type": "integer",
                        "description": "无状态功能按 N 个帧区间分片执行（默认 1）",
                    },
                },
            },
        }),
        json!({
            "name": "get_findings",
            "description": "查询一个任务（缺省为最近一次分析任务）的结构化结果。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "任务 id；缺省为最近一次任务"},
                    "kind": {"type": "string", "description": "按 kind 过滤（可选）"},
                    "query": {"type": "string", "description": "文本过滤（可选）"},
                    "level": {"type": "string", "description": "按级别过滤 info/warn/error（可选）"},
                    "limit": {"type": "integer", "description": "最多返回条数（默认 5000）"},
                },
            },
        }),
        json!({
            "name": "get_packet",
            "description": "返回某帧的详情与前后帧上下文（对应 WebUI 的帧链接视图）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "任务 id；缺省为最近一次任务"},
                    "frame": {"type": ["string", "integer"], "description": "帧号"},
                    "context": {"type": "integer", "description": "前后各取多少帧（默认 2，最大 20）"},
                },
                "required": ["frame"],
            },
        }),
        json!({
            "name": "follow_stream",
            "description": "跟随某帧所属的 TCP/UDP 流并返回流内容（对应 WebUI 的跟随流，字段与 GET /api/stream 一致）；format 支持 ascii（默认，文本）或 raw（十六进制）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job": {"type": "string", "description": "任务 id"},
                    "frame": {"type": ["string", "integer"], "description": "帧号"},
                    "format": {
                        "type": "string",
                        "enum": ["ascii", "raw"],
                        "description": "流输出格式（默认 ascii）",
                    },
                },
                "required": ["job", "frame"],
            },
        }),
        json!({
            "name": "compare_jobs",
            "description": "对比两个任务的 findings（target 相对 base），返回新增、消失、共有的条目与按类别统计；字段与 GET /api/compare 一致。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base": {"type": "string", "description": "基准任务 id"},
                    "target": {"type": "string", "description": "对比目标任务 id"},
                    "limit": {"type": "integer", "description": "每类最多返回条数（默认 5000）"},
                },
                "required": ["base", "target"],
            },
        }),
        json!({
            "name": "get_report",
            "description": "返回一个任务（缺省为最近一次任务）的报告文本，支持 markdown/html/txt 与自选章节；超大报告会截断并给出完整路径。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "任务 id；缺省为最近一次任务"},
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "html", "txt"],
                        "description": "报告格式（默认 markdown）",
                    },
                    "sections": {
                        "type": ["string", "array"],
                        "items": {"type": "string"},
                        "description": "报告章节，逗号分隔字符串或数组；缺省为默认章节",
                    },
                    "max_chars": {
                        "type": "integer",
                        "description": format!(
                            "返回文本的最大字符数（默认 {MCP_REPORT_MAX_CHARS}，上限 {MAX_REPORT_CHARS}）"
                        ),
                    },
                },
            },
        }),
        json!({
            "name": "resume_job",
            "description": "恢复一个已暂停/中断的任务并同步等待完成（与 analyze 相同的超时语义：超时返回 running 状态）；不可恢复或不存在时返回错误。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "任务 id；缺省为最近一次任务"},
                },
            },
        }),
        json!({
            "name": "list_jobs",
            "description": "列出任务历史（按创建时间倒序，包含已完成与磁盘恢复的任务）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "description": format!(
                            "最多返回条数（默认 {MCP_LIST_JOBS_DEFAULT}，最大 {MCP_LIST_JOBS_MAX}）"
                        ),
                    },
                },
            },
        }),
        json!({
            "name": "decode",
            "description": "解码文本中的常见编码（对应 POST /api/decode）：缺省 mode=auto 自动尝试 Base64/Base32/Hex/URL/ROT13/GBK 与 Base64 包装的 Gzip/Zlib 等并返回全部候选；也可指定单一 mode 只返回该方式的结果。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": {
                        "type": "string",
                        "description": "待解码文本（最多 2 MiB，UTF-8 字节）",
                    },
                    "mode": {
                        "type": "string",
                        "enum": services::DECODE_MODES,
                        "description": "解码方式（默认 auto，与 POST /api/decode 一致；可选 base64/base32/hex/url/rot13/gbk/gzip/zlib）",
                    },
                },
                "required": ["text"],
            },
        }),
        json!({
            "name": "get_topology",
            "description": "返回一个任务（缺省为最近一次任务）的端点拓扑数据（nodes/links/text，字段与 GET /api/topology 一致）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "任务 id；缺省为最近一次任务"},
                },
            },
        }),
        json!({
            "name": "get_annotations",
            "description": "读取一个任务（缺省为最近一次任务）的人工标注（按结果 seq 索引，字段与 GET /api/annotations 一致）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "任务 id；缺省为最近一次任务"},
                },
            },
        }),
        json!({
            "name": "set_annotation",
            "description": "设置或清除一个任务（缺省为最近一次任务）中某条结果的标注（对应 POST /api/annotations）：status 支持 confirmed/false_positive/starred，status 与 note 均为空时清除。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "任务 id；缺省为最近一次任务"},
                    "seq": {"type": "integer", "description": "结果序号（正整数）"},
                    "status": {
                        "type": "string",
                        "enum": ["confirmed", "false_positive", "starred", ""],
                        "description": "标注状态（confirmed/false_positive/starred；留空清除）",
                    },
                    "note": {"type": "string", "description": "备注文本（可选，最多 2000 字符）"},
                },
                "required": ["seq"],
            },
        }),
        json!({
            "name": "get_stats",
            "description": "对一个任务（缺省为最近一次任务）的抓包或日志执行统计（对应 POST /api/action action=stats）：抓包支持 ports/http_uri/ip/hierarchy/timeline/topology/protocol/timeline_packets，日志任务支持 timeline/hierarchy/ip/entities/topology/protocol/timeline_packets；返回与 HTTP stats 一致的 JSON。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "任务 id；缺省为最近一次任务"},
                    "sub": {
                        "type": "string",
                        "enum": services::STATS_SUBS,
                        "description": "统计项：抓包支持 ports/http_uri/ip/hierarchy/timeline/topology/protocol/timeline_packets；日志任务支持 timeline/hierarchy/ip/entities/topology/protocol/timeline_packets",
                    },
                    "buckets": {"type": "integer", "description": "时间线分桶数（默认 60，timeline 用）"},
                    "limit": {"type": "integer", "description": "返回条数上限（ip 默认 20，entities 默认 50，protocol 默认 300，timeline_packets 默认 200）"},
                    "protocol": {"type": "string", "description": "协议名或日志级别/来源名称（protocol 用）"},
                    "start": {"type": ["number", "string"], "description": "时间范围起点（秒，timeline_packets 用）"},
                    "end": {"type": ["number", "string"], "description": "时间范围终点（秒，timeline_packets 用）"},
                    "dimension": {"type": "string", "description": "实体统计维度（entities 用，如 client_id/user/client_ip/ip/网段）"},
                    "success_regex": {"type": "string", "description": "成功匹配正则（entities 用）"},
                    "fail_regex": {"type": "string", "description": "失败匹配正则（entities 用）"},
                    "subnet_prefix": {"type": "integer", "description": "网段前缀 8-32（entities 用，默认 24）"},
                },
                "required": ["sub"],
            },
        }),
        json!({
            "name": "get_log",
            "description": "读取一个任务（缺省为最近一次任务）的运行日志（与 GET /api/log?job=<id>&cursor= 同源字段 seq/time/level/tag/text），支持按级别、文本过滤以及 since 增量分页。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "任务 id；缺省为最近一次任务"},
                    "since": {"type": "integer", "description": "只返回序号大于 since 的日志（与 /api/log 的 cursor 语义一致，默认 0）"},
                    "limit": {
                        "type": "integer",
                        "description": format!(
                            "最多返回条数（默认 {MCP_GET_LOG_DEFAULT}，最大 {MCP_GET_LOG_MAX}）"
                        ),
                    },
                    "level": {
                        "type": "string",
                        "enum": services::LOG_LEVELS,
                        "description": "按日志级别过滤（debug/info/warn/error，可选）",
                    },
                    "query": {"type": "string", "description": "文本子串过滤（大小写不敏感，支持中文，可选）"},
                },
            },
        }),
        json!({
            "name": "list_artifacts",
            "description": "列出任务（缺省为最近一次任务）的产出文件（与 WebUI 产出文件列表 / GET /api/jobs 的 artifacts 一致，过滤报告与纯分析结果文件），返回名称/相对路径与大小。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "任务 id；缺省为最近一次任务"},
                },
            },
        }),
        json!({
            "name": "get_artifact",
            "description": "读取任务（缺省为最近一次任务）产出目录内的一个产出文件（对应 GET /api/download），返回元数据与内容；encoding 支持 auto/text/base64（默认 auto），max_bytes 默认 1 MiB、最大 8 MiB，超出会截断并标注 truncated。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "任务 id；缺省为最近一次任务"},
                    "path": {"type": "string", "description": "任务产出目录内的相对路径（如 sub/flag.txt）"},
                    "encoding": {
                        "type": "string",
                        "enum": ["auto", "text", "base64"],
                        "description": "内容编码（默认 auto：可打印 UTF-8 文本用 text，否则 base64）",
                    },
                    "max_bytes": {
                        "type": "integer",
                        "description": format!(
                            "最多读取的字节数（默认 {MCP_ARTIFACT_MAX_BYTES}，最大 {MCP_ARTIFACT_HARD_MAX_BYTES}）"
                        ),
                    },
                },
                "required": ["path"],
            },
        }),
    ]
}

pub struct McpServer {
    pub jobs: JobManager,
    pub toolbox: ToolBox,
    pub default_pcap: String,
    pub default_features: Vec<String>,
    pub last_job_id: String,
}

impl McpServer {
    pub fn new(
        _config: Arc<Config>,
        toolbox: ToolBox,
        jobs: JobManager,
        default_pcap: String,
        default_features: Option<Vec<String>>,
    ) -> Self {
        McpServer {
            jobs,
            toolbox,
            default_pcap,
            default_features: default_features.unwrap_or_default(),
            last_job_id: String::new(),
        }
    }

    fn result(msg_id: Value, result: Value) -> Value {
        json!({"jsonrpc": JSONRPC_VERSION, "id": msg_id, "result": result})
    }

    fn error(msg_id: Value, code: i64, message: &str) -> Value {
        json!({
            "jsonrpc": JSONRPC_VERSION,
            "id": msg_id,
            "error": {"code": code, "message": message},
        })
    }

    /// Parse one stdin line and return the response line (``None`` = no reply).
    pub fn handle_line(&mut self, line: &str) -> Option<String> {
        let line = line.trim();
        if line.is_empty() {
            return None;
        }
        let message: Value = match serde_json::from_str(line) {
            Ok(message) => message,
            Err(_) => {
                let response = Self::error(Value::Null, PARSE_ERROR, "无法解析 JSON");
                return serde_json::to_string(&response).ok();
            }
        };
        let response = self.handle_message(message)?;
        serde_json::to_string(&response).ok()
    }

    /// Dispatch one decoded JSON-RPC message.
    pub fn handle_message(&mut self, message: Value) -> Option<Value> {
        let Some(object) = message.as_object() else {
            return Some(Self::error(
                Value::Null,
                INVALID_REQUEST,
                "消息必须是 JSON 对象",
            ));
        };
        let is_notification = !object.contains_key("id");
        let msg_id = object.get("id").cloned().unwrap_or(Value::Null);
        let method = object
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if is_notification {
            log(&format!(
                "忽略通知: {}",
                if method.is_empty() { "(空)" } else { &method }
            ));
            return None;
        }
        if method == "initialize" {
            return Some(Self::result(
                msg_id,
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": {"name": "fnet", "version": VERSION},
                    "instructions": "Fnet 流量分析：先 list_features 选择功能，再用 analyze 分析流量包，get_findings/get_packet/follow_stream/get_report 查看结果，compare_jobs 对比任务，resume_job 续跑暂停/中断任务，list_jobs 查看任务历史，decode 解码文本（Base64/Hex/URL/Gzip 等），get_stats 统计抓包/日志（端口、协议、时间线、实体等），get_log 查看任务日志（级别/文本过滤与 since 增量），get_topology 查看端点拓扑，get_annotations/set_annotation 读写人工标注，list_artifacts/get_artifact 列出并读取任务产出文件。",
                }),
            ));
        }
        if method == "ping" {
            return Some(Self::result(msg_id, json!({})));
        }
        if method == "tools/list" {
            return Some(Self::result(
                msg_id,
                json!({"tools": tool_definitions()}),
            ));
        }
        if method == "tools/call" {
            return match self.dispatch_call(object.get("params")) {
                Ok(result) => Some(Self::result(msg_id, result)),
                Err(message) => Some(Self::error(msg_id, INVALID_PARAMS, &message)),
            };
        }
        Some(Self::error(
            msg_id,
            METHOD_NOT_FOUND,
            &format!("未知方法: {method}"),
        ))
    }

    fn tool_error(message: &str) -> Value {
        json!({
            "content": [{"type": "text", "text": message}],
            "isError": true,
        })
    }

    fn dispatch_call(&mut self, params: Option<&Value>) -> Result<Value, String> {
        let Some(params) = params.and_then(Value::as_object) else {
            return Ok(Self::tool_error("params 必须是对象"));
        };
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let arguments = params
            .get("arguments")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let result = match name.as_str() {
            "list_features" => self.tool_list_features(),
            "analyze" => self.tool_analyze(&arguments),
            "get_findings" => self.tool_get_findings(&arguments),
            "get_packet" => self.tool_get_packet(&arguments),
            "follow_stream" => self.tool_follow_stream(&arguments),
            "compare_jobs" => self.tool_compare_jobs(&arguments),
            "get_report" => self.tool_get_report(&arguments),
            "resume_job" => self.tool_resume_job(&arguments),
            "list_jobs" => self.tool_list_jobs(&arguments),
            "decode" => self.tool_decode(&arguments),
            "get_topology" => self.tool_get_topology(&arguments),
            "get_annotations" => self.tool_get_annotations(&arguments),
            "set_annotation" => self.tool_set_annotation(&arguments),
            "get_stats" => self.tool_get_stats(&arguments),
            "get_log" => self.tool_get_log(&arguments),
            "list_artifacts" => self.tool_list_artifacts(&arguments),
            "get_artifact" => self.tool_get_artifact(&arguments),
            _ => return Err(format!("未知工具: {name}")),
        };
        let text = serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".into());
        let is_error = result.get("ok") == Some(&Value::Bool(false));
        Ok(json!({
            "content": [{"type": "text", "text": text}],
            "structuredContent": result,
            "isError": is_error,
        }))
    }

    fn tool_list_features(&self) -> Value {
        let items: Vec<Value> = FEATURES
            .iter()
            .map(|feature| {
                json!({
                    "id": feature.checkbox,
                    "handler": feature.handler,
                    "title": feature.title,
                    "category": feature.category,
                    "category_name": category_name(feature.category),
                    "default": feature.default,
                })
            })
            .collect();
        json!({"ok": true, "count": items.len(), "features": items})
    }

    fn wait_job(&self, job: &Arc<Mutex<Job>>) {
        let deadline = Instant::now() + Duration::from_secs(MCP_JOB_TIMEOUT);
        loop {
            let status = job.lock().status.clone();
            if matches!(status.as_str(), "done" | "error" | "cancelled" | "paused") {
                return;
            }
            if Instant::now() >= deadline {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn job_summary(&self, job: &Arc<Mutex<Job>>) -> Value {
        let job_id = job.lock().id.clone();
        let found = self
            .jobs
            .findings_for(&job_id, "", "", "", 500)
            .unwrap_or_else(|| json!({}));
        let findings = found
            .get("findings")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let kinds = found.get("kinds").cloned().unwrap_or_else(|| json!({}));
        let total = found
            .get("total")
            .cloned()
            .unwrap_or_else(|| json!(job.lock().findings.len()));
        let truncated = found
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || found.get("count").and_then(Value::as_u64).unwrap_or(0) > 500;
        let shown: Vec<Value> = findings.into_iter().take(500).collect();
        let guard = job.lock();
        let features: Vec<&str> = guard.features.iter().map(|f| f.checkbox.as_str()).collect();
        json!({
            "ok": guard.status == "done",
            "job_id": guard.id,
            "status": guard.status,
            "error": guard.error,
            "pcap": guard.pcap,
            "pcap_name": guard.pcap_name(),
            "features": features,
            "succeeded": guard.succeeded,
            "failed": guard.failed,
            "progress": guard.progress,
            "findings_count": total,
            "kinds": kinds,
            "findings": shown,
            "findings_truncated": truncated,
            "report": guard.report_path,
            "report_markdown": guard.report_markdown_path,
            "report_html": guard.report_html_path,
            "findings_json": guard.findings_path,
            "output_dir": guard.output_dir.to_string_lossy(),
        })
    }

    fn tool_analyze(&mut self, arguments: &Map<String, Value>) -> Value {
        let mut pcap = arguments
            .get("pcap_path")
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty())
            .or_else(|| {
                arguments
                    .get("pcap")
                    .and_then(Value::as_str)
                    .filter(|text| !text.trim().is_empty())
            })
            .map(str::to_string)
            .unwrap_or_default();
        if pcap.is_empty() {
            pcap = self.default_pcap.clone();
        }
        let pcap = pcap.trim().to_string();
        if pcap.is_empty() {
            return json!({"ok": false, "error": "缺少 pcap_path，且启动 fnet 时也没有预载流量包"});
        }
        let path = paths::expanduser(&pcap);
        if !path.is_file() {
            return json!({"ok": false, "error": format!("输入文件不存在: {}", path.display())});
        }
        let Some(kind) = fnet_core::logfile::classify_input(&path) else {
            let suffix = path
                .extension()
                .map(|ext| format!(".{}", ext.to_string_lossy()))
                .unwrap_or_default();
            return json!({"ok": false, "error": format!("不支持的输入文件类型: {suffix}")});
        };
        let mut features: Vec<String> = Vec::new();
        match arguments.get("features") {
            Some(Value::String(text)) => {
                for item in text.split(',') {
                    let item = item.trim();
                    if !item.is_empty() {
                        features.push(item.to_string());
                    }
                }
            }
            Some(Value::Array(items)) => {
                for item in items {
                    let text = match item {
                        Value::String(text) => text.trim().to_string(),
                        other => other.to_string(),
                    };
                    if !text.is_empty() {
                        features.push(text);
                    }
                }
            }
            _ => {
                features = self.default_features.clone();
            }
        }
        if features.is_empty() {
            features = registry::default_features_for(kind)
                .into_iter()
                .map(str::to_string)
                .collect();
        }
        let params = arguments
            .get("params")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let shards = positive_int(arguments.get("shards"), 1, None).max(1) as u32;
        let resolved = path
            .canonicalize()
            .unwrap_or_else(|_| path.clone())
            .to_string_lossy()
            .to_string();
        let job = match self.jobs.submit(&resolved, &features, params, shards) {
            Ok(job) => job,
            Err(err) => {
                let message = match err {
                    fnet_core::job::JobError::NotFound(text)
                    | fnet_core::job::JobError::Invalid(text)
                    | fnet_core::job::JobError::Io(text) => text,
                };
                return json!({"ok": false, "error": format!("无法创建任务: {message}")});
            }
        };
        let job_id = job.lock().id.clone();
        self.last_job_id = job_id.clone();
        log(&format!(
            "任务 {job_id} 开始: {}（{} 个功能）",
            path.file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_default(),
            features.len()
        ));
        self.wait_job(&job);
        let summary = self.job_summary(&job);
        log(&format!(
            "任务 {job_id} 结束: {}，findings {} 条",
            summary.get("status").and_then(Value::as_str).unwrap_or(""),
            summary
                .get("findings_count")
                .and_then(Value::as_i64)
                .unwrap_or(0)
        ));
        summary
    }

    fn resolve_job_id(&self, arguments: &Map<String, Value>) -> String {
        let explicit = arguments
            .get("job_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_string)
            .unwrap_or_default();
        if !explicit.is_empty() {
            return explicit;
        }
        if !self.last_job_id.is_empty() {
            return self.last_job_id.clone();
        }
        let history = self.jobs.history(1);
        history
            .first()
            .and_then(|entry| entry.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    }

    fn tool_get_findings(&self, arguments: &Map<String, Value>) -> Value {
        let job_id = self.resolve_job_id(arguments);
        if job_id.is_empty() {
            return json!({"ok": false, "error": "没有可用任务（先调用 analyze）"});
        }
        let limit = positive_int(arguments.get("limit"), 5000, None) as usize;
        let found = self.jobs.findings_for(
            &job_id,
            arguments
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or(""),
            arguments.get("kind").and_then(Value::as_str).unwrap_or(""),
            arguments
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or(""),
            limit,
        );
        let Some(found) = found else {
            return json!({"ok": false, "error": format!("任务不存在: {job_id}")});
        };
        let mut payload = Map::new();
        payload.insert("ok".into(), Value::Bool(true));
        payload.insert("job_id".into(), Value::String(job_id));
        if let Value::Object(map) = found {
            for (key, value) in map {
                payload.insert(key, value);
            }
        }
        Value::Object(payload)
    }

    fn tool_get_packet(&self, arguments: &Map<String, Value>) -> Value {
        let job_id = self.resolve_job_id(arguments);
        if job_id.is_empty() {
            return json!({"ok": false, "error": "没有可用任务（先调用 analyze）"});
        }
        let Some(pcap) = self.jobs.pcap_for(&job_id) else {
            return json!({"ok": false, "error": format!("任务的流量包不可用: {job_id}")});
        };
        if !Path::new(&pcap).is_file() {
            return json!({"ok": false, "error": format!("任务的流量包不可用: {job_id}")});
        }
        let context = arguments.get("context").cloned().unwrap_or_else(|| json!(2));
        let mut result = services::frame_detail(
            &pcap,
            arguments.get("frame"),
            &self.toolbox,
            Some(&context),
        );
        if let Some(object) = result.as_object_mut() {
            object.insert("job_id".into(), Value::String(job_id));
        }
        result
    }

    fn tool_follow_stream(&self, arguments: &Map<String, Value>) -> Value {
        let job_id = arguments
            .get("job")
            .or_else(|| arguments.get("job_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_string)
            .unwrap_or_default();
        if job_id.is_empty() {
            return json!({"ok": false, "error": "缺少 job 参数"});
        }
        let Some(frame) = services::clamp_frame_value(arguments.get("frame")) else {
            return json!({"ok": false, "error": "帧号无效"});
        };
        let format = match arguments.get("format") {
            None | Some(Value::Null) => "ascii".to_string(),
            Some(Value::String(text)) => {
                let raw = text.trim().to_lowercase();
                if raw.is_empty() {
                    "ascii".to_string()
                } else if raw == "ascii" || raw == "raw" {
                    raw
                } else {
                    return json!({"ok": false, "error": "format 仅支持 ascii 或 raw"});
                }
            }
            Some(_) => return json!({"ok": false, "error": "format 仅支持 ascii 或 raw"}),
        };
        let Some(pcap) = self.jobs.pcap_for(&job_id).filter(|path| !path.is_empty()) else {
            return json!({"ok": false, "error": "任务不存在或流量包已被删除"});
        };
        if !Path::new(&pcap).is_file() {
            return json!({"ok": false, "error": "任务不存在或流量包已被删除"});
        }
        let result = services::follow_stream(&pcap, frame, &self.toolbox, &format);
        if result.get("ok").and_then(Value::as_bool) != Some(true) {
            let message = result
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("读取流失败");
            return json!({"ok": false, "error": message});
        }
        json!({
            "ok": true,
            "job": job_id,
            "frame": frame,
            "protocol": result.get("protocol").cloned().unwrap_or(Value::Null),
            "stream": result.get("stream").cloned().unwrap_or(Value::Null),
            "format": result.get("format").cloned().unwrap_or(Value::Null),
            "encoding": result.get("encoding").cloned().unwrap_or(Value::Null),
            "text": result.get("text").and_then(Value::as_str).unwrap_or(""),
            "truncated": result.get("truncated").and_then(Value::as_bool).unwrap_or(false),
            "bytes": result.get("bytes").and_then(Value::as_u64).unwrap_or(0),
            "limit": result
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(services::MAX_FOLLOW_BYTES as u64),
        })
    }

    fn tool_compare_jobs(&self, arguments: &Map<String, Value>) -> Value {
        let pick = |keys: &[&str]| -> String {
            for key in keys {
                if let Some(text) = arguments.get(*key).and_then(Value::as_str) {
                    let text = text.trim();
                    if !text.is_empty() {
                        return text.to_string();
                    }
                }
            }
            String::new()
        };
        let base = pick(&["base", "base_job_id", "base_id"]);
        let target = pick(&["target", "target_job_id", "target_id"]);
        if base.is_empty() || target.is_empty() {
            return json!({"ok": false, "error": "需要 base 和 target 任务 ID"});
        }
        let limit = positive_int(arguments.get("limit"), 5000, None) as usize;
        let Some(result) = self.jobs.compare(&base, &target, limit) else {
            let mut missing: Vec<String> = Vec::new();
            for (label, job_id) in [("base", &base), ("target", &target)] {
                if self.jobs.get(job_id).is_none() && self.jobs.output_dir_for(job_id).is_none() {
                    missing.push(format!("{label}={job_id}"));
                }
            }
            let detail = if missing.is_empty() {
                format!("base={base}、target={target}")
            } else {
                missing.join("、")
            };
            return json!({"ok": false, "error": format!("任务不存在: {detail}")});
        };
        let mut payload = Map::new();
        payload.insert("ok".into(), Value::Bool(true));
        if let Value::Object(map) = result {
            for (key, value) in map {
                payload.insert(key, value);
            }
        }
        Value::Object(payload)
    }

    fn report_sections(&self, value: Option<&Value>) -> Result<Vec<String>, String> {
        let keys = report::section_keys();
        let defaults = || DEFAULT_SECTIONS.iter().map(|key| key.to_string()).collect::<Vec<_>>();
        let parts: Vec<String> = match value {
            None | Some(Value::Null) => return Ok(defaults()),
            Some(Value::String(text)) => {
                if text.trim().is_empty() {
                    return Ok(defaults());
                }
                text.split(',')
                    .map(|part| part.trim().to_string())
                    .filter(|part| !part.is_empty())
                    .collect()
            }
            Some(Value::Array(items)) => {
                let mut parts = Vec::new();
                for item in items {
                    let Some(text) = item.as_str() else {
                        return Err("sections 必须是逗号分隔字符串或字符串数组".into());
                    };
                    let text = text.trim();
                    if !text.is_empty() {
                        parts.push(text.to_string());
                    }
                }
                parts
            }
            Some(_) => return Err("sections 必须是逗号分隔字符串或字符串数组".into()),
        };
        if parts.is_empty() {
            return Ok(defaults());
        }
        let unknown: Vec<&String> = parts
            .iter()
            .filter(|part| !keys.contains(&part.as_str()))
            .collect();
        if !unknown.is_empty() {
            return Err(format!(
                "未知报告章节: {}；可选章节: {}",
                unknown
                    .iter()
                    .map(|item| item.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                keys.join(", ")
            ));
        }
        Ok(keys
            .iter()
            .filter(|key| parts.iter().any(|part| part == *key))
            .map(|key| key.to_string())
            .collect())
    }

    fn tool_get_report(&self, arguments: &Map<String, Value>) -> Value {
        let raw_format = arguments.get("format");
        let fmt = match raw_format {
            None | Some(Value::Null) => "markdown".to_string(),
            Some(Value::String(text)) => {
                let raw = text.trim().to_lowercase();
                if raw.is_empty() {
                    "markdown".to_string()
                } else if matches!(raw.as_str(), "markdown" | "md" | "text/markdown") {
                    "markdown".to_string()
                } else if matches!(raw.as_str(), "html" | "htm" | "text/html") {
                    "html".to_string()
                } else if matches!(raw.as_str(), "txt" | "text" | "plain" | "text/plain") {
                    "txt".to_string()
                } else {
                    return json!({
                        "ok": false,
                        "error": format!("不支持的报告格式: {text}（支持 markdown / html / txt）")
                    });
                }
            }
            Some(other) => {
                return json!({
                    "ok": false,
                    "error": format!("不支持的报告格式: {}（支持 markdown / html / txt）", value_text(Some(other)))
                });
            }
        };
        let sections = match self.report_sections(arguments.get("sections")) {
            Ok(sections) => sections,
            Err(error) => return json!({"ok": false, "error": error}),
        };
        let mut max_chars = MCP_REPORT_MAX_CHARS;
        if let Some(raw_max) = arguments.get("max_chars") {
            if !raw_max.is_null() && raw_max.as_str() != Some("") {
                let parsed = match raw_max {
                    Value::Number(number) => number.as_i64(),
                    Value::String(text) => text.trim().parse::<i64>().ok(),
                    other => other.to_string().trim().parse::<i64>().ok(),
                };
                match parsed {
                    Some(value) if value > 0 => {
                        max_chars = (value as usize).min(MAX_REPORT_CHARS);
                    }
                    _ => return json!({"ok": false, "error": "max_chars 必须是正整数"}),
                }
            }
        }
        let job_id = self.resolve_job_id(arguments);
        if job_id.is_empty() {
            return json!({"ok": false, "error": "没有可用任务（先调用 analyze）"});
        }
        let mut note = String::new();
        let mut sections_applied = true;
        let mut sections_out: Vec<String> = Vec::new();
        let (content, filename, content_type, report_path, output) = if fmt == "txt" {
            let Some(output) = self.jobs.output_dir_for(&job_id) else {
                return json!({"ok": false, "error": format!("任务不存在: {job_id}")});
            };
            let live = self.jobs.get(&job_id);
            if live.is_none() && !output.join("job.json").is_file() {
                return json!({"ok": false, "error": format!("任务不存在: {job_id}")});
            }
            let path = output.join("report.txt");
            if !path.is_file() {
                let mut status = live
                    .as_ref()
                    .map(|job| job.lock().status.clone())
                    .unwrap_or_else(|| "unknown".to_string());
                if live.is_none() {
                    if let Ok(text) = fs::read_to_string(output.join("job.json")) {
                        if let Ok(data) = serde_json::from_str::<Value>(&text) {
                            if let Some(found) = data.get("status").and_then(Value::as_str) {
                                status = found.to_string();
                            }
                        }
                    }
                }
                return json!({
                    "ok": false,
                    "error": format!("任务尚未生成 txt 报告（状态: {status}）: {job_id}")
                });
            }
            let content = fs::read_to_string(&path).unwrap_or_default();
            sections_applied = false;
            match arguments.get("sections") {
                None | Some(Value::Null) => {}
                Some(Value::String(text)) if text.is_empty() => {}
                Some(Value::Array(items)) if items.is_empty() => {}
                _ => {
                    note = "txt 报告为原始 report.txt，不支持按章节筛选，sections 已忽略".into();
                }
            }
            (
                content,
                path.file_name()
                    .map(|name| name.to_string_lossy().to_string())
                    .unwrap_or_else(|| "report.txt".into()),
                "text/plain; charset=utf-8".to_string(),
                path.to_string_lossy().to_string(),
                Some(output),
            )
        } else {
            let sections_text = sections.join(",");
            let Some(exported) =
                webapi::render_report(&self.jobs, &job_id, &fmt, Some(&sections_text))
            else {
                return json!({"ok": false, "error": format!("任务不存在: {job_id}")});
            };
            let content = exported.content.to_string();
            let filename = exported.filename;
            let content_type = exported.content_type;
            sections_out = exported.sections;
            let output = self.jobs.output_dir_for(&job_id);
            let suffix = if fmt == "markdown" { "md" } else { "html" };
            let report_path = output
                .as_ref()
                .map(|dir| dir.join(format!("report.{suffix}")))
                .filter(|path| path.is_file())
                .map(|path| path.to_string_lossy().to_string())
                .unwrap_or_default();
            (content, filename, content_type, report_path, output)
        };
        let total_chars = content.chars().count();
        let truncated = total_chars > max_chars;
        let returned: String = if truncated {
            content.chars().take(max_chars).collect()
        } else {
            content
        };
        let returned_chars = returned.chars().count();
        let mut truncation_note = String::new();
        if truncated {
            let where_text = if !report_path.is_empty() {
                format!("完整报告见 {report_path}")
            } else if let Some(output) = &output {
                format!("完整报告位于任务输出目录 {}", output.display())
            } else {
                "可改用文件形式导出完整报告".to_string()
            };
            truncation_note = format!(
                "报告共 {total_chars} 字符，已截断为前 {returned_chars} 字符（max_chars={max_chars}）；{where_text}，也可调大 max_chars（上限 {MAX_REPORT_CHARS}）"
            );
        }
        json!({
            "ok": true,
            "job_id": job_id,
            "format": fmt,
            "sections": sections_out,
            "sections_applied": sections_applied,
            "filename": filename,
            "content_type": content_type,
            "content": returned,
            "total_chars": total_chars,
            "returned_chars": returned_chars,
            "truncated": truncated,
            "max_chars": max_chars,
            "truncation_note": truncation_note,
            "report_path": report_path,
            "output_dir": output.map(|dir| dir.to_string_lossy().to_string()).unwrap_or_default(),
            "note": note,
        })
    }

    fn resume_error(&self, job_id: &str) -> Value {
        if let Some(live) = self.jobs.get(job_id) {
            let status = live.lock().status.clone();
            return json!({
                "ok": false,
                "error": format!("任务不可恢复（当前状态: {status}，仅 paused/interrupted 可恢复）: {job_id}")
            });
        }
        if self.jobs.output_dir_for(job_id).is_none() {
            return json!({"ok": false, "error": format!("任务不可恢复或不存在: {job_id}")});
        }
        let detail = self.jobs.history_detail(job_id);
        let status = detail
            .as_ref()
            .and_then(|value| value.get("job"))
            .and_then(|job| job.get("status"))
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .unwrap_or("unknown")
            .to_string();
        if let Some(pcap) = self.jobs.pcap_for(job_id) {
            if !Path::new(&pcap).is_file() {
                return json!({
                    "ok": false,
                    "error": format!("任务不可恢复：原始输入文件不存在: {pcap}")
                });
            }
        }
        if status == "paused" || status == "interrupted" {
            return json!({
                "ok": false,
                "error": format!("任务不可恢复：无法从任务记录恢复（功能或输入不可用）: {job_id}")
            });
        }
        json!({
            "ok": false,
            "error": format!("任务不可恢复（当前状态: {status}，仅 paused/interrupted 可恢复）: {job_id}")
        })
    }

    fn tool_resume_job(&mut self, arguments: &Map<String, Value>) -> Value {
        let job_id = self.resolve_job_id(arguments);
        if job_id.is_empty() {
            return json!({"ok": false, "error": "没有可用任务（先调用 analyze）"});
        }
        let Some(job) = self.jobs.resume(&job_id) else {
            return self.resume_error(&job_id);
        };
        let (id, completed, total) = {
            let guard = job.lock();
            (guard.id.clone(), guard.completed.len(), guard.features.len())
        };
        self.last_job_id = id.clone();
        log(&format!("任务 {id} 继续（已完成 {completed}/{total} 个功能）"));
        self.wait_job(&job);
        let summary = self.job_summary(&job);
        log(&format!(
            "任务 {id} 结束: {}，findings {} 条",
            summary.get("status").and_then(Value::as_str).unwrap_or(""),
            summary
                .get("findings_count")
                .and_then(Value::as_i64)
                .unwrap_or(0)
        ));
        summary
    }

    fn tool_list_jobs(&self, arguments: &Map<String, Value>) -> Value {
        let limit = positive_int(
            arguments.get("limit"),
            MCP_LIST_JOBS_DEFAULT,
            Some(MCP_LIST_JOBS_MAX),
        );
        let entries = self.jobs.history(limit as usize);
        json!({"ok": true, "count": entries.len(), "limit": limit, "jobs": entries})
    }

    fn tool_decode(&self, arguments: &Map<String, Value>) -> Value {
        let text = match arguments.get("text") {
            Some(Value::String(text)) => text.clone(),
            None | Some(Value::Null) => return json!({"ok": false, "error": "缺少 text 参数"}),
            Some(_) => return json!({"ok": false, "error": "text 必须是字符串"}),
        };
        if text.trim().is_empty() {
            return json!({"ok": false, "error": "text 不能为空"});
        }
        let mode = match arguments.get("mode") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => Some(text.trim().to_string()),
            Some(other) => {
                return json!({
                    "ok": false,
                    "error": format!(
                        "不支持的 mode: {}（支持 {}）",
                        value_text(Some(other)),
                        services::DECODE_MODES.join(" / ")
                    )
                });
            }
        };
        match services::decode_text_with_mode(&text, mode.as_deref()) {
            Ok(result) => result,
            Err(error) => json!({"ok": false, "error": error}),
        }
    }

    fn tool_get_topology(&self, arguments: &Map<String, Value>) -> Value {
        let job_id = self.resolve_job_id(arguments);
        if job_id.is_empty() {
            return json!({"ok": false, "error": "没有可用任务（先调用 analyze）"});
        }
        let Some(pcap) = self.jobs.pcap_for(&job_id).filter(|path| !path.is_empty()) else {
            return json!({"ok": false, "error": "任务不存在或流量包已被删除"});
        };
        let result = services::network_topology(&pcap, &self.toolbox);
        if result.get("ok").and_then(Value::as_bool) != Some(true) {
            let message = result
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("拓扑统计失败");
            return json!({"ok": false, "error": message});
        }
        json!({
            "ok": true,
            "job": job_id,
            "nodes": result.get("nodes").cloned().unwrap_or_else(|| json!([])),
            "links": result.get("links").cloned().unwrap_or_else(|| json!([])),
            "text": result.get("text").and_then(Value::as_str).unwrap_or(""),
        })
    }

    fn tool_get_annotations(&self, arguments: &Map<String, Value>) -> Value {
        let job_id = self.resolve_job_id(arguments);
        if job_id.is_empty() {
            return json!({"ok": false, "error": "没有可用任务（先调用 analyze）"});
        }
        let Some(notes) = webapi::load_annotations(&self.jobs, &job_id) else {
            return json!({"ok": false, "error": "任务不存在"});
        };
        json!({"ok": true, "job": job_id, "annotations": Value::Object(notes)})
    }

    fn tool_set_annotation(&self, arguments: &Map<String, Value>) -> Value {
        let job_id = self.resolve_job_id(arguments);
        if job_id.is_empty() {
            return json!({"ok": false, "error": "没有可用任务（先调用 analyze）"});
        }
        let Some(seq) = arguments.get("seq").filter(|value| !value.is_null()) else {
            return json!({"ok": false, "error": "缺少 seq 参数"});
        };
        let status = value_text(arguments.get("status"));
        let note = match arguments.get("note") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(text)) => text.clone(),
            Some(_) => return json!({"ok": false, "error": "note 必须是字符串"}),
        };
        match webapi::set_annotation(&self.jobs, &job_id, Some(seq), &status, &note) {
            Ok(Some(result)) => result,
            Ok(None) => json!({"ok": false, "error": "任务不存在"}),
            Err(message) => json!({"ok": false, "error": message}),
        }
    }

    fn tool_get_stats(&self, arguments: &Map<String, Value>) -> Value {
        let sub = value_text(arguments.get("sub"));
        if sub.trim().is_empty() {
            return json!({
                "ok": false,
                "error": format!(
                    "缺少 sub 参数；支持项: {}",
                    services::STATS_SUBS.join(" / ")
                ),
            });
        }
        if !services::STATS_SUBS.contains(&sub.as_str()) {
            return json!({
                "ok": false,
                "error": format!(
                    "不支持的统计项: {sub}；支持项: {}",
                    services::STATS_SUBS.join(" / ")
                ),
            });
        }
        let job_id = self.resolve_job_id(arguments);
        if job_id.is_empty() {
            return json!({"ok": false, "error": "没有可用任务（先调用 analyze）"});
        }
        let Some(pcap) = self.jobs.pcap_for(&job_id).filter(|path| !path.is_empty()) else {
            return json!({"ok": false, "error": "任务不存在或流量包已被删除"});
        };
        if !Path::new(&pcap).is_file() {
            return json!({"ok": false, "error": "任务不存在或流量包已被删除"});
        }
        match services::stats_action(&pcap, arguments, &self.toolbox) {
            services::StatsOutcome::Payload(result) => {
                if result.get("ok").and_then(Value::as_bool) == Some(false) {
                    let message = result
                        .get("text")
                        .and_then(Value::as_str)
                        .filter(|text| !text.is_empty())
                        .unwrap_or("统计失败");
                    return json!({"ok": false, "error": message});
                }
                result
            }
            services::StatsOutcome::LogUnsupported => json!({
                "ok": false,
                "error": format!(
                    "日志任务不支持该统计项: {sub}；日志任务支持项: {}",
                    services::LOG_STATS_SUBS.join(" / ")
                ),
            }),
            services::StatsOutcome::UnknownSub => json!({
                "ok": false,
                "error": format!(
                    "抓包任务不支持该统计项: {sub}；抓包支持项: {}",
                    services::PCAP_STATS_SUBS.join(" / ")
                ),
            }),
        }
    }

    fn tool_get_log(&self, arguments: &Map<String, Value>) -> Value {
        let explicit_job = match arguments.get("job_id").or_else(|| arguments.get("job")) {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            Some(_) => return json!({"ok": false, "error": "job_id 必须是字符串"}),
        };
        let since = match log_since(arguments.get("since")) {
            Ok(value) => value,
            Err(error) => return json!({"ok": false, "error": error}),
        };
        let limit = match log_limit(arguments.get("limit")) {
            Ok(value) => value,
            Err(error) => return json!({"ok": false, "error": error}),
        };
        let level = match log_level(arguments.get("level")) {
            Ok(value) => value,
            Err(error) => return json!({"ok": false, "error": error}),
        };
        let query = match log_query(arguments.get("query")) {
            Ok(value) => value,
            Err(error) => return json!({"ok": false, "error": error}),
        };
        let job_id = match explicit_job {
            Some(job_id) => job_id,
            None => self.resolve_job_id(arguments),
        };
        if job_id.is_empty() {
            return json!({"ok": false, "error": "没有可用任务（先调用 analyze）"});
        }
        let filter = services::JobLogQuery {
            since,
            limit: Some(limit),
            level: level.as_deref(),
            query: if query.is_empty() {
                None
            } else {
                Some(query.as_str())
            },
        };
        let page = if let Some(live) = self.jobs.get(&job_id) {
            let log = live.lock().log.clone();
            services::job_log_page(&log, &filter)
        } else if let Some(source) = webapi::report_source(&self.jobs, &job_id) {
            services::job_log_slice(&source.logs, &filter)
        } else {
            return json!({"ok": false, "error": format!("任务不存在: {job_id}")});
        };
        let lines = Value::Array(
            page.records
                .iter()
                .map(|record| record.as_dict())
                .collect(),
        );
        json!({
            "ok": true,
            "job_id": job_id,
            "lines": lines.clone(),
            "logs": lines,
            "count": page.records.len(),
            "total": page.matched,
            "log_total": page.log_total,
            "since": since,
            "limit": limit,
            "level": level.unwrap_or_default(),
            "query": query,
            "cursor": page.log_seq,
            "next_cursor": page.next_cursor,
            "has_more": page.has_more,
            "truncated": page.has_more,
        })
    }

    fn artifact_job_id(&self, arguments: &Map<String, Value>) -> Result<String, Value> {
        match arguments.get("job_id") {
            None | Some(Value::Null) => Ok(self.resolve_job_id(arguments)),
            Some(Value::String(text)) => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    Ok(self.resolve_job_id(arguments))
                } else {
                    Ok(trimmed.to_string())
                }
            }
            Some(_) => Err(json!({"ok": false, "error": "job_id 必须是字符串"})),
        }
    }

    fn artifact_output_dir(&self, job_id: &str) -> Result<std::path::PathBuf, Value> {
        let Some(output) = self.jobs.output_dir_for(job_id) else {
            return Err(json!({"ok": false, "error": format!("任务不存在: {job_id}")}));
        };
        if self.jobs.get(job_id).is_none() && !output.join("job.json").is_file() {
            return Err(json!({"ok": false, "error": format!("任务不存在: {job_id}")}));
        }
        Ok(output)
    }

    fn tool_list_artifacts(&self, arguments: &Map<String, Value>) -> Value {
        let job_id = match self.artifact_job_id(arguments) {
            Ok(job_id) => job_id,
            Err(error) => return error,
        };
        if job_id.is_empty() {
            return json!({"ok": false, "error": "没有可用任务（先调用 analyze）"});
        }
        let output = match self.artifact_output_dir(&job_id) {
            Ok(output) => output,
            Err(error) => return error,
        };
        let artifacts: Vec<Value> = JobManager::artifacts_in(&output)
            .into_iter()
            .map(|item| {
                json!({
                    "name": item.name,
                    "path": item.name,
                    "size": item.size,
                })
            })
            .collect();
        let count = artifacts.len();
        json!({
            "ok": true,
            "job_id": job_id,
            "count": count,
            "output_dir": output.to_string_lossy(),
            "artifacts": artifacts,
        })
    }

    fn tool_get_artifact(&self, arguments: &Map<String, Value>) -> Value {
        let raw_path = match arguments.get("path") {
            None | Some(Value::Null) => return json!({"ok": false, "error": "缺少 path 参数"}),
            Some(Value::String(text)) => text.clone(),
            Some(_) => return json!({"ok": false, "error": "path 必须是字符串"}),
        };
        if let Err(error) = services::validate_artifact_relative_path(&raw_path) {
            return json!({"ok": false, "error": error});
        }
        let requested_encoding = match artifact_encoding(arguments.get("encoding")) {
            Ok(value) => value,
            Err(error) => return json!({"ok": false, "error": error}),
        };
        let max_bytes = match artifact_max_bytes(arguments.get("max_bytes")) {
            Ok(value) => value,
            Err(error) => return json!({"ok": false, "error": error}),
        };
        let job_id = match self.artifact_job_id(arguments) {
            Ok(job_id) => job_id,
            Err(error) => return error,
        };
        if job_id.is_empty() {
            return json!({"ok": false, "error": "没有可用任务（先调用 analyze）"});
        }
        let output = match self.artifact_output_dir(&job_id) {
            Ok(output) => output,
            Err(error) => return error,
        };
        let resolved = match services::resolve_artifact_path(&output, &raw_path) {
            Ok(path) => path,
            Err(services::ArtifactPathError::MissingDir) => {
                return json!({"ok": false, "error": format!("任务不存在: {job_id}")});
            }
            Err(services::ArtifactPathError::Invalid) => {
                return json!({
                    "ok": false,
                    "error": format!("路径非法：不允许访问任务产出目录之外的文件: {raw_path}")
                });
            }
            Err(services::ArtifactPathError::NotFound) => {
                return json!({"ok": false, "error": format!("产出文件不存在: {raw_path}")});
            }
        };
        let content =
            match services::read_artifact_content(&resolved, &requested_encoding, max_bytes) {
                Ok(content) => content,
                Err(services::ArtifactContentError::NotText) => {
                    return json!({
                        "ok": false,
                        "error": format!(
                            "文件不是可打印的 UTF-8 文本，无法按 text 编码返回（可改用 base64 或 auto）: {raw_path}"
                        )
                    });
                }
                Err(services::ArtifactContentError::Io(detail)) => {
                    return json!({
                        "ok": false,
                        "error": format!("读取产出文件失败: {raw_path}（{detail}）")
                    });
                }
            };
        let name = resolved
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| raw_path.clone());
        json!({
            "ok": true,
            "job_id": job_id,
            "path": raw_path,
            "name": name,
            "size": content.size,
            "encoding": content.encoding,
            "requested_encoding": requested_encoding,
            "truncated": content.truncated,
            "bytes": content.bytes,
            "max_bytes": max_bytes,
            "content": content.content,
        })
    }
}

/// Run the stdio MCP loop until EOF, writing only JSON-RPC frames to stdout.
pub fn serve_stdio(
    config: Arc<Config>,
    toolbox: ToolBox,
    jobs: JobManager,
    default_pcap: String,
    default_features: Option<Vec<String>>,
) -> i32 {
    let mut server = McpServer::new(config, toolbox, jobs, default_pcap, default_features);
    log(&format!(
        "MCP server 就绪（protocol {PROTOCOL_VERSION}，等待 JSON-RPC 行）"
    ));
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    serve_stdio_io(&mut server, stdin.lock(), stdout.lock())
}

/// Drive a line-delimited JSON-RPC session over arbitrary streams. Stops
/// quietly on EOF, stdin errors or stdout write failures (including
/// `BrokenPipe` when the client closes the pipe) without panicking.
pub fn serve_stdio_io<R: BufRead, W: Write>(
    server: &mut McpServer,
    input: R,
    mut output: W,
) -> i32 {
    for line in input.lines() {
        let Ok(line) = line else {
            break;
        };
        if let Some(response) = server.handle_line(&line) {
            if !crate::output::write_line(&mut output, &response).is_ok() {
                break;
            }
        }
    }
    0
}
